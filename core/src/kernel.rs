//! Pure, deterministic, clockless trusted core state machine (`apply`, `serve_term`,
//! `acquire_lease`, `replay_log`) and executable formal invariants matching
//! `spec/glossary_core.qnt`, `spec/glossary_invariants.qnt`, and `spec/glossary_model.qnt`.

use std::collections::{BTreeMap, BTreeSet};

use crate::policy::{CedarEngine, CedarPolicySchedule, command_authorized};
use crate::types::{
    ApprovalSig, BlastRadius, CmdOp, Command, CoreState, GENESIS_HASH, KeyStatus, LogBody,
    LogEntry, PayloadCommitment, PayloadOpt, PolicyState, Principal, ProposalParams, ReadOutcome,
    Rejection, Role, Scope, ServedVersion, Team, TermVersion, Tier, VersionStatus, next_entry_hash,
};

/// Error encountered when verifying or replaying a persisted log segment.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    #[error("non-contiguous log sequence at index {index}: expected seq {expected}, got {actual}")]
    NonContiguousSeq {
        index: usize,
        expected: i64,
        actual: i64,
    },
    #[error("lease epoch regressed at seq {seq}: previous {prev_epoch}, got {actual_epoch}")]
    LeaseEpochRegression {
        seq: i64,
        prev_epoch: i64,
        actual_epoch: i64,
    },
    #[error("broken prev_hash link at seq {seq}")]
    PrevHashMismatch { seq: i64 },
    #[error("corrupted entry_hash digest at seq {seq}")]
    EntryHashMismatch { seq: i64 },
    #[error("logged command at seq {seq} was rejected during deterministic replay: {reason}")]
    CommandRejected { seq: i64, reason: Rejection },
    #[error("logged payload commitment mismatch at seq {seq}")]
    CommitmentMismatch { seq: i64 },
    #[error("Cedar bundle for seq {seq} is not the one the log put in force")]
    PolicyBundleMismatch { seq: i64 },
}

/// Acquire a new writer lease (`acquire_lease` in `spec/glossary_core.qnt`).
pub fn acquire_lease(st: &CoreState, new_writer: &str) -> CoreState {
    let mut next = st.clone();
    next.lease_holder = new_writer.to_string();
    next.lease_epoch = st.lease_epoch + 1;
    next
}

/// Check whether an approval signature remains valid at the current column epochs and policy.
pub fn sig_valid_at_epochs(
    sig: &ApprovalSig,
    payload_commitment: &PayloadCommitment,
    referenced_cols: &BTreeSet<String>,
    cur_cols: &BTreeMap<String, i64>,
    principals: &BTreeMap<String, Principal>,
    policy: &PolicyState,
) -> bool {
    let Some(p) = principals.get(&sig.signer) else {
        return false;
    };
    p.is_human
        && p.role == Role::Steward
        && !policy.revoked.contains(&sig.signer)
        && &sig.payload_commitment == payload_commitment
        && referenced_cols
            .iter()
            .all(|c| sig.col_epochs.get(c) == cur_cols.get(c))
}

/// Check whether `sigs` meets the `StandardBlast` (>= 1 steward) or `HighBlast` (>= 2 stewards
/// from distinct named teams) certification quorum at the current column epochs.
pub fn has_quorum(
    sigs: &BTreeSet<ApprovalSig>,
    payload_commitment: &PayloadCommitment,
    referenced_cols: &BTreeSet<String>,
    blast: BlastRadius,
    cur_cols: &BTreeMap<String, i64>,
    principals: &BTreeMap<String, Principal>,
    policy: &PolicyState,
) -> bool {
    let valid: Vec<&ApprovalSig> = sigs
        .iter()
        .filter(|s| {
            sig_valid_at_epochs(
                s,
                payload_commitment,
                referenced_cols,
                cur_cols,
                principals,
                policy,
            )
        })
        .collect();

    match blast {
        BlastRadius::Standard => !valid.is_empty(),
        BlastRadius::High => valid.iter().any(|s1| {
            valid.iter().any(|s2| {
                s1.signer != s2.signer
                    && s1.team != Team::NoTeam
                    && s2.team != Team::NoTeam
                    && s1.team != s2.team
            })
        }),
    }
}

fn append_log(
    mut st: CoreState,
    cmd: &Command,
    commitment: PayloadCommitment,
) -> (CoreState, LogEntry) {
    let seq = st.log_len + 1;
    let body = LogBody {
        seq,
        lease_epoch: cmd.lease_epoch,
        writer_id: cmd.writer_id.clone(),
        actor_id: cmd.actor_id.clone(),
        op: cmd.op.clone(),
        payload_commitment: commitment,
    };
    let prev_hash = st.head_hash;
    let entry_hash = next_entry_hash(prev_hash, &body);
    let entry = LogEntry {
        body,
        prev_hash,
        entry_hash,
    };
    st.log_entries.insert(seq, entry.clone());
    st.log_len = seq;
    st.head_hash = entry_hash;
    (st, entry)
}

/// Supersede governed (`SourceAnchored` or `Certified`) versions in the same `(term_id, scope)`.
///
/// Matches `supersede_governed` in `spec/glossary_core.qnt`:
/// - `Active` and `Drifted` matching versions are always superseded.
/// - `InReview` versions are superseded when previously `Certified` (preventing a stale re-review
///   from displacing a newer `Certified` definition) or when `SourceAnchored` and older than
///   `except_vid` (`vid < except_vid`).
fn supersede_governed(
    versions: &BTreeMap<i64, TermVersion>,
    term_id: &str,
    scope: &Scope,
    except_vid: i64,
    include_certified: bool,
) -> BTreeMap<i64, TermVersion> {
    let mut out = versions.clone();
    for (&vid, v) in versions {
        let tier_matches = if include_certified {
            matches!(v.tier, Tier::Certified | Tier::SourceAnchored)
        } else {
            v.tier == Tier::SourceAnchored
        };
        let status_matches = matches!(v.status, VersionStatus::Active | VersionStatus::Drifted)
            || (v.status == VersionStatus::InReview
                && (v.tier == Tier::Certified || vid < except_vid));

        if vid != except_vid
            && v.term_id == term_id
            && &v.scope == scope
            && tier_matches
            && status_matches
            && let Some(slot) = out.get_mut(&vid)
        {
            slot.status = VersionStatus::Superseded;
        }
    }
    out
}

/// Unrevoked human tenant admins whose erasure approval currently counts (`live_erasure_approvers`).
fn live_erasure_approvers(
    st: &CoreState,
    existing: &BTreeSet<String>,
    actor_id: &str,
) -> BTreeSet<String> {
    let mut candidates = existing.clone();
    candidates.insert(actor_id.to_string());
    candidates
        .into_iter()
        .filter(|aid| {
            st.principals.get(aid).is_some_and(|p| {
                p.is_human && p.role == Role::Admin && !st.policy.revoked.contains(aid)
            })
        })
        .collect()
}

/// Pure core transition function `apply(state, command)` using the default Cedar policy engine.
///
/// Has no clock, randomness, or I/O. Returns the updated [`CoreState`] and newly appended
/// [`LogEntry`], or a deterministic [`Rejection`] without mutating `st`.
pub fn apply(st: &CoreState, cmd: &Command) -> Result<(CoreState, LogEntry), Rejection> {
    apply_with_engine(st, cmd, CedarEngine::global_default())
}

/// Pure core transition function parameterized by a compiled [`CedarEngine`].
pub fn apply_with_engine(
    st: &CoreState,
    cmd: &Command,
    cedar: &CedarEngine,
) -> Result<(CoreState, LogEntry), Rejection> {
    if cmd.writer_id != st.lease_holder
        || cmd.lease_epoch != st.lease_epoch
        || cmd.expected_prev_hash != st.head_hash
    {
        return Err(Rejection::FencedOut);
    }

    let Some(actor) = st.principals.get(&cmd.actor_id) else {
        return Err(Rejection::UnknownActor);
    };

    if !cedar.allows_op(&st.policy, actor, &cmd.op) {
        return Err(Rejection::Unauthorized);
    }

    match &cmd.op {
        CmdOp::ProposeDraft(p) => apply_propose(st, cmd, actor, p, Tier::Draft),
        CmdOp::ProposeSourceAnchored(p) => apply_propose(st, cmd, actor, p, Tier::SourceAnchored),

        CmdOp::RequestReview(vid) => {
            let Some(v) = st.versions.get(vid) else {
                return Err(Rejection::UnknownVersion);
            };
            if st.erased_terms.contains(&v.term_id)
                || v.status == VersionStatus::Erased
                || v.readable_payload == PayloadOpt::Erased
            {
                return Err(Rejection::TermErased);
            }
            if v.tier != Tier::Certified && st.erased_sources.contains(&v.source_id) {
                return Err(Rejection::SourceErased);
            }
            if !(matches!(actor.role, Role::Steward | Role::System) || actor.id == v.proposer) {
                return Err(Rejection::Unauthorized);
            }
            if (v.status == VersionStatus::Active && v.tier != Tier::Certified)
                || v.status == VersionStatus::Drifted
            {
                let commitment = v.payload_commitment;
                let mut next = st.clone();
                next.versions.get_mut(vid).unwrap().status = VersionStatus::InReview;
                Ok(append_log(next, cmd, commitment))
            } else {
                Err(Rejection::InvalidTransition)
            }
        }

        CmdOp::SignCertification(vid) => {
            let Some(v) = st.versions.get(vid) else {
                return Err(Rejection::UnknownVersion);
            };
            if st.erased_terms.contains(&v.term_id)
                || st.term_keys.get(&v.term_id) == Some(&KeyStatus::Revoked)
                || v.readable_payload == PayloadOpt::Erased
            {
                return Err(Rejection::TermErased);
            }
            if v.tier != Tier::Certified && st.erased_sources.contains(&v.source_id) {
                return Err(Rejection::SourceErased);
            }
            if v.status != VersionStatus::InReview {
                return Err(Rejection::InvalidTransition);
            }

            let sig = ApprovalSig {
                signer: actor.id.clone(),
                team: actor.team.clone(),
                payload_commitment: v.payload_commitment,
                col_epochs: st.col_epochs.clone(),
            };
            let mut next_sigs: BTreeSet<ApprovalSig> = v
                .approvals
                .iter()
                .filter(|s| s.signer != actor.id)
                .cloned()
                .collect();
            next_sigs.insert(sig);

            let blast = st
                .term_blast
                .get(&v.term_id)
                .copied()
                .unwrap_or(BlastRadius::Standard);
            let commitment = v.payload_commitment;
            let mut next = st.clone();

            if has_quorum(
                &next_sigs,
                &v.payload_commitment,
                &v.referenced_cols,
                blast,
                &st.col_epochs,
                &st.principals,
                &st.policy,
            ) {
                let mut certified_v = v.clone();
                certified_v.tier = Tier::Certified;
                certified_v.status = VersionStatus::Active;
                certified_v.attested_cols = st.col_epochs.clone();
                certified_v.approvals = next_sigs;

                let mut superseded =
                    supersede_governed(&st.versions, &v.term_id, &v.scope, *vid, true);
                superseded.insert(*vid, certified_v);
                next.versions = superseded;
                Ok(append_log(next, cmd, commitment))
            } else {
                next.versions.get_mut(vid).unwrap().approvals = next_sigs;
                Ok(append_log(next, cmd, commitment))
            }
        }

        CmdOp::RejectVersion(vid) => {
            let Some(v) = st.versions.get(vid) else {
                return Err(Rejection::UnknownVersion);
            };
            if st.erased_terms.contains(&v.term_id) || v.status == VersionStatus::Erased {
                return Err(Rejection::TermErased);
            }
            if v.status != VersionStatus::InReview || v.tier == Tier::Certified {
                return Err(Rejection::InvalidTransition);
            }
            let commitment = v.payload_commitment;
            let mut next = st.clone();
            next.versions.get_mut(vid).unwrap().status = VersionStatus::Rejected;
            Ok(append_log(next, cmd, commitment))
        }

        CmdOp::RequestChanges(vid) => {
            let Some(v) = st.versions.get(vid) else {
                return Err(Rejection::UnknownVersion);
            };
            if st.erased_terms.contains(&v.term_id) || v.status == VersionStatus::Erased {
                return Err(Rejection::TermErased);
            }
            if v.status != VersionStatus::InReview || v.tier == Tier::Certified {
                return Err(Rejection::InvalidTransition);
            }
            let commitment = v.payload_commitment;
            let mut next = st.clone();
            let slot = next.versions.get_mut(vid).unwrap();
            slot.tier = Tier::Draft;
            slot.status = VersionStatus::Active;
            slot.attested_cols = st.col_epochs.clone();
            slot.approvals.clear();
            Ok(append_log(next, cmd, commitment))
        }

        CmdOp::ResubmitDraft(vid) => {
            let Some(v) = st.versions.get(vid) else {
                return Err(Rejection::UnknownVersion);
            };
            if st.erased_terms.contains(&v.term_id)
                || v.status == VersionStatus::Erased
                || v.readable_payload == PayloadOpt::Erased
            {
                return Err(Rejection::TermErased);
            }
            if st.erased_sources.contains(&v.source_id) {
                return Err(Rejection::SourceErased);
            }
            if !(actor.role == Role::Steward || actor.id == v.proposer) {
                return Err(Rejection::Unauthorized);
            }
            if v.status != VersionStatus::Rejected {
                return Err(Rejection::InvalidTransition);
            }
            let commitment = v.payload_commitment;
            let mut next = st.clone();
            let slot = next.versions.get_mut(vid).unwrap();
            slot.tier = Tier::Draft;
            slot.status = VersionStatus::Active;
            slot.attested_cols = st.col_epochs.clone();
            slot.approvals.clear();
            Ok(append_log(next, cmd, commitment))
        }

        CmdOp::DeprecateVersion(vid) => {
            let Some(v) = st.versions.get(vid) else {
                return Err(Rejection::UnknownVersion);
            };
            if st.erased_terms.contains(&v.term_id) || v.status == VersionStatus::Erased {
                return Err(Rejection::TermErased);
            }
            if v.tier == Tier::Certified
                && matches!(
                    v.status,
                    VersionStatus::Active | VersionStatus::Drifted | VersionStatus::InReview
                )
            {
                let commitment = v.payload_commitment;
                let mut next = st.clone();
                next.versions.get_mut(vid).unwrap().status = VersionStatus::Deprecated;
                Ok(append_log(next, cmd, commitment))
            } else {
                Err(Rejection::InvalidTransition)
            }
        }

        CmdOp::ReinstateVersion(vid) => {
            let Some(v) = st.versions.get(vid) else {
                return Err(Rejection::UnknownVersion);
            };
            if st.erased_terms.contains(&v.term_id)
                || st.term_keys.get(&v.term_id) == Some(&KeyStatus::Revoked)
                || v.readable_payload == PayloadOpt::Erased
            {
                return Err(Rejection::TermErased);
            }
            if v.status != VersionStatus::Deprecated || v.tier != Tier::Certified {
                return Err(Rejection::InvalidTransition);
            }
            if v.has_drifted(&st.col_epochs) {
                return Err(Rejection::SchemaDrifted);
            }

            let sig = ApprovalSig {
                signer: actor.id.clone(),
                team: actor.team.clone(),
                payload_commitment: v.payload_commitment,
                col_epochs: st.col_epochs.clone(),
            };
            let mut next_sigs: BTreeSet<ApprovalSig> = v
                .approvals
                .iter()
                .filter(|s| s.signer != actor.id)
                .cloned()
                .collect();
            next_sigs.insert(sig);

            let blast = st
                .term_blast
                .get(&v.term_id)
                .copied()
                .unwrap_or(BlastRadius::Standard);
            if !has_quorum(
                &next_sigs,
                &v.payload_commitment,
                &v.referenced_cols,
                blast,
                &st.col_epochs,
                &st.principals,
                &st.policy,
            ) {
                return Err(Rejection::QuorumNotMet);
            }

            let commitment = v.payload_commitment;
            let mut reinstated = v.clone();
            reinstated.status = VersionStatus::Active;
            reinstated.approvals = next_sigs;

            let mut superseded = supersede_governed(&st.versions, &v.term_id, &v.scope, *vid, true);
            superseded.insert(*vid, reinstated);

            let mut next = st.clone();
            next.versions = superseded;
            Ok(append_log(next, cmd, commitment))
        }

        CmdOp::ApplySchemaDiff(changed_cols) => {
            if changed_cols.is_empty()
                || !changed_cols.iter().all(|c| st.col_epochs.contains_key(c))
            {
                return Err(Rejection::InvalidTransition);
            }
            let mut next = st.clone();
            for c in changed_cols {
                if let Some(ep) = next.col_epochs.get_mut(c) {
                    *ep += 1;
                }
            }
            for v in next.versions.values_mut() {
                let touches = !v.referenced_cols.is_disjoint(changed_cols);
                let live_or_review =
                    matches!(v.status, VersionStatus::Active | VersionStatus::InReview);
                if touches && live_or_review {
                    v.status = VersionStatus::Drifted;
                }
            }
            Ok(append_log(
                next,
                cmd,
                PayloadCommitment::Symbolic(changed_cols.len() as i64),
            ))
        }

        CmdOp::ApproveTermErasure(term_id) => {
            if !st.term_blast.contains_key(term_id) {
                return Err(Rejection::UnknownTerm);
            }
            if st.erased_terms.contains(term_id) {
                return Err(Rejection::TermErased);
            }
            let empty = BTreeSet::new();
            let existing = st.pending_term_erasures.get(term_id).unwrap_or(&empty);
            let active_admins = live_erasure_approvers(st, existing, &actor.id);

            let mut next = st.clone();
            next.pending_term_erasures
                .insert(term_id.clone(), active_admins.clone());

            if active_admins.len() >= 2 {
                for v in next.versions.values_mut() {
                    if &v.term_id == term_id {
                        v.status = VersionStatus::Erased;
                        v.readable_payload = PayloadOpt::Erased;
                    }
                }
                let ckpt_seq = st.log_len + 1;
                next.term_keys.insert(term_id.clone(), KeyStatus::Revoked);
                next.erased_terms.insert(term_id.clone());
                next.erasure_checkpoints.insert(term_id.clone(), ckpt_seq);
            }
            Ok(append_log(next, cmd, PayloadCommitment::Symbolic(0)))
        }

        CmdOp::ApproveSourceErasure(source_id) => {
            if !st.source_keys.contains_key(source_id) {
                return Err(Rejection::UnknownSource);
            }
            if st.erased_sources.contains(source_id) {
                return Err(Rejection::SourceErased);
            }
            let empty = BTreeSet::new();
            let existing = st.pending_source_erasures.get(source_id).unwrap_or(&empty);
            let active_admins = live_erasure_approvers(st, existing, &actor.id);

            let mut next = st.clone();
            next.pending_source_erasures
                .insert(source_id.clone(), active_admins.clone());

            if active_admins.len() >= 2 {
                for v in next.versions.values_mut() {
                    if &v.source_id == source_id && v.tier != Tier::Certified {
                        v.status = VersionStatus::Erased;
                        v.readable_payload = PayloadOpt::Erased;
                    }
                }
                next.source_keys
                    .insert(source_id.clone(), KeyStatus::Revoked);
                next.erased_sources.insert(source_id.clone());
            }
            Ok(append_log(next, cmd, PayloadCommitment::Symbolic(0)))
        }

        CmdOp::RevokePrincipal(target_id) => {
            if !st.principals.contains_key(target_id) || st.policy.revoked.contains(target_id) {
                return Err(Rejection::InvalidTransition);
            }
            let mut next = st.clone();
            next.policy.policy_epoch += 1;
            next.policy.revoked.insert(target_id.clone());
            let ep = next.policy.policy_epoch;
            Ok(append_log(next, cmd, PayloadCommitment::Symbolic(ep)))
        }

        CmdOp::SetAnalystDraftPolicy(allow_draft) => {
            let mut next = st.clone();
            next.policy.policy_epoch += 1;
            next.policy.analyst_allows_draft = *allow_draft;
            let ep = next.policy.policy_epoch;
            Ok(append_log(next, cmd, PayloadCommitment::Symbolic(ep)))
        }

        CmdOp::ActivatePolicyBundle(bundle_hash) => {
            // Admin-only whatever the bundle in force says, so a permissive bundle cannot hand
            // control of the policy itself to another role.
            if !command_authorized(st, &cmd.actor_id, &cmd.op) {
                return Err(Rejection::Unauthorized);
            }
            if !bundle_hash.is_valid_proposal_commitment() || *bundle_hash == st.policy.bundle_hash
            {
                return Err(Rejection::InvalidTransition);
            }
            let mut next = st.clone();
            next.policy.policy_epoch += 1;
            next.policy.bundle_hash = *bundle_hash;
            let ep = next.policy.policy_epoch;
            Ok(append_log(next, cmd, PayloadCommitment::Symbolic(ep)))
        }
    }
}

fn apply_propose(
    st: &CoreState,
    cmd: &Command,
    actor: &Principal,
    p: &ProposalParams,
    tier: Tier,
) -> Result<(CoreState, LogEntry), Rejection> {
    if !st.term_blast.contains_key(&p.term_id) {
        return Err(Rejection::UnknownTerm);
    }
    if st.erased_terms.contains(&p.term_id)
        || st.term_keys.get(&p.term_id) == Some(&KeyStatus::Revoked)
    {
        return Err(Rejection::TermErased);
    }
    if !st.source_keys.contains_key(&p.source_id) {
        return Err(Rejection::UnknownSource);
    }
    if st.erased_sources.contains(&p.source_id)
        || st.source_keys.get(&p.source_id) == Some(&KeyStatus::Revoked)
    {
        return Err(Rejection::SourceErased);
    }
    if !p
        .referenced_cols
        .iter()
        .all(|c| st.col_epochs.contains_key(c))
        || !p.payload_commitment.is_valid_proposal_commitment()
    {
        return Err(Rejection::InvalidTransition);
    }

    let vid = st.next_ver_id;
    let ver = TermVersion {
        ver_id: vid,
        term_id: p.term_id.clone(),
        scope: p.scope.clone(),
        tier,
        status: VersionStatus::Active,
        proposer: actor.id.clone(),
        source_id: p.source_id.clone(),
        payload_commitment: p.payload_commitment,
        readable_payload: PayloadOpt::Present(p.payload_commitment),
        referenced_cols: p.referenced_cols.clone(),
        attested_cols: st.col_epochs.clone(),
        approvals: BTreeSet::new(),
    };

    let mut next = st.clone();
    if tier == Tier::SourceAnchored {
        next.versions = supersede_governed(&st.versions, &p.term_id, &p.scope, vid, false);
    }
    next.versions.insert(vid, ver);
    next.next_ver_id = vid + 1;
    Ok(append_log(next, cmd, p.payload_commitment))
}

fn best_active_vid_in_scope(
    st: &CoreState,
    term_id: &str,
    scope: &Scope,
    min_rank: u8,
) -> Option<i64> {
    let mut best_vid: Option<i64> = None;
    for (&vid, v) in &st.versions {
        let eligible = v.term_id == term_id
            && &v.scope == scope
            && v.status == VersionStatus::Active
            && v.readable_payload != PayloadOpt::Erased
            && v.tier.rank() >= min_rank;
        if !eligible {
            continue;
        }
        match best_vid {
            None => best_vid = Some(vid),
            Some(cur_vid) => {
                let cur = &st.versions[&cur_vid];
                let r_new = v.tier.rank();
                let r_cur = cur.tier.rank();
                if r_new > r_cur || (r_new == r_cur && vid > cur_vid) {
                    best_vid = Some(vid);
                }
            }
        }
    }
    best_vid
}

fn has_any_non_erased_version(st: &CoreState, term_id: &str) -> bool {
    st.versions.values().any(|v| {
        v.term_id == term_id
            && !matches!(v.status, VersionStatus::Erased | VersionStatus::Rejected)
            && v.readable_payload != PayloadOpt::Erased
    })
}

fn has_drifted_certified_in_scope(st: &CoreState, term_id: &str, scope: &Scope) -> bool {
    st.versions.values().any(|v| {
        v.term_id == term_id
            && &v.scope == scope
            && v.tier == Tier::Certified
            && matches!(v.status, VersionStatus::Drifted | VersionStatus::InReview)
            && v.has_drifted(&st.col_epochs)
    })
}

/// Server-side read evaluation (`serve_term` in `spec/glossary_core.qnt`) using the default Cedar engine.
pub fn serve_term(st: &CoreState, caller_id: &str, term_id: &str) -> ReadOutcome {
    serve_term_with_engine(st, caller_id, term_id, CedarEngine::global_default())
}

/// Server-side read evaluation parameterized by a compiled [`CedarEngine`].
pub fn serve_term_with_engine(
    st: &CoreState,
    caller_id: &str,
    term_id: &str,
    cedar: &CedarEngine,
) -> ReadOutcome {
    let Some(caller) = st.principals.get(caller_id) else {
        return ReadOutcome::DeniedPrincipal;
    };
    if st.policy.revoked.contains(caller_id) {
        return ReadOutcome::DeniedPrincipal;
    }
    if !st.term_blast.contains_key(term_id) {
        return ReadOutcome::NotFound;
    }
    if st.erased_terms.contains(term_id) || st.term_keys.get(term_id) == Some(&KeyStatus::Revoked) {
        return ReadOutcome::Erased;
    }

    let floor = cedar.min_tier_for_principal(&st.policy, caller);
    let team_vid = if caller.home_scope != Scope::Org {
        best_active_vid_in_scope(st, term_id, &caller.home_scope, floor)
    } else {
        None
    };

    let team_has_certified = team_vid.is_some_and(|vid| st.versions[&vid].tier == Tier::Certified);
    let team_drifted_block = caller.home_scope != Scope::Org
        && !team_has_certified
        && has_drifted_certified_in_scope(st, term_id, &caller.home_scope);

    if team_drifted_block {
        // Never silently fall back to OrgScope when a team's Certified override has drifted.
        return ReadOutcome::NotCertified;
    }

    // A team version overrides the org default only at the same or a higher tier, so an
    // unreviewed team Draft or SourceAnchored version never shadows an org Certified one.
    let org_vid = best_active_vid_in_scope(st, term_id, &Scope::Org, floor);
    let team_wins = match (team_vid, org_vid) {
        (Some(tv), Some(ov)) => st.versions[&tv].tier.rank() >= st.versions[&ov].tier.rank(),
        (Some(_), None) => true,
        (None, _) => false,
    };

    let chosen_vid = if team_wins { team_vid } else { org_vid };
    let Some(vid) = chosen_vid else {
        return if has_any_non_erased_version(st, term_id) {
            ReadOutcome::NotCertified
        } else {
            ReadOutcome::NotFound
        };
    };

    let v = &st.versions[&vid];
    match v.readable_payload {
        PayloadOpt::Present(payload) => ReadOutcome::Served(ServedVersion {
            ver_id: v.ver_id,
            tier: v.tier,
            scope: v.scope.clone(),
            payload,
            checkpoint_seq: st.log_len,
        }),
        PayloadOpt::Erased => ReadOutcome::Erased,
    }
}

/// Deterministic event-sourcing replay under the default Cedar policy (`log_replays` in `spec/glossary_invariants.qnt`).
pub fn replay_log(initial: &CoreState, entries: &[LogEntry]) -> Result<CoreState, ReplayError> {
    replay_log_with_schedule(initial, entries, &CedarPolicySchedule::default())
}

/// Deterministic event-sourcing replay evaluating each logged command under the historical
/// [`CedarEngine`] that was in force at `entry.body.seq`.
pub fn replay_log_with_schedule(
    initial: &CoreState,
    entries: &[LogEntry],
    policy_schedule: &CedarPolicySchedule,
) -> Result<CoreState, ReplayError> {
    let mut st = initial.clone();
    let mut prev_epoch = initial.lease_epoch;

    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = st.log_len + 1;
        if entry.body.seq != expected_seq {
            return Err(ReplayError::NonContiguousSeq {
                index: idx,
                expected: expected_seq,
                actual: entry.body.seq,
            });
        }
        if idx > 0 && entry.body.lease_epoch < prev_epoch {
            return Err(ReplayError::LeaseEpochRegression {
                seq: entry.body.seq,
                prev_epoch,
                actual_epoch: entry.body.lease_epoch,
            });
        }
        if entry.prev_hash != st.head_hash {
            return Err(ReplayError::PrevHashMismatch {
                seq: entry.body.seq,
            });
        }
        let computed_hash = next_entry_hash(entry.prev_hash, &entry.body);
        if entry.entry_hash != computed_hash {
            return Err(ReplayError::EntryHashMismatch {
                seq: entry.body.seq,
            });
        }

        st.lease_holder = entry.body.writer_id.clone();
        st.lease_epoch = entry.body.lease_epoch;
        prev_epoch = entry.body.lease_epoch;

        let cmd = Command {
            writer_id: entry.body.writer_id.clone(),
            lease_epoch: entry.body.lease_epoch,
            expected_prev_hash: st.head_hash,
            actor_id: entry.body.actor_id.clone(),
            op: entry.body.op.clone(),
        };

        let engine_at_seq = policy_schedule.engine_at_seq(entry.body.seq);
        if !engine_at_seq.is_in_force(&st.policy) {
            return Err(ReplayError::PolicyBundleMismatch {
                seq: entry.body.seq,
            });
        }
        let (next_st, replayed_entry) =
            apply_with_engine(&st, &cmd, engine_at_seq).map_err(|reason| {
                ReplayError::CommandRejected {
                    seq: entry.body.seq,
                    reason,
                }
            })?;
        if replayed_entry.body.payload_commitment != entry.body.payload_commitment
            || replayed_entry.entry_hash != entry.entry_hash
        {
            return Err(ReplayError::CommitmentMismatch {
                seq: entry.body.seq,
            });
        }
        st = next_st;
    }

    Ok(st)
}

// ---------------------------------------------------------------------------
// Executable state invariants (spec/glossary_invariants.qnt & glossary_model.qnt)
// ---------------------------------------------------------------------------

/// Verify all state invariants on `st`, returning `Err(invariant_name)` if any fails.
pub fn check_state_invariants(st: &CoreState) -> Result<(), &'static str> {
    // 1. UniqueCertified: at most one active Certified version per (term, scope).
    let mut active_certified = BTreeSet::new();
    for v in st.versions.values() {
        if v.is_active_certified() && !active_certified.insert((v.term_id.clone(), v.scope.clone()))
        {
            return Err("UniqueCertified");
        }
    }

    // 2. HumanCertifies: every Certified version has a valid human steward quorum.
    for v in st.versions.values() {
        if v.tier == Tier::Certified {
            let sigs: Vec<&ApprovalSig> = v
                .approvals
                .iter()
                .filter(|s| {
                    st.principals.get(&s.signer).is_some_and(|p| {
                        p.is_human
                            && p.role == Role::Steward
                            && s.payload_commitment == v.payload_commitment
                    })
                })
                .collect();
            let blast = st
                .term_blast
                .get(&v.term_id)
                .copied()
                .unwrap_or(BlastRadius::Standard);
            let ok = match blast {
                BlastRadius::Standard => !sigs.is_empty(),
                BlastRadius::High => sigs.iter().any(|s1| {
                    sigs.iter().any(|s2| {
                        s1.signer != s2.signer
                            && s1.team != Team::NoTeam
                            && s2.team != Team::NoTeam
                            && s1.team != s2.team
                    })
                }),
            };
            if !ok {
                return Err("HumanCertifies");
            }
        }
    }

    // 3. DriftBlocksCertified: drifted versions are never Active and never served.
    for v in st.versions.values() {
        if v.has_drifted(&st.col_epochs) {
            if v.status == VersionStatus::Active {
                return Err("DriftBlocksCertified");
            }
            for caller_id in st.principals.keys() {
                if let ReadOutcome::Served(s) = serve_term(st, caller_id, &v.term_id)
                    && s.ver_id == v.ver_id
                {
                    return Err("DriftBlocksCertified");
                }
            }
        }
    }

    // 4. AuthorizedTransitions (read-side + revoked denials).
    for (caller_id, p) in &st.principals {
        for term_id in st.term_blast.keys() {
            let out = serve_term(st, caller_id, term_id);
            if st.policy.revoked.contains(caller_id) && out != ReadOutcome::DeniedPrincipal {
                return Err("AuthorizedTransitions(revoked_read)");
            }
            if let ReadOutcome::Served(s) = out {
                match p.role {
                    Role::RegulatedAgent
                        if s.tier != Tier::Certified
                            || !st.versions[&s.ver_id].is_active_certified() =>
                    {
                        return Err("AuthorizedTransitions(regulated_tier)");
                    }
                    Role::AnalystAgent if !st.policy.analyst_allows_draft && s.tier.rank() < 2 => {
                        return Err("AuthorizedTransitions(analyst_tier)");
                    }
                    _ => {}
                }
            }
        }
    }

    // 5. ErasureIsFinal: erased terms and sources wipe payloads and keys and never serve payloads.
    for t in &st.erased_terms {
        if st.term_keys.get(t) != Some(&KeyStatus::Revoked)
            || !st.erasure_checkpoints.contains_key(t)
        {
            return Err("ErasureIsFinal(term_key)");
        }
        for v in st.versions.values() {
            if &v.term_id == t
                && (v.status != VersionStatus::Erased || v.readable_payload != PayloadOpt::Erased)
            {
                return Err("ErasureIsFinal(term_versions)");
            }
        }
        for caller_id in st.principals.keys() {
            if !matches!(
                serve_term(st, caller_id, t),
                ReadOutcome::Erased | ReadOutcome::DeniedPrincipal
            ) {
                return Err("ErasureIsFinal(term_read)");
            }
        }
    }
    for src in &st.erased_sources {
        if st.source_keys.get(src) != Some(&KeyStatus::Revoked) {
            return Err("ErasureIsFinal(source_key)");
        }
        for v in st.versions.values() {
            if &v.source_id == src
                && v.tier != Tier::Certified
                && (v.status != VersionStatus::Erased || v.readable_payload != PayloadOpt::Erased)
            {
                return Err("ErasureIsFinal(source_versions)");
            }
        }
    }

    // 6. LogMonotonic: contiguous 1..=log_len, valid prev_hash/entry_hash chain, monotonic lease_epoch.
    if st.log_len == 0 {
        if !st.log_entries.is_empty() || st.head_hash != GENESIS_HASH {
            return Err("LogMonotonic(empty)");
        }
    } else {
        if st.log_entries.len() as i64 != st.log_len {
            return Err("LogMonotonic(len)");
        }
        let mut expected_prev = GENESIS_HASH;
        let mut prev_epoch = 1;
        for seq in 1..=st.log_len {
            let Some(e) = st.log_entries.get(&seq) else {
                return Err("LogMonotonic(contiguous)");
            };
            if e.body.seq != seq
                || e.prev_hash != expected_prev
                || e.entry_hash != next_entry_hash(expected_prev, &e.body)
                || e.body.lease_epoch < prev_epoch
                || e.body.lease_epoch > st.lease_epoch
            {
                return Err("LogMonotonic(chain)");
            }
            expected_prev = e.entry_hash;
            prev_epoch = e.body.lease_epoch;
        }
        if st.head_hash != expected_prev {
            return Err("LogMonotonic(head)");
        }
    }

    // 7. CertifiedNotShadowed: active OrgScope Certified version is never shadowed by a lower tier.
    for v in st.versions.values() {
        if v.scope == Scope::Org && v.is_active_certified() {
            for caller_id in st.principals.keys() {
                if let ReadOutcome::Served(s) = serve_term(st, caller_id, &v.term_id)
                    && s.tier != Tier::Certified
                {
                    return Err("CertifiedNotShadowed");
                }
            }
        }
    }

    // 8. SingleCertifiedLineage: at most one Certified version in {Active, InReview, Drifted} per (term, scope).
    let mut certified_lineage = BTreeSet::new();
    for v in st.versions.values() {
        if v.tier == Tier::Certified
            && matches!(
                v.status,
                VersionStatus::Active | VersionStatus::InReview | VersionStatus::Drifted
            )
            && !certified_lineage.insert((v.term_id.clone(), v.scope.clone()))
        {
            return Err("SingleCertifiedLineage");
        }
    }

    // 9. TwoPersonErasure: every erased term and source has >= 2 distinct human admin approvals.
    let two_admins = |pending: &BTreeMap<String, BTreeSet<String>>, id: &str| -> bool {
        pending.get(id).is_some_and(|approvers| {
            approvers.len() >= 2
                && approvers.iter().all(|aid| {
                    st.principals
                        .get(aid)
                        .is_some_and(|p| p.is_human && p.role == Role::Admin)
                })
        })
    };
    for t in &st.erased_terms {
        if !two_admins(&st.pending_term_erasures, t) {
            return Err("TwoPersonErasure(term)");
        }
    }
    for src in &st.erased_sources {
        if !two_admins(&st.pending_source_erasures, src) {
            return Err("TwoPersonErasure(source)");
        }
    }

    // 11. PolicyBundleLogged: the bundle in force is the one the latest logged activation named.
    let last_activated = st.log_entries.values().rev().find_map(|e| match e.body.op {
        CmdOp::ActivatePolicyBundle(h) => Some(h),
        _ => None,
    });
    if last_activated.is_some_and(|h| h != st.policy.bundle_hash) {
        return Err("PolicyBundleLogged");
    }

    Ok(())
}

/// Check that an accepted command also passes the independent role table from `spec/glossary_invariants.qnt`.
pub fn check_transition_authorized(before: &CoreState, cmd: &Command) -> bool {
    command_authorized(before, &cmd.actor_id, &cmd.op)
}
