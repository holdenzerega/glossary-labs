//! Quint Informal Trace Format (`.itf.json`) parser and step-for-step model-based
//! equivalence verifier against `spec/glossary_model.qnt`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::AddAssign;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;

use ed25519_dalek::SigningKey;
use serde_json::Value;

use crate::kernel::{
    acquire_lease, apply, check_state_invariants, check_transition_authorized, replay_log,
    serve_term,
};
use crate::policy::{CedarEngine, command_authorized};
use crate::receipt::{ReadReceipt, SnapshotMerkleTree, verify_receipt_offline};
use crate::types::{
    ApprovalSig, BlastRadius, CmdOp, Command, CoreState, Digest, KeyStatus, LogBody, LogEntry,
    PayloadCommitment, PayloadOpt, PolicyState, Principal, ProposalParams, ReadOutcome, Rejection,
    Role, Scope, Team, TermVersion, Tier, VersionStatus, compute_chain_hash,
};

#[derive(Debug, thiserror::Error)]
pub enum ItfError {
    #[error("I/O error reading ITF trace {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("JSON parse error in ITF trace: {0}")]
    Json(#[from] serde_json::Error),
    #[error("malformed ITF value at {ctx}: {detail}")]
    Decode { ctx: &'static str, detail: String },
    #[error("step {step_idx} mismatch: {detail}")]
    StepMismatch { step_idx: usize, detail: String },
}

/// Aggregated statistics and witness coverage across replayed Quint ITF traces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayStats {
    pub traces: usize,
    pub steps: usize,
    pub accepted_commands: usize,
    pub rejected_commands: usize,
    pub lease_failovers: usize,
    pub fenced_rejections: usize,
    pub read_checks: usize,
    pub receipts_verified: usize,
    pub reaches_high_blast_certified: usize,
    pub reaches_certified_superseded: usize,
    pub reaches_certified_drifted: usize,
    pub reaches_certified_erased: usize,
    pub reaches_certified_deprecated: usize,
    pub reaches_source_erased: usize,
    pub reaches_policy_bundle_activated: usize,
}

impl AddAssign for ReplayStats {
    fn add_assign(&mut self, rhs: Self) {
        self.traces += rhs.traces;
        self.steps += rhs.steps;
        self.accepted_commands += rhs.accepted_commands;
        self.rejected_commands += rhs.rejected_commands;
        self.lease_failovers += rhs.lease_failovers;
        self.fenced_rejections += rhs.fenced_rejections;
        self.read_checks += rhs.read_checks;
        self.receipts_verified += rhs.receipts_verified;
        self.reaches_high_blast_certified += rhs.reaches_high_blast_certified;
        self.reaches_certified_superseded += rhs.reaches_certified_superseded;
        self.reaches_certified_drifted += rhs.reaches_certified_drifted;
        self.reaches_certified_erased += rhs.reaches_certified_erased;
        self.reaches_certified_deprecated += rhs.reaches_certified_deprecated;
        self.reaches_source_erased += rhs.reaches_source_erased;
        self.reaches_policy_bundle_activated += rhs.reaches_policy_bundle_activated;
    }
}

impl ReplayStats {
    /// Check that all seven reachability witnesses from `spec/glossary_model.qnt` were observed.
    pub fn all_model_witnesses_reached(&self) -> bool {
        self.reaches_high_blast_certified > 0
            && self.reaches_certified_superseded > 0
            && self.reaches_certified_drifted > 0
            && self.reaches_certified_erased > 0
            && self.reaches_certified_deprecated > 0
            && self.reaches_source_erased > 0
            && self.reaches_policy_bundle_activated > 0
    }
}

#[derive(Debug)]
enum TraceStep {
    Init,
    LeaseFailover(String),
    Command {
        cmd: Box<Command>,
        authorized: bool,
        accepted: bool,
        rejection: Option<Rejection>,
    },
}

struct ParsedTraceState {
    core: CoreState,
    last_step: TraceStep,
}

/// Replay and verify every `.itf.json` trace in `dir` in parallel across `worker_threads`.
pub fn verify_itf_dir_parallel(dir: &Path, worker_threads: usize) -> Result<ReplayStats, ItfError> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|source| ItfError::Io {
            path: dir.to_path_buf(),
            source,
        })?
        .filter_map(|res| res.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".itf.json"))
        })
        .collect();
    files.sort();

    let workers = worker_threads.max(1).min(files.len().max(1));
    let chunk_size = files.len().div_ceil(workers).max(1);
    let total = Mutex::new(ReplayStats::default());
    let first_err: Mutex<Option<ItfError>> = Mutex::new(None);

    thread::scope(|scope| {
        for chunk in files.chunks(chunk_size) {
            let total_ref = &total;
            let err_ref = &first_err;
            scope.spawn(move || {
                let mut local = ReplayStats::default();
                for path in chunk {
                    if err_ref.lock().unwrap().is_some() {
                        return;
                    }
                    match verify_itf_trace_file(path) {
                        Ok(st) => local += st,
                        Err(e) => {
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            return;
                        }
                    }
                }
                *total_ref.lock().unwrap() += local;
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }
    Ok(total.into_inner().unwrap())
}

/// Replay a single `.itf.json` file step-for-step against the Rust core.
pub fn verify_itf_trace_file(path: &Path) -> Result<ReplayStats, ItfError> {
    let raw = fs::read_to_string(path).map_err(|source| ItfError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    verify_itf_trace_str(&raw).map_err(|e| match e {
        ItfError::StepMismatch { step_idx, detail } => ItfError::StepMismatch {
            step_idx,
            detail: format!("{} (in {})", detail, path.display()),
        },
        other => other,
    })
}

/// Parse a Quint `.itf.json` string and verify step-for-step equivalence with `glossary_core`.
pub fn verify_itf_trace_str(json_str: &str) -> Result<ReplayStats, ItfError> {
    let root: Value = serde_json::from_str(json_str)?;
    let states_arr = root
        .get("states")
        .and_then(Value::as_array)
        .ok_or_else(|| ItfError::Decode {
            ctx: "root.states",
            detail: "missing states array".to_string(),
        })?;

    if states_arr.is_empty() {
        return Err(ItfError::Decode {
            ctx: "root.states",
            detail: "ITF trace contains zero states".to_string(),
        });
    }

    let mut stats = ReplayStats {
        traces: 1,
        ..ReplayStats::default()
    };

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key();

    let s0 = parse_trace_state(&states_arr[0])?;
    if !matches!(s0.last_step, TraceStep::Init) {
        return Err(ItfError::StepMismatch {
            step_idx: 0,
            detail: format!("expected InitStep at state 0, got {:?}", s0.last_step),
        });
    }
    let initial_core = s0.core.clone();
    let mut rust_core = s0.core;

    check_state_invariants(&rust_core).map_err(|inv| ItfError::StepMismatch {
        step_idx: 0,
        detail: format!("initial invariant failed: {inv}"),
    })?;

    let mut seen_high_blast_cert = false;
    let mut seen_superseded = false;
    let mut seen_drifted = false;
    let mut seen_erased = false;
    let mut seen_deprecated = false;
    let mut seen_source_erased = false;
    let mut seen_policy_bundle_activated = false;

    for (idx, raw_state) in states_arr.iter().enumerate().skip(1) {
        let parsed = parse_trace_state(raw_state)?;
        stats.steps += 1;

        match parsed.last_step {
            TraceStep::Init => {
                return Err(ItfError::StepMismatch {
                    step_idx: idx,
                    detail: "unexpected InitStep after state 0".to_string(),
                });
            }
            TraceStep::LeaseFailover(new_writer) => {
                stats.lease_failovers += 1;
                rust_core = acquire_lease(&rust_core, &new_writer);
                if rust_core != parsed.core {
                    return Err(ItfError::StepMismatch {
                        step_idx: idx,
                        detail: "CoreState diverged after LeaseFailoverStep".to_string(),
                    });
                }
            }
            TraceStep::Command {
                cmd,
                authorized,
                accepted,
                rejection,
            } => {
                let rust_authorized = command_authorized(&rust_core, &cmd.actor_id, &cmd.op);
                if rust_authorized != authorized {
                    return Err(ItfError::StepMismatch {
                        step_idx: idx,
                        detail: format!(
                            "command_authorized mismatch for actor={} op={:?}: rust={rust_authorized} quint={authorized}",
                            cmd.actor_id, cmd.op
                        ),
                    });
                }

                match apply(&rust_core, &cmd) {
                    Ok((next_st, _entry)) => {
                        if !accepted || rejection.is_some() {
                            return Err(ItfError::StepMismatch {
                                step_idx: idx,
                                detail: format!(
                                    "Rust accepted {:?}, but Quint expected accepted={accepted} rejection={rejection:?}",
                                    cmd
                                ),
                            });
                        }
                        if !check_transition_authorized(&rust_core, &cmd) {
                            return Err(ItfError::StepMismatch {
                                step_idx: idx,
                                detail: "accepted command violated independent role table"
                                    .to_string(),
                            });
                        }
                        stats.accepted_commands += 1;
                        rust_core = next_st;
                    }
                    Err(rust_rej) => {
                        if accepted || rejection != Some(rust_rej) {
                            return Err(ItfError::StepMismatch {
                                step_idx: idx,
                                detail: format!(
                                    "rejection mismatch on {:?}: rust=Err({rust_rej:?}) quint=(accepted={accepted}, rejection={rejection:?})",
                                    cmd
                                ),
                            });
                        }
                        stats.rejected_commands += 1;
                        if rust_rej == Rejection::FencedOut {
                            stats.fenced_rejections += 1;
                        }
                    }
                }

                if rust_core != parsed.core {
                    return Err(ItfError::StepMismatch {
                        step_idx: idx,
                        detail: diff_core_summary(&rust_core, &parsed.core),
                    });
                }
            }
        }

        check_state_invariants(&rust_core).map_err(|inv| ItfError::StepMismatch {
            step_idx: idx,
            detail: format!("invariant {inv} failed at step {idx}"),
        })?;

        // Probe reads across all principals and terms, and issue + verify an offline Merkle receipt
        // whenever a served outcome is observed on an accepted step.
        let mut sample_served = None;
        for caller_id in rust_core.principals.keys() {
            for term_id in rust_core.term_blast.keys() {
                let outcome = serve_term(&rust_core, caller_id, term_id);
                stats.read_checks += 1;
                if sample_served.is_none()
                    && let ReadOutcome::Served(s) = outcome
                {
                    sample_served = Some((caller_id.clone(), s));
                }
            }
        }

        if let Some((caller_id, served)) = sample_served {
            let tree = SnapshotMerkleTree::from_core_state("itf_tenant", &rust_core);
            let receipt = ReadReceipt::issue(
                "itf_tenant",
                &rust_core,
                &tree,
                CedarEngine::global_default(),
                &caller_id,
                served.scope.clone(),
                &[served],
                1_798_000_000_000,
                None,
                &signing_key,
            )
            .map_err(|e| ItfError::StepMismatch {
                step_idx: idx,
                detail: format!("failed to issue Merkle receipt: {e}"),
            })?;
            verify_receipt_offline(&receipt, &verifying_key, tree.root()).map_err(|e| {
                ItfError::StepMismatch {
                    step_idx: idx,
                    detail: format!("offline Merkle receipt verification failed: {e}"),
                }
            })?;
            stats.receipts_verified += 1;
        }

        // Update trace-level witness flags (`Reaches*` in `spec/glossary_model.qnt`).
        for v in rust_core.versions.values() {
            if rust_core.term_blast.get(&v.term_id) == Some(&BlastRadius::High)
                && v.is_active_certified()
            {
                seen_high_blast_cert = true;
            }
            if v.tier == Tier::Certified {
                match v.status {
                    VersionStatus::Superseded => seen_superseded = true,
                    VersionStatus::Drifted => seen_drifted = true,
                    VersionStatus::Erased => seen_erased = true,
                    VersionStatus::Deprecated => seen_deprecated = true,
                    _ => {}
                }
            }
        }
        if !rust_core.erased_sources.is_empty() {
            seen_source_erased = true;
        }
        if rust_core.policy.bundle_hash != initial_core.policy.bundle_hash {
            seen_policy_bundle_activated = true;
        }
    }

    // End-of-trace log-replay equivalence check (`log_replays` in `spec/glossary_invariants.qnt`).
    let entries: Vec<LogEntry> = rust_core.log_entries.values().cloned().collect();
    let mut replayed = replay_log(&initial_core, &entries).map_err(|e| ItfError::StepMismatch {
        step_idx: states_arr.len() - 1,
        detail: format!("replay_log failed at end of trace: {e}"),
    })?;
    replayed.lease_holder = rust_core.lease_holder.clone();
    replayed.lease_epoch = rust_core.lease_epoch;
    if replayed != rust_core {
        return Err(ItfError::StepMismatch {
            step_idx: states_arr.len() - 1,
            detail: "replayed state from log entries diverged from final CoreState".to_string(),
        });
    }

    stats.reaches_high_blast_certified = usize::from(seen_high_blast_cert);
    stats.reaches_certified_superseded = usize::from(seen_superseded);
    stats.reaches_certified_drifted = usize::from(seen_drifted);
    stats.reaches_certified_erased = usize::from(seen_erased);
    stats.reaches_certified_deprecated = usize::from(seen_deprecated);
    stats.reaches_source_erased = usize::from(seen_source_erased);
    stats.reaches_policy_bundle_activated = usize::from(seen_policy_bundle_activated);

    Ok(stats)
}

fn diff_core_summary(rust_st: &CoreState, quint_st: &CoreState) -> String {
    let mut diffs = Vec::new();
    if rust_st.lease_holder != quint_st.lease_holder || rust_st.lease_epoch != quint_st.lease_epoch
    {
        diffs.push("lease");
    }
    if rust_st.policy != quint_st.policy {
        diffs.push("policy");
    }
    if rust_st.term_keys != quint_st.term_keys || rust_st.source_keys != quint_st.source_keys {
        diffs.push("keys");
    }
    if rust_st.erased_terms != quint_st.erased_terms
        || rust_st.erased_sources != quint_st.erased_sources
        || rust_st.pending_term_erasures != quint_st.pending_term_erasures
        || rust_st.pending_source_erasures != quint_st.pending_source_erasures
        || rust_st.erasure_checkpoints != quint_st.erasure_checkpoints
    {
        diffs.push("erasures");
    }
    if rust_st.col_epochs != quint_st.col_epochs {
        diffs.push("col_epochs");
    }
    if rust_st.versions != quint_st.versions || rust_st.next_ver_id != quint_st.next_ver_id {
        diffs.push("versions");
    }
    if rust_st.log_len != quint_st.log_len
        || rust_st.head_hash != quint_st.head_hash
        || rust_st.log_entries != quint_st.log_entries
    {
        diffs.push("log");
    }
    format!("CoreState field mismatch in [{}]", diffs.join(", "))
}

// ---------------------------------------------------------------------------
// Quint ITF JSON decoders
// ---------------------------------------------------------------------------

fn field<'a>(v: &'a Value, key: &str, ctx: &'static str) -> Result<&'a Value, ItfError> {
    v.get(key).ok_or_else(|| ItfError::Decode {
        ctx,
        detail: format!("missing field '{key}'"),
    })
}

fn parse_str(v: &Value, ctx: &'static str) -> Result<String, ItfError> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| ItfError::Decode {
            ctx,
            detail: format!("expected string, got {v}"),
        })
}

fn parse_bool(v: &Value, ctx: &'static str) -> Result<bool, ItfError> {
    v.as_bool().ok_or_else(|| ItfError::Decode {
        ctx,
        detail: format!("expected bool, got {v}"),
    })
}

fn parse_i64(v: &Value, ctx: &'static str) -> Result<i64, ItfError> {
    if let Some(n) = v.as_i64() {
        return Ok(n);
    }
    if let Some(s) = v.get("#bigint").and_then(Value::as_str) {
        return s.parse::<i64>().map_err(|e| ItfError::Decode {
            ctx,
            detail: format!("invalid #bigint '{s}': {e}"),
        });
    }
    Err(ItfError::Decode {
        ctx,
        detail: format!("expected int/#bigint, got {v}"),
    })
}

fn parse_set<'a>(v: &'a Value, ctx: &'static str) -> Result<&'a [Value], ItfError> {
    v.get("#set")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| ItfError::Decode {
            ctx,
            detail: format!("expected #set, got {v}"),
        })
}

fn parse_map<'a>(v: &'a Value, ctx: &'static str) -> Result<&'a [Value], ItfError> {
    v.get("#map")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| ItfError::Decode {
            ctx,
            detail: format!("expected #map, got {v}"),
        })
}

fn parse_variant<'a>(v: &'a Value, ctx: &'static str) -> Result<(&'a str, &'a Value), ItfError> {
    let tag = v
        .get("tag")
        .and_then(Value::as_str)
        .ok_or_else(|| ItfError::Decode {
            ctx,
            detail: format!("expected variant tag, got {v}"),
        })?;
    let val = v.get("value").unwrap_or(&Value::Null);
    Ok((tag, val))
}

fn parse_str_set(v: &Value, ctx: &'static str) -> Result<BTreeSet<String>, ItfError> {
    parse_set(v, ctx)?
        .iter()
        .map(|elem| parse_str(elem, ctx))
        .collect()
}

fn parse_str_i64_map(v: &Value, ctx: &'static str) -> Result<BTreeMap<String, i64>, ItfError> {
    let mut out = BTreeMap::new();
    for pair in parse_map(v, ctx)? {
        let arr = pair.as_array().ok_or_else(|| ItfError::Decode {
            ctx,
            detail: "expected [k, v] pair in #map".to_string(),
        })?;
        out.insert(parse_str(&arr[0], ctx)?, parse_i64(&arr[1], ctx)?);
    }
    Ok(out)
}

fn parse_scope(v: &Value) -> Result<Scope, ItfError> {
    let (tag, _) = parse_variant(v, "Scope")?;
    match tag {
        "OrgScope" => Ok(Scope::Org),
        "TeamAScope" => Ok(Scope::team_a()),
        other => Err(ItfError::Decode {
            ctx: "Scope",
            detail: format!("unknown Scope tag '{other}'"),
        }),
    }
}

fn parse_team(v: &Value) -> Result<Team, ItfError> {
    let (tag, _) = parse_variant(v, "Team")?;
    match tag {
        "TeamA" => Ok(Team::team_a()),
        "TeamB" => Ok(Team::team_b()),
        "NoTeam" => Ok(Team::NoTeam),
        other => Err(ItfError::Decode {
            ctx: "Team",
            detail: format!("unknown Team tag '{other}'"),
        }),
    }
}

fn parse_role(v: &Value) -> Result<Role, ItfError> {
    let (tag, _) = parse_variant(v, "Role")?;
    match tag {
        "StewardRole" => Ok(Role::Steward),
        "AdminRole" => Ok(Role::Admin),
        "RegulatedAgentRole" => Ok(Role::RegulatedAgent),
        "AnalystAgentRole" => Ok(Role::AnalystAgent),
        "SystemRole" => Ok(Role::System),
        other => Err(ItfError::Decode {
            ctx: "Role",
            detail: format!("unknown Role tag '{other}'"),
        }),
    }
}

fn parse_tier(v: &Value) -> Result<Tier, ItfError> {
    let (tag, _) = parse_variant(v, "Tier")?;
    match tag {
        "DraftTier" => Ok(Tier::Draft),
        "SourceAnchoredTier" => Ok(Tier::SourceAnchored),
        "CertifiedTier" => Ok(Tier::Certified),
        other => Err(ItfError::Decode {
            ctx: "Tier",
            detail: format!("unknown Tier tag '{other}'"),
        }),
    }
}

fn parse_version_status(v: &Value) -> Result<VersionStatus, ItfError> {
    let (tag, _) = parse_variant(v, "VersionStatus")?;
    match tag {
        "ActiveStatus" => Ok(VersionStatus::Active),
        "InReviewStatus" => Ok(VersionStatus::InReview),
        "DriftedStatus" => Ok(VersionStatus::Drifted),
        "SupersededStatus" => Ok(VersionStatus::Superseded),
        "DeprecatedStatus" => Ok(VersionStatus::Deprecated),
        "RejectedStatus" => Ok(VersionStatus::Rejected),
        "ErasedStatus" => Ok(VersionStatus::Erased),
        other => Err(ItfError::Decode {
            ctx: "VersionStatus",
            detail: format!("unknown VersionStatus tag '{other}'"),
        }),
    }
}

fn parse_blast(v: &Value) -> Result<BlastRadius, ItfError> {
    let (tag, _) = parse_variant(v, "BlastRadius")?;
    match tag {
        "StandardBlast" => Ok(BlastRadius::Standard),
        "HighBlast" => Ok(BlastRadius::High),
        other => Err(ItfError::Decode {
            ctx: "BlastRadius",
            detail: format!("unknown BlastRadius tag '{other}'"),
        }),
    }
}

fn parse_key_status(v: &Value) -> Result<KeyStatus, ItfError> {
    let (tag, _) = parse_variant(v, "KeyStatus")?;
    match tag {
        "ActiveKey" => Ok(KeyStatus::Active),
        "RevokedKey" => Ok(KeyStatus::Revoked),
        other => Err(ItfError::Decode {
            ctx: "KeyStatus",
            detail: format!("unknown KeyStatus tag '{other}'"),
        }),
    }
}

fn parse_payload_opt(v: &Value) -> Result<PayloadOpt, ItfError> {
    let (tag, val) = parse_variant(v, "PayloadOpt")?;
    match tag {
        "PresentPayload" => Ok(PayloadOpt::Present(PayloadCommitment::Symbolic(parse_i64(
            val,
            "PresentPayload",
        )?))),
        "ErasedPayload" => Ok(PayloadOpt::Erased),
        other => Err(ItfError::Decode {
            ctx: "PayloadOpt",
            detail: format!("unknown PayloadOpt tag '{other}'"),
        }),
    }
}

fn parse_rejection(v: &Value) -> Result<Option<Rejection>, ItfError> {
    let (tag, _) = parse_variant(v, "Rejection")?;
    match tag {
        "NoRejection" => Ok(None),
        "FencedOut" => Ok(Some(Rejection::FencedOut)),
        "UnknownActor" => Ok(Some(Rejection::UnknownActor)),
        "Unauthorized" => Ok(Some(Rejection::Unauthorized)),
        "UnknownTerm" => Ok(Some(Rejection::UnknownTerm)),
        "UnknownSource" => Ok(Some(Rejection::UnknownSource)),
        "UnknownVersion" => Ok(Some(Rejection::UnknownVersion)),
        "InvalidTransition" => Ok(Some(Rejection::InvalidTransition)),
        "TermErased" => Ok(Some(Rejection::TermErased)),
        "SourceErased" => Ok(Some(Rejection::SourceErased)),
        "SchemaDrifted" => Ok(Some(Rejection::SchemaDrifted)),
        "QuorumNotMet" => Ok(Some(Rejection::QuorumNotMet)),
        other => Err(ItfError::Decode {
            ctx: "Rejection",
            detail: format!("unknown Rejection tag '{other}'"),
        }),
    }
}

fn parse_proposal_params(v: &Value) -> Result<ProposalParams, ItfError> {
    Ok(ProposalParams {
        term_id: parse_str(field(v, "term_id", "ProposalParams")?, "term_id")?,
        scope: parse_scope(field(v, "scope", "ProposalParams")?)?,
        source_id: parse_str(field(v, "source_id", "ProposalParams")?, "source_id")?,
        payload_commitment: PayloadCommitment::Symbolic(parse_i64(
            field(v, "payload_commitment", "ProposalParams")?,
            "payload_commitment",
        )?),
        referenced_cols: parse_str_set(
            field(v, "referenced_cols", "ProposalParams")?,
            "referenced_cols",
        )?,
    })
}

fn parse_cmd_op(v: &Value) -> Result<CmdOp, ItfError> {
    let (tag, val) = parse_variant(v, "CmdOp")?;
    match tag {
        "ProposeDraft" => Ok(CmdOp::ProposeDraft(parse_proposal_params(val)?)),
        "ProposeSourceAnchored" => Ok(CmdOp::ProposeSourceAnchored(parse_proposal_params(val)?)),
        "RequestReview" => Ok(CmdOp::RequestReview(parse_i64(val, "RequestReview")?)),
        "SignCertification" => Ok(CmdOp::SignCertification(parse_i64(
            val,
            "SignCertification",
        )?)),
        "RejectVersion" => Ok(CmdOp::RejectVersion(parse_i64(val, "RejectVersion")?)),
        "RequestChanges" => Ok(CmdOp::RequestChanges(parse_i64(val, "RequestChanges")?)),
        "ResubmitDraft" => Ok(CmdOp::ResubmitDraft(parse_i64(val, "ResubmitDraft")?)),
        "DeprecateVersion" => Ok(CmdOp::DeprecateVersion(parse_i64(val, "DeprecateVersion")?)),
        "ReinstateVersion" => Ok(CmdOp::ReinstateVersion(parse_i64(val, "ReinstateVersion")?)),
        "ApplySchemaDiff" => Ok(CmdOp::ApplySchemaDiff(parse_str_set(
            val,
            "ApplySchemaDiff",
        )?)),
        "ApproveTermErasure" => Ok(CmdOp::ApproveTermErasure(parse_str(
            val,
            "ApproveTermErasure",
        )?)),
        "ApproveSourceErasure" => Ok(CmdOp::ApproveSourceErasure(parse_str(
            val,
            "ApproveSourceErasure",
        )?)),
        "RevokePrincipal" => Ok(CmdOp::RevokePrincipal(parse_str(val, "RevokePrincipal")?)),
        "SetAnalystDraftPolicy" => Ok(CmdOp::SetAnalystDraftPolicy(parse_bool(
            val,
            "SetAnalystDraftPolicy",
        )?)),
        "ActivatePolicyBundle" => Ok(CmdOp::ActivatePolicyBundle(PayloadCommitment::Symbolic(
            parse_i64(val, "ActivatePolicyBundle")?,
        ))),
        other => Err(ItfError::Decode {
            ctx: "CmdOp",
            detail: format!("unknown CmdOp tag '{other}'"),
        }),
    }
}

fn parse_log_body(v: &Value) -> Result<LogBody, ItfError> {
    Ok(LogBody {
        seq: parse_i64(field(v, "seq", "LogBody")?, "seq")?,
        lease_epoch: parse_i64(field(v, "lease_epoch", "LogBody")?, "lease_epoch")?,
        writer_id: parse_str(field(v, "writer_id", "LogBody")?, "writer_id")?,
        actor_id: parse_str(field(v, "actor_id", "LogBody")?, "actor_id")?,
        op: parse_cmd_op(field(v, "op", "LogBody")?)?,
        payload_commitment: PayloadCommitment::Symbolic(parse_i64(
            field(v, "payload_commitment", "LogBody")?,
            "payload_commitment",
        )?),
    })
}

fn parse_digest(v: &Value) -> Result<Digest, ItfError> {
    let arr = v.as_array().ok_or_else(|| ItfError::Decode {
        ctx: "Digest",
        detail: format!("expected Quint List[LogBody] array for Digest, got {v}"),
    })?;
    let mut bodies = Vec::with_capacity(arr.len());
    for elem in arr {
        bodies.push(parse_log_body(elem)?);
    }
    Ok(compute_chain_hash(&bodies))
}

fn parse_command(v: &Value) -> Result<Command, ItfError> {
    Ok(Command {
        writer_id: parse_str(field(v, "writer_id", "Command")?, "writer_id")?,
        lease_epoch: parse_i64(field(v, "lease_epoch", "Command")?, "lease_epoch")?,
        expected_prev_hash: parse_digest(field(v, "expected_prev_hash", "Command")?)?,
        actor_id: parse_str(field(v, "actor_id", "Command")?, "actor_id")?,
        op: parse_cmd_op(field(v, "op", "Command")?)?,
    })
}

fn parse_principal(v: &Value) -> Result<Principal, ItfError> {
    Ok(Principal {
        id: parse_str(field(v, "id", "Principal")?, "id")?,
        role: parse_role(field(v, "role", "Principal")?)?,
        team: parse_team(field(v, "team", "Principal")?)?,
        home_scope: parse_scope(field(v, "home_scope", "Principal")?)?,
        is_human: parse_bool(field(v, "is_human", "Principal")?, "is_human")?,
    })
}

fn parse_approval_sig(v: &Value) -> Result<ApprovalSig, ItfError> {
    Ok(ApprovalSig {
        signer: parse_str(field(v, "signer", "ApprovalSig")?, "signer")?,
        team: parse_team(field(v, "team", "ApprovalSig")?)?,
        payload_commitment: PayloadCommitment::Symbolic(parse_i64(
            field(v, "payload_commitment", "ApprovalSig")?,
            "payload_commitment",
        )?),
        col_epochs: parse_str_i64_map(field(v, "col_epochs", "ApprovalSig")?, "col_epochs")?,
    })
}

fn parse_term_version(v: &Value) -> Result<TermVersion, ItfError> {
    let mut approvals = BTreeSet::new();
    for s in parse_set(field(v, "approvals", "TermVersion")?, "approvals")? {
        approvals.insert(parse_approval_sig(s)?);
    }
    Ok(TermVersion {
        ver_id: parse_i64(field(v, "ver_id", "TermVersion")?, "ver_id")?,
        term_id: parse_str(field(v, "term_id", "TermVersion")?, "term_id")?,
        scope: parse_scope(field(v, "scope", "TermVersion")?)?,
        tier: parse_tier(field(v, "tier", "TermVersion")?)?,
        status: parse_version_status(field(v, "status", "TermVersion")?)?,
        proposer: parse_str(field(v, "proposer", "TermVersion")?, "proposer")?,
        source_id: parse_str(field(v, "source_id", "TermVersion")?, "source_id")?,
        payload_commitment: PayloadCommitment::Symbolic(parse_i64(
            field(v, "payload_commitment", "TermVersion")?,
            "payload_commitment",
        )?),
        readable_payload: parse_payload_opt(field(v, "readable_payload", "TermVersion")?)?,
        referenced_cols: parse_str_set(
            field(v, "referenced_cols", "TermVersion")?,
            "referenced_cols",
        )?,
        attested_cols: parse_str_i64_map(
            field(v, "attested_cols", "TermVersion")?,
            "attested_cols",
        )?,
        approvals,
    })
}

fn parse_log_entry(v: &Value) -> Result<LogEntry, ItfError> {
    Ok(LogEntry {
        body: parse_log_body(field(v, "body", "LogEntry")?)?,
        prev_hash: parse_digest(field(v, "prev_hash", "LogEntry")?)?,
        entry_hash: parse_digest(field(v, "entry_hash", "LogEntry")?)?,
    })
}

fn parse_core_state(v: &Value) -> Result<CoreState, ItfError> {
    let mut principals = BTreeMap::new();
    for pair in parse_map(field(v, "principals", "CoreState")?, "principals")? {
        let arr = pair.as_array().unwrap();
        principals.insert(parse_str(&arr[0], "principals")?, parse_principal(&arr[1])?);
    }

    let pol_v = field(v, "policy", "CoreState")?;
    let policy = PolicyState {
        policy_epoch: parse_i64(field(pol_v, "policy_epoch", "PolicyState")?, "policy_epoch")?,
        bundle_hash: PayloadCommitment::Symbolic(parse_i64(
            field(pol_v, "bundle_hash", "PolicyState")?,
            "bundle_hash",
        )?),
        revoked: parse_str_set(field(pol_v, "revoked", "PolicyState")?, "revoked")?,
        analyst_allows_draft: parse_bool(
            field(pol_v, "analyst_allows_draft", "PolicyState")?,
            "analyst_allows_draft",
        )?,
    };

    let mut term_blast = BTreeMap::new();
    for pair in parse_map(field(v, "term_blast", "CoreState")?, "term_blast")? {
        let arr = pair.as_array().unwrap();
        term_blast.insert(parse_str(&arr[0], "term_blast")?, parse_blast(&arr[1])?);
    }

    let mut term_keys = BTreeMap::new();
    for pair in parse_map(field(v, "term_keys", "CoreState")?, "term_keys")? {
        let arr = pair.as_array().unwrap();
        term_keys.insert(parse_str(&arr[0], "term_keys")?, parse_key_status(&arr[1])?);
    }

    let mut source_keys = BTreeMap::new();
    for pair in parse_map(field(v, "source_keys", "CoreState")?, "source_keys")? {
        let arr = pair.as_array().unwrap();
        source_keys.insert(
            parse_str(&arr[0], "source_keys")?,
            parse_key_status(&arr[1])?,
        );
    }

    let parse_pending = |key: &str| -> Result<BTreeMap<String, BTreeSet<String>>, ItfError> {
        let mut m = BTreeMap::new();
        for pair in parse_map(field(v, key, "CoreState")?, "pending_erasures")? {
            let arr = pair.as_array().unwrap();
            m.insert(
                parse_str(&arr[0], "pending_erasures")?,
                parse_str_set(&arr[1], "pending_erasures")?,
            );
        }
        Ok(m)
    };

    let mut versions = BTreeMap::new();
    for pair in parse_map(field(v, "versions", "CoreState")?, "versions")? {
        let arr = pair.as_array().unwrap();
        versions.insert(
            parse_i64(&arr[0], "versions.key")?,
            parse_term_version(&arr[1])?,
        );
    }

    let mut log_entries = BTreeMap::new();
    for pair in parse_map(field(v, "log_entries", "CoreState")?, "log_entries")? {
        let arr = pair.as_array().unwrap();
        log_entries.insert(
            parse_i64(&arr[0], "log_entries.key")?,
            parse_log_entry(&arr[1])?,
        );
    }

    Ok(CoreState {
        lease_holder: parse_str(field(v, "lease_holder", "CoreState")?, "lease_holder")?,
        lease_epoch: parse_i64(field(v, "lease_epoch", "CoreState")?, "lease_epoch")?,
        principals,
        policy,
        term_blast,
        term_keys,
        source_keys,
        erased_terms: parse_str_set(field(v, "erased_terms", "CoreState")?, "erased_terms")?,
        erased_sources: parse_str_set(field(v, "erased_sources", "CoreState")?, "erased_sources")?,
        pending_term_erasures: parse_pending("pending_term_erasures")?,
        pending_source_erasures: parse_pending("pending_source_erasures")?,
        erasure_checkpoints: parse_str_i64_map(
            field(v, "erasure_checkpoints", "CoreState")?,
            "erasure_checkpoints",
        )?,
        col_epochs: parse_str_i64_map(field(v, "col_epochs", "CoreState")?, "col_epochs")?,
        versions,
        next_ver_id: parse_i64(field(v, "next_ver_id", "CoreState")?, "next_ver_id")?,
        log_entries,
        log_len: parse_i64(field(v, "log_len", "CoreState")?, "log_len")?,
        head_hash: parse_digest(field(v, "head_hash", "CoreState")?)?,
    })
}

fn parse_trace_step(v: &Value) -> Result<TraceStep, ItfError> {
    let (tag, val) = parse_variant(v, "TraceStep")?;
    match tag {
        "InitStep" => Ok(TraceStep::Init),
        "LeaseFailoverStep" => Ok(TraceStep::LeaseFailover(parse_str(
            val,
            "LeaseFailoverStep",
        )?)),
        "CommandStep" => Ok(TraceStep::Command {
            cmd: Box::new(parse_command(field(val, "cmd", "CommandStep")?)?),
            authorized: parse_bool(field(val, "authorized", "CommandStep")?, "authorized")?,
            accepted: parse_bool(field(val, "accepted", "CommandStep")?, "accepted")?,
            rejection: parse_rejection(field(val, "rejection", "CommandStep")?)?,
        }),
        other => Err(ItfError::Decode {
            ctx: "TraceStep",
            detail: format!("unknown TraceStep tag '{other}'"),
        }),
    }
}

fn parse_trace_state(v: &Value) -> Result<ParsedTraceState, ItfError> {
    Ok(ParsedTraceState {
        core: parse_core_state(field(v, "core", "State")?)?,
        last_step: parse_trace_step(field(v, "last_step", "State")?)?,
    })
}
