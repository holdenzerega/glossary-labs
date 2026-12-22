// -*- mode: Bluespec; -*-
//
// Domain-agnostic trusted core specification for glossary-labs.
//
// Mirrors the pure Rust transition function `apply(state, command) -> Result<state, rejection>`
// and server-side read evaluator `serve_term(state, caller, term)` described in docs/spec.md.
// Zero industry-specific assumptions live here: roles, scopes, blast radius, schema epochs,
// Cedar tier floors, hash-chained log entries, writer lease fencing, and scoped crypto-erasure
// are all data-driven.

module glossary_core {
  type Scope = OrgScope | TeamAScope

  type Team = TeamA | TeamB | NoTeam

  type Role =
    | StewardRole
    | AdminRole
    | RegulatedAgentRole
    | AnalystAgentRole
    | SystemRole

  type Principal = {
    id: str,
    role: Role,
    team: Team,
    home_scope: Scope,
    is_human: bool,
  }

  type Tier = DraftTier | SourceAnchoredTier | CertifiedTier

  type VersionStatus =
    | ActiveStatus
    | InReviewStatus
    | DriftedStatus
    | SupersededStatus
    | DeprecatedStatus
    | RejectedStatus
    | ErasedStatus

  type BlastRadius = StandardBlast | HighBlast

  type KeyStatus = ActiveKey | RevokedKey

  type PayloadOpt = PresentPayload(int) | ErasedPayload

  // Human steward signature bound to the exact payload commitment and column schema epochs,
  // preventing TOCTOU races across mid-quorum edits or warehouse schema drift.
  type ApprovalSig = {
    signer: str,
    team: Team,
    payload_commitment: int,
    col_epochs: str -> int,
  }

  type TermVersion = {
    ver_id: int,
    term_id: str,
    scope: Scope,
    tier: Tier,
    status: VersionStatus,
    proposer: str,
    source_id: str,
    payload_commitment: int,
    readable_payload: PayloadOpt,
    referenced_cols: Set[str],
    attested_cols: str -> int,
    approvals: Set[ApprovalSig],
  }

  // Cedar policy state evaluated inside the core on writes and at serving time on reads.
  // `bundle_hash` commits to the Cedar rules in force; the rules themselves are not modelled, so
  // `cedar_allows_op` is the default bundle and only who may replace it, and when, is checked.
  type PolicyState = {
    policy_epoch: int,
    bundle_hash: int,
    revoked: Set[str],
    analyst_allows_draft: bool,
  }

  type CmdOp =
    | ProposeDraft({
        term_id: str,
        scope: Scope,
        source_id: str,
        payload_commitment: int,
        referenced_cols: Set[str],
      })
    | ProposeSourceAnchored({
        term_id: str,
        scope: Scope,
        source_id: str,
        payload_commitment: int,
        referenced_cols: Set[str],
      })
    | RequestReview(int)
    | SignCertification(int)
    | RejectVersion(int)
    | RequestChanges(int)
    | ResubmitDraft(int)
    | DeprecateVersion(int)
    | ReinstateVersion(int)
    | ApplySchemaDiff(Set[str])
    | ApproveTermErasure(str)
    | ApproveSourceErasure(str)
    | RevokePrincipal(str)
    | SetAnalystDraftPolicy(bool)
    | ActivatePolicyBundle(int)

  // Everything one log entry commits to: who wrote it, who asked for it, and the full operation
  // including its target. Operations carry only ids and salted payload commitments, never
  // plaintext, so key destruction never breaks replay or checkpoint verification.
  type LogBody = {
    seq: int,
    lease_epoch: int,
    writer_id: str,
    actor_id: str,
    op: CmdOp,
    payload_commitment: int,
  }

  // Ideal (collision-free) hash: the digest of a chain is modelled as the sequence of bodies it
  // commits to, so two digests are equal iff their whole histories are. The Rust core computes
  // `H(prev_hash || encode(body))` over the same fields with a real hash function.
  type Digest = List[LogBody]

  type LogEntry = {
    body: LogBody,
    prev_hash: Digest,
    entry_hash: Digest,
  }

  type Command = {
    writer_id: str,
    lease_epoch: int,
    expected_prev_hash: Digest,
    actor_id: str,
    op: CmdOp,
  }

  type Rejection =
    | NoRejection
    | FencedOut
    | UnknownActor
    | Unauthorized
    | UnknownTerm
    | UnknownSource
    | UnknownVersion
    | InvalidTransition
    | TermErased
    | SourceErased
    | SchemaDrifted
    | QuorumNotMet

  type ReadOutcome =
    | Served({ ver_id: int, tier: Tier, scope: Scope, payload: int, checkpoint_seq: int })
    | NotCertified
    | NotFound
    | ErasedOutcome
    | DeniedPrincipal

  type CoreState = {
    lease_holder: str,
    lease_epoch: int,
    principals: str -> Principal,
    policy: PolicyState,
    term_blast: str -> BlastRadius,
    term_keys: str -> KeyStatus,
    source_keys: str -> KeyStatus,
    erased_terms: Set[str],
    erased_sources: Set[str],
    pending_term_erasures: str -> Set[str],
    pending_source_erasures: str -> Set[str],
    erasure_checkpoints: str -> int,
    col_epochs: str -> int,
    versions: int -> TermVersion,
    next_ver_id: int,
    log_entries: int -> LogEntry,
    log_len: int,
    head_hash: Digest,
  }

  type ApplyResult =
    | Accepted(CoreState)
    | Rejected({ reason: Rejection, unchanged: CoreState })

  pure def tier_rank(t: Tier): int =
    match t {
      | DraftTier => 1
      | SourceAnchoredTier => 2
      | CertifiedTier => 3
    }

  pure def is_active_certified(v: TermVersion): bool =
    v.tier == CertifiedTier and v.status == ActiveStatus

  pure def version_has_drifted(v: TermVersion, cur_cols: str -> int): bool =
    v.referenced_cols.exists(c => v.attested_cols.get(c) < cur_cols.get(c))

  // Total Cedar authorization check over (policy, principal, operation).
  pure def cedar_allows_op(policy: PolicyState, actor: Principal, op: CmdOp): bool =
    if (policy.revoked.contains(actor.id)) {
      false
    } else {
      match op {
        | ProposeDraft(_) =>
          Set(StewardRole, RegulatedAgentRole, AnalystAgentRole, SystemRole).contains(actor.role)
        | ProposeSourceAnchored(_) =>
          actor.role == SystemRole
        | RequestReview(_) =>
          Set(StewardRole, RegulatedAgentRole, AnalystAgentRole, SystemRole).contains(actor.role)
        | SignCertification(_) =>
          actor.is_human and actor.role == StewardRole
        | RejectVersion(_) =>
          actor.is_human and actor.role == StewardRole
        | RequestChanges(_) =>
          actor.is_human and actor.role == StewardRole
        | ResubmitDraft(_) =>
          Set(StewardRole, RegulatedAgentRole, AnalystAgentRole, SystemRole).contains(actor.role)
        | DeprecateVersion(_) =>
          actor.is_human and actor.role == StewardRole
        | ReinstateVersion(_) =>
          actor.is_human and actor.role == StewardRole
        | ApplySchemaDiff(_) =>
          actor.role == SystemRole
        | ApproveTermErasure(_) =>
          actor.is_human and actor.role == AdminRole
        | ApproveSourceErasure(_) =>
          actor.is_human and actor.role == AdminRole
        | RevokePrincipal(_) =>
          actor.is_human and actor.role == AdminRole
        | SetAnalystDraftPolicy(_) =>
          actor.is_human and actor.role == AdminRole
        | ActivatePolicyBundle(_) =>
          actor.is_human and actor.role == AdminRole
      }
    }

  pure def min_tier_for_role(policy: PolicyState, role: Role): int =
    match role {
      | RegulatedAgentRole => 3 // CertifiedTier only
      | AnalystAgentRole => if (policy.analyst_allows_draft) 1 else 2
      | StewardRole => 1
      | AdminRole => 1
      | SystemRole => 1
    }

  pure def sig_valid_at_epochs(
    sig: ApprovalSig,
    payload_commitment: int,
    referenced_cols: Set[str],
    cur_cols: str -> int,
    principals: str -> Principal,
    policy: PolicyState
  ): bool =
    if (not(principals.keys().contains(sig.signer))) {
      false
    } else {
      val p = principals.get(sig.signer)
      p.is_human
        and p.role == StewardRole
        and not(policy.revoked.contains(sig.signer))
        and sig.payload_commitment == payload_commitment
        and referenced_cols.forall(c => sig.col_epochs.get(c) == cur_cols.get(c))
    }

  pure def has_quorum(
    sigs: Set[ApprovalSig],
    payload_commitment: int,
    referenced_cols: Set[str],
    blast: BlastRadius,
    cur_cols: str -> int,
    principals: str -> Principal,
    policy: PolicyState
  ): bool = {
    val valid = sigs.filter(s =>
      sig_valid_at_epochs(s, payload_commitment, referenced_cols, cur_cols, principals, policy)
    )
    match blast {
      | StandardBlast => valid.size() >= 1
      | HighBlast =>
        valid.exists(s1 =>
          valid.exists(s2 =>
            s1.signer != s2.signer
              and s1.team != NoTeam
              and s2.team != NoTeam
              and s1.team != s2.team
          )
        )
    }
  }

  pure val GENESIS_HASH: Digest = []

  pure def next_entry_hash(prev_hash: Digest, body: LogBody): Digest =
    prev_hash.append(body)

  pure def append_log(st: CoreState, cmd: Command, commitment: int): CoreState = {
    val seq = st.log_len + 1
    val body: LogBody = {
      seq: seq,
      lease_epoch: cmd.lease_epoch,
      writer_id: cmd.writer_id,
      actor_id: cmd.actor_id,
      op: cmd.op,
      payload_commitment: commitment,
    }
    val h = next_entry_hash(st.head_hash, body)
    val entry: LogEntry = { body: body, prev_hash: st.head_hash, entry_hash: h }
    {
      ...st,
      log_entries: st.log_entries.put(seq, entry),
      log_len: seq,
      head_hash: h,
    }
  }

  // Acquire a new writer lease (Postgres advisory lock + monotonic fencing token).
  pure def acquire_lease(st: CoreState, new_writer: str): CoreState = {
    ...st,
    lease_holder: new_writer,
    lease_epoch: st.lease_epoch + 1,
  }

  // Supersede governed (Source-Anchored or Certified) versions in the same (term, scope).
  // Versions back in review are included, otherwise signing one later would replace the newer
  // definition: a previously Certified version always, a Source-Anchored one only when it is older
  // than `except_vid`. Draft-tier and newer Source-Anchored candidates stay in review.
  pure def supersede_governed(
    versions: int -> TermVersion,
    term_id: str,
    scope: Scope,
    except_vid: int,
    include_certified: bool
  ): (int -> TermVersion) =
    versions.keys().fold(versions, (acc, vid) => {
      val v = acc.get(vid)
      val tier_matches =
        if (include_certified) Set(CertifiedTier, SourceAnchoredTier).contains(v.tier)
        else (v.tier == SourceAnchoredTier)
      val status_matches =
        Set(ActiveStatus, DriftedStatus).contains(v.status)
          or (v.status == InReviewStatus and (v.tier == CertifiedTier or vid < except_vid))
      if (vid != except_vid and v.term_id == term_id and v.scope == scope and tier_matches and status_matches) {
        acc.put(vid, { ...v, status: SupersededStatus })
      } else {
        acc
      }
    })

  // Admins whose erasure approval currently counts: `existing` plus `actor_id`, minus anyone revoked.
  pure def live_erasure_approvers(st: CoreState, existing: Set[str], actor_id: str): Set[str] =
    existing.union(Set(actor_id)).filter(aid => {
      val p = st.principals.get(aid)
      p.is_human and p.role == AdminRole and not(st.policy.revoked.contains(aid))
    })

  // Pure core transition function `apply(state, command)`.
  pure def apply(st: CoreState, cmd: Command): ApplyResult = {
    if (
      cmd.writer_id != st.lease_holder
      or cmd.lease_epoch != st.lease_epoch
      or cmd.expected_prev_hash != st.head_hash
    ) {
      Rejected({ reason: FencedOut, unchanged: st })
    } else if (not(st.principals.keys().contains(cmd.actor_id))) {
      Rejected({ reason: UnknownActor, unchanged: st })
    } else {
      val actor = st.principals.get(cmd.actor_id)
      if (not(cedar_allows_op(st.policy, actor, cmd.op))) {
        Rejected({ reason: Unauthorized, unchanged: st })
      } else {
        match cmd.op {
          | ProposeDraft(p) =>
            if (not(st.term_blast.keys().contains(p.term_id))) {
              Rejected({ reason: UnknownTerm, unchanged: st })
            } else if (st.erased_terms.contains(p.term_id) or st.term_keys.get(p.term_id) == RevokedKey) {
              Rejected({ reason: TermErased, unchanged: st })
            } else if (not(st.source_keys.keys().contains(p.source_id))) {
              Rejected({ reason: UnknownSource, unchanged: st })
            } else if (st.erased_sources.contains(p.source_id) or st.source_keys.get(p.source_id) == RevokedKey) {
              Rejected({ reason: SourceErased, unchanged: st })
            } else if (not(p.referenced_cols.subseteq(st.col_epochs.keys())) or p.payload_commitment < 0) {
              Rejected({ reason: InvalidTransition, unchanged: st })
            } else {
              val vid = st.next_ver_id
              val ver: TermVersion = {
                ver_id: vid,
                term_id: p.term_id,
                scope: p.scope,
                tier: DraftTier,
                status: ActiveStatus,
                proposer: actor.id,
                source_id: p.source_id,
                payload_commitment: p.payload_commitment,
                readable_payload: PresentPayload(p.payload_commitment),
                referenced_cols: p.referenced_cols,
                attested_cols: st.col_epochs,
                approvals: Set(),
              }
              val st1 = { ...st, versions: st.versions.put(vid, ver), next_ver_id: vid + 1 }
              Accepted(append_log(st1, cmd, p.payload_commitment))
            }

          | ProposeSourceAnchored(p) =>
            if (not(st.term_blast.keys().contains(p.term_id))) {
              Rejected({ reason: UnknownTerm, unchanged: st })
            } else if (st.erased_terms.contains(p.term_id) or st.term_keys.get(p.term_id) == RevokedKey) {
              Rejected({ reason: TermErased, unchanged: st })
            } else if (not(st.source_keys.keys().contains(p.source_id))) {
              Rejected({ reason: UnknownSource, unchanged: st })
            } else if (st.erased_sources.contains(p.source_id) or st.source_keys.get(p.source_id) == RevokedKey) {
              Rejected({ reason: SourceErased, unchanged: st })
            } else if (not(p.referenced_cols.subseteq(st.col_epochs.keys())) or p.payload_commitment < 0) {
              Rejected({ reason: InvalidTransition, unchanged: st })
            } else {
              val vid = st.next_ver_id
              val ver: TermVersion = {
                ver_id: vid,
                term_id: p.term_id,
                scope: p.scope,
                tier: SourceAnchoredTier,
                status: ActiveStatus,
                proposer: actor.id,
                source_id: p.source_id,
                payload_commitment: p.payload_commitment,
                readable_payload: PresentPayload(p.payload_commitment),
                referenced_cols: p.referenced_cols,
                attested_cols: st.col_epochs,
                approvals: Set(),
              }
              val superseded = supersede_governed(st.versions, p.term_id, p.scope, vid, false)
              val st1 = { ...st, versions: superseded.put(vid, ver), next_ver_id: vid + 1 }
              Accepted(append_log(st1, cmd, p.payload_commitment))
            }

          | RequestReview(vid) =>
            if (not(st.versions.keys().contains(vid))) {
              Rejected({ reason: UnknownVersion, unchanged: st })
            } else {
              val v = st.versions.get(vid)
              if (st.erased_terms.contains(v.term_id) or v.status == ErasedStatus or v.readable_payload == ErasedPayload) {
                Rejected({ reason: TermErased, unchanged: st })
              } else if (v.tier != CertifiedTier and st.erased_sources.contains(v.source_id)) {
                Rejected({ reason: SourceErased, unchanged: st })
              } else if (
                not(Set(StewardRole, SystemRole).contains(actor.role) or actor.id == v.proposer)
              ) {
                Rejected({ reason: Unauthorized, unchanged: st })
              } else if (
                (v.status == ActiveStatus and v.tier != CertifiedTier)
                or v.status == DriftedStatus
              ) {
                val st1 = { ...st, versions: st.versions.put(vid, { ...v, status: InReviewStatus }) }
                Accepted(append_log(st1, cmd, v.payload_commitment))
              } else {
                Rejected({ reason: InvalidTransition, unchanged: st })
              }
            }

          | SignCertification(vid) =>
            if (not(st.versions.keys().contains(vid))) {
              Rejected({ reason: UnknownVersion, unchanged: st })
            } else {
              val v = st.versions.get(vid)
              if (st.erased_terms.contains(v.term_id) or st.term_keys.get(v.term_id) == RevokedKey or v.readable_payload == ErasedPayload) {
                Rejected({ reason: TermErased, unchanged: st })
              } else if (v.tier != CertifiedTier and st.erased_sources.contains(v.source_id)) {
                Rejected({ reason: SourceErased, unchanged: st })
              } else if (v.status != InReviewStatus) {
                Rejected({ reason: InvalidTransition, unchanged: st })
              } else {
                val sig: ApprovalSig = {
                  signer: actor.id,
                  team: actor.team,
                  payload_commitment: v.payload_commitment,
                  col_epochs: st.col_epochs,
                }
                // Replace any earlier signature from the same steward at older epochs.
                val kept = v.approvals.filter(s => s.signer != actor.id)
                val next_sigs = kept.union(Set(sig))
                val blast = st.term_blast.get(v.term_id)
                if (has_quorum(next_sigs, v.payload_commitment, v.referenced_cols, blast, st.col_epochs, st.principals, st.policy)) {
                  val certified_v: TermVersion = {
                    ...v,
                    tier: CertifiedTier,
                    status: ActiveStatus,
                    attested_cols: st.col_epochs,
                    approvals: next_sigs,
                  }
                  val superseded = supersede_governed(st.versions, v.term_id, v.scope, vid, true)
                  val st1 = { ...st, versions: superseded.put(vid, certified_v) }
                  Accepted(append_log(st1, cmd, v.payload_commitment))
                } else {
                  val st1 = { ...st, versions: st.versions.put(vid, { ...v, approvals: next_sigs }) }
                  Accepted(append_log(st1, cmd, v.payload_commitment))
                }
              }
            }

          | RejectVersion(vid) =>
            if (not(st.versions.keys().contains(vid))) {
              Rejected({ reason: UnknownVersion, unchanged: st })
            } else {
              val v = st.versions.get(vid)
              if (st.erased_terms.contains(v.term_id) or v.status == ErasedStatus) {
                Rejected({ reason: TermErased, unchanged: st })
              } else if (v.status != InReviewStatus or v.tier == CertifiedTier) {
                // Previously Certified versions that drifted may be re-certified or deprecated, never unmarked.
                Rejected({ reason: InvalidTransition, unchanged: st })
              } else {
                val st1 = { ...st, versions: st.versions.put(vid, { ...v, status: RejectedStatus }) }
                Accepted(append_log(st1, cmd, v.payload_commitment))
              }
            }

          | RequestChanges(vid) =>
            if (not(st.versions.keys().contains(vid))) {
              Rejected({ reason: UnknownVersion, unchanged: st })
            } else {
              val v = st.versions.get(vid)
              if (st.erased_terms.contains(v.term_id) or v.status == ErasedStatus) {
                Rejected({ reason: TermErased, unchanged: st })
              } else if (v.status != InReviewStatus or v.tier == CertifiedTier) {
                Rejected({ reason: InvalidTransition, unchanged: st })
              } else {
                val updated: TermVersion = {
                  ...v,
                  tier: DraftTier,
                  status: ActiveStatus,
                  attested_cols: st.col_epochs,
                  approvals: Set(),
                }
                val st1 = { ...st, versions: st.versions.put(vid, updated) }
                Accepted(append_log(st1, cmd, v.payload_commitment))
              }
            }

          | ResubmitDraft(vid) =>
            if (not(st.versions.keys().contains(vid))) {
              Rejected({ reason: UnknownVersion, unchanged: st })
            } else {
              val v = st.versions.get(vid)
              if (st.erased_terms.contains(v.term_id) or v.status == ErasedStatus or v.readable_payload == ErasedPayload) {
                Rejected({ reason: TermErased, unchanged: st })
              } else if (st.erased_sources.contains(v.source_id)) {
                Rejected({ reason: SourceErased, unchanged: st })
              } else if (not(actor.role == StewardRole or actor.id == v.proposer)) {
                Rejected({ reason: Unauthorized, unchanged: st })
              } else if (v.status != RejectedStatus) {
                Rejected({ reason: InvalidTransition, unchanged: st })
              } else {
                val updated: TermVersion = {
                  ...v,
                  tier: DraftTier,
                  status: ActiveStatus,
                  attested_cols: st.col_epochs,
                  approvals: Set(),
                }
                val st1 = { ...st, versions: st.versions.put(vid, updated) }
                Accepted(append_log(st1, cmd, v.payload_commitment))
              }
            }

          | DeprecateVersion(vid) =>
            if (not(st.versions.keys().contains(vid))) {
              Rejected({ reason: UnknownVersion, unchanged: st })
            } else {
              val v = st.versions.get(vid)
              if (st.erased_terms.contains(v.term_id) or v.status == ErasedStatus) {
                Rejected({ reason: TermErased, unchanged: st })
              } else if (
                v.tier == CertifiedTier and Set(ActiveStatus, DriftedStatus, InReviewStatus).contains(v.status)
              ) {
                val st1 = { ...st, versions: st.versions.put(vid, { ...v, status: DeprecatedStatus }) }
                Accepted(append_log(st1, cmd, v.payload_commitment))
              } else {
                Rejected({ reason: InvalidTransition, unchanged: st })
              }
            }

          | ReinstateVersion(vid) =>
            if (not(st.versions.keys().contains(vid))) {
              Rejected({ reason: UnknownVersion, unchanged: st })
            } else {
              val v = st.versions.get(vid)
              if (st.erased_terms.contains(v.term_id) or st.term_keys.get(v.term_id) == RevokedKey or v.readable_payload == ErasedPayload) {
                Rejected({ reason: TermErased, unchanged: st })
              } else if (v.status != DeprecatedStatus or v.tier != CertifiedTier) {
                Rejected({ reason: InvalidTransition, unchanged: st })
              } else if (version_has_drifted(v, st.col_epochs)) {
                Rejected({ reason: SchemaDrifted, unchanged: st })
              } else {
                val sig: ApprovalSig = {
                  signer: actor.id,
                  team: actor.team,
                  payload_commitment: v.payload_commitment,
                  col_epochs: st.col_epochs,
                }
                val next_sigs = v.approvals.filter(s => s.signer != actor.id).union(Set(sig))
                val blast = st.term_blast.get(v.term_id)
                if (not(has_quorum(next_sigs, v.payload_commitment, v.referenced_cols, blast, st.col_epochs, st.principals, st.policy))) {
                  Rejected({ reason: QuorumNotMet, unchanged: st })
                } else {
                  val reinstated: TermVersion = { ...v, status: ActiveStatus, approvals: next_sigs }
                  val superseded = supersede_governed(st.versions, v.term_id, v.scope, vid, true)
                  val st1 = { ...st, versions: superseded.put(vid, reinstated) }
                  Accepted(append_log(st1, cmd, v.payload_commitment))
                }
              }
            }

          | ApplySchemaDiff(changed_cols) =>
            if (changed_cols.size() == 0 or not(changed_cols.subseteq(st.col_epochs.keys()))) {
              Rejected({ reason: InvalidTransition, unchanged: st })
            } else {
              val next_cols = changed_cols.fold(st.col_epochs, (acc, c) => acc.put(c, acc.get(c) + 1))
              val next_versions = st.versions.keys().fold(st.versions, (acc, vid) => {
                val v = acc.get(vid)
                val touches = v.referenced_cols.intersect(changed_cols).size() > 0
                val live_or_review = Set(ActiveStatus, InReviewStatus).contains(v.status)
                if (touches and live_or_review) {
                  acc.put(vid, { ...v, status: DriftedStatus })
                } else {
                  acc
                }
              })
              val st1 = { ...st, col_epochs: next_cols, versions: next_versions }
              Accepted(append_log(st1, cmd, changed_cols.size()))
            }

          | ApproveTermErasure(term_id) =>
            if (not(st.term_blast.keys().contains(term_id))) {
              Rejected({ reason: UnknownTerm, unchanged: st })
            } else if (st.erased_terms.contains(term_id)) {
              Rejected({ reason: TermErased, unchanged: st })
            } else {
              val existing =
                if (st.pending_term_erasures.keys().contains(term_id)) st.pending_term_erasures.get(term_id)
                else Set()
              val active_admins = live_erasure_approvers(st, existing, actor.id)
              if (active_admins.size() >= 2) {
                val wiped = st.versions.keys().fold(st.versions, (acc, vid) => {
                  val v = acc.get(vid)
                  if (v.term_id == term_id) {
                    acc.put(vid, { ...v, status: ErasedStatus, readable_payload: ErasedPayload })
                  } else {
                    acc
                  }
                })
                val ckpt_seq = st.log_len + 1
                val st1 = {
                  ...st,
                  term_keys: st.term_keys.put(term_id, RevokedKey),
                  erased_terms: st.erased_terms.union(Set(term_id)),
                  pending_term_erasures: st.pending_term_erasures.put(term_id, active_admins),
                  erasure_checkpoints: st.erasure_checkpoints.put(term_id, ckpt_seq),
                  versions: wiped,
                }
                Accepted(append_log(st1, cmd, 0))
              } else {
                val st1 = {
                  ...st,
                  pending_term_erasures: st.pending_term_erasures.put(term_id, active_admins),
                }
                Accepted(append_log(st1, cmd, 0))
              }
            }

          | ApproveSourceErasure(source_id) =>
            if (not(st.source_keys.keys().contains(source_id))) {
              Rejected({ reason: UnknownSource, unchanged: st })
            } else if (st.erased_sources.contains(source_id)) {
              Rejected({ reason: SourceErased, unchanged: st })
            } else {
              val existing =
                if (st.pending_source_erasures.keys().contains(source_id)) st.pending_source_erasures.get(source_id)
                else Set()
              val active_admins = live_erasure_approvers(st, existing, actor.id)
              val pending = st.pending_source_erasures.put(source_id, active_admins)
              if (active_admins.size() >= 2) {
                // Revoking a source key erases every uncertified (Draft or Source-Anchored) version
                // citing that source; human-certified versions survive under their term key.
                val wiped = st.versions.keys().fold(st.versions, (acc, vid) => {
                  val v = acc.get(vid)
                  if (v.source_id == source_id and v.tier != CertifiedTier) {
                    acc.put(vid, { ...v, status: ErasedStatus, readable_payload: ErasedPayload })
                  } else {
                    acc
                  }
                })
                val st1 = {
                  ...st,
                  source_keys: st.source_keys.put(source_id, RevokedKey),
                  erased_sources: st.erased_sources.union(Set(source_id)),
                  pending_source_erasures: pending,
                  versions: wiped,
                }
                Accepted(append_log(st1, cmd, 0))
              } else {
                Accepted(append_log({ ...st, pending_source_erasures: pending }, cmd, 0))
              }
            }

          | RevokePrincipal(target_id) =>
            if (not(st.principals.keys().contains(target_id)) or st.policy.revoked.contains(target_id)) {
              Rejected({ reason: InvalidTransition, unchanged: st })
            } else {
              val next_policy: PolicyState = {
                ...st.policy,
                policy_epoch: st.policy.policy_epoch + 1,
                revoked: st.policy.revoked.union(Set(target_id)),
              }
              val st1 = { ...st, policy: next_policy }
              Accepted(append_log(st1, cmd, next_policy.policy_epoch))
            }

          | SetAnalystDraftPolicy(allow_draft) =>
            val next_policy: PolicyState = {
              ...st.policy,
              policy_epoch: st.policy.policy_epoch + 1,
              analyst_allows_draft: allow_draft,
            }
            val st1 = { ...st, policy: next_policy }
            Accepted(append_log(st1, cmd, next_policy.policy_epoch))

          // Replaces the Cedar bundle. This entry is judged under the old bundle; the new one is in
          // force from the next entry on.
          | ActivatePolicyBundle(bundle_hash) =>
            if (bundle_hash < 0 or bundle_hash == st.policy.bundle_hash) {
              Rejected({ reason: InvalidTransition, unchanged: st })
            } else {
              val next_policy: PolicyState = {
                ...st.policy,
                policy_epoch: st.policy.policy_epoch + 1,
                bundle_hash: bundle_hash,
              }
              val st1 = { ...st, policy: next_policy }
              Accepted(append_log(st1, cmd, next_policy.policy_epoch))
            }
        }
      }
    }
  }

  // Pick the highest-tier ActiveStatus `ver_id` in `scope` for `term_id` with tier_rank >= min_rank
  // (returns 0 when none exists). Folding over `int` IDs avoids `Set[TermVersion]` blowup in Apalache SMT.
  pure def best_active_vid_in_scope(
    st: CoreState,
    term_id: str,
    scope: Scope,
    min_rank: int
  ): int =
    st.versions.keys().fold(0, (best_vid, vid) => {
      val v = st.versions.get(vid)
      val eligible =
        v.term_id == term_id
          and v.scope == scope
          and v.status == ActiveStatus
          and v.readable_payload != ErasedPayload
          and tier_rank(v.tier) >= min_rank
      if (not(eligible)) {
        best_vid
      } else if (best_vid == 0) {
        vid
      } else {
        val cur = st.versions.get(best_vid)
        val r_new = tier_rank(v.tier)
        val r_cur = tier_rank(cur.tier)
        if (r_new > r_cur or (r_new == r_cur and vid > best_vid)) vid else best_vid
      }
    })

  pure def has_any_non_erased_version(st: CoreState, term_id: str): bool =
    st.versions.keys().exists(vid => {
      val v = st.versions.get(vid)
      v.term_id == term_id
        and not(Set(ErasedStatus, RejectedStatus).contains(v.status))
        and v.readable_payload != ErasedPayload
    })

  pure def has_drifted_certified_in_scope(st: CoreState, term_id: str, scope: Scope): bool =
    st.versions.keys().exists(vid => {
      val v = st.versions.get(vid)
      v.term_id == term_id
        and v.scope == scope
        and v.tier == CertifiedTier
        and Set(DriftedStatus, InReviewStatus).contains(v.status)
        and version_has_drifted(v, st.col_epochs)
    })

  // Server-side read evaluation (`lookup_term` / `ground_question` scope + Cedar tier gating).
  pure def serve_term(st: CoreState, caller_id: str, term_id: str): ReadOutcome = {
    if (not(st.principals.keys().contains(caller_id)) or st.policy.revoked.contains(caller_id)) {
      DeniedPrincipal
    } else if (not(st.term_blast.keys().contains(term_id))) {
      NotFound
    } else if (st.erased_terms.contains(term_id) or st.term_keys.get(term_id) == RevokedKey) {
      ErasedOutcome
    } else {
      val caller = st.principals.get(caller_id)
      val floor = min_tier_for_role(st.policy, caller.role)
      val team_vid =
        if (caller.home_scope != OrgScope) best_active_vid_in_scope(st, term_id, caller.home_scope, floor)
        else 0
      val team_has_certified =
        team_vid != 0 and st.versions.get(team_vid).tier == CertifiedTier
      val team_drifted_block =
        caller.home_scope != OrgScope
          and not(team_has_certified)
          and has_drifted_certified_in_scope(st, term_id, caller.home_scope)

      if (team_drifted_block) {
        // Never silently fall back to OrgScope when a team's Certified override has drifted.
        NotCertified
      } else {
        // A team version overrides the org default only at the same or a higher tier, so an
        // unreviewed team Draft or Source-Anchored version never hides an org Certified one.
        val org_vid = best_active_vid_in_scope(st, term_id, OrgScope, floor)
        val team_wins =
          team_vid != 0
            and (org_vid == 0
              or tier_rank(st.versions.get(team_vid).tier) >= tier_rank(st.versions.get(org_vid).tier))
        val chosen_vid = if (team_wins) team_vid else org_vid
        if (chosen_vid == 0) {
          if (has_any_non_erased_version(st, term_id)) NotCertified else NotFound
        } else {
          val v = st.versions.get(chosen_vid)
          match v.readable_payload {
            | PresentPayload(p) =>
              Served({
                ver_id: v.ver_id,
                tier: v.tier,
                scope: v.scope,
                payload: p,
                checkpoint_seq: st.log_len,
              })
            | ErasedPayload => ErasedOutcome
          }
        }
      }
    }
  }
}
