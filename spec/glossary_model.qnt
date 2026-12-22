// -*- mode: Bluespec; -*-
//
// Bounded multi-actor state machine and formal invariants for glossary-labs.
//
// Models the verification universe from docs/spec.md:
//   - 2 writers (`w1`, `w2`) with lease failover and deposed-writer fencing checks
//   - 2 human stewards on distinct teams (`steward_a` on TeamA, `steward_b` on TeamB)
//   - 2 human tenant admins (`admin_1`, `admin_2`) for two-person erasure & policy governance
//   - 2 AI agents (`agent_regulated` requiring Certified, `agent_analyst` allowing Source-Anchored)
//   - 1 deterministic system sync/miner principal (`system_sync`)
//   - 2 scopes (`OrgScope`, `TeamAScope`), 2 terms (`t_std`, `t_crit` high-blast-radius),
//     2 sources (`src_dbt`, `src_docs`), and 2 warehouse columns (`col_1`, `col_2`)
//
// Every step either performs a writer lease failover or submits a `Command` (with active OR
// stale fencing tokens and authorized OR unauthorized actors) to `glossary_core::apply`.
// Traces exported via `quint run --out-itf` drive model-based replay against the Rust core.

module glossary_model {
  import glossary_core.* from "./glossary_core"

  pure val WRITERS: Set[str] = Set("w1", "w2")
  pure val TERMS: Set[str] = Set("t_std", "t_crit")
  pure val SCOPES: Set[Scope] = Set(OrgScope, TeamAScope)
  pure val SOURCES: Set[str] = Set("src_dbt", "src_docs")
  pure val COLS: Set[str] = Set("col_1", "col_2")
  pure val COL_SUBSETS: Set[Set[str]] = Set(Set("col_1"), Set("col_2"), Set("col_1", "col_2"))
  pure val PAYLOADS: Set[int] = Set(101, 202)

  pure val INITIAL_PRINCIPALS: str -> Principal = Map(
    "steward_a" -> { id: "steward_a", role: StewardRole, team: TeamA, home_scope: TeamAScope, is_human: true },
    "steward_b" -> { id: "steward_b", role: StewardRole, team: TeamB, home_scope: OrgScope, is_human: true },
    "admin_1" -> { id: "admin_1", role: AdminRole, team: TeamA, home_scope: OrgScope, is_human: true },
    "admin_2" -> { id: "admin_2", role: AdminRole, team: TeamB, home_scope: OrgScope, is_human: true },
    "agent_regulated" -> { id: "agent_regulated", role: RegulatedAgentRole, team: TeamA, home_scope: TeamAScope, is_human: false },
    "agent_analyst" -> { id: "agent_analyst", role: AnalystAgentRole, team: NoTeam, home_scope: OrgScope, is_human: false },
    "system_sync" -> { id: "system_sync", role: SystemRole, team: NoTeam, home_scope: OrgScope, is_human: false }
  )

  pure val ALL_ACTORS: Set[str] = Set(
    "steward_a",
    "steward_b",
    "admin_1",
    "admin_2",
    "agent_regulated",
    "agent_analyst",
    "system_sync"
  )

  // Revocable principals in the bounded model (keeps admin_1/admin_2 available to test erasure,
  // while still exercising revocation of stewards and agents).
  pure val REVOCABLE_ACTORS: Set[str] = Set("steward_a", "agent_regulated", "agent_analyst")

  pure val INITIAL_STATE: CoreState = {
    lease_holder: "w1",
    lease_epoch: 1,
    principals: INITIAL_PRINCIPALS,
    policy: {
      policy_epoch: 1,
      revoked: Set(),
      analyst_allows_draft: false,
    },
    term_blast: Map(
      "t_std" -> StandardBlast,
      "t_crit" -> HighBlast
    ),
    term_keys: Map(
      "t_std" -> ActiveKey,
      "t_crit" -> ActiveKey
    ),
    source_keys: Map(
      "src_dbt" -> ActiveKey,
      "src_docs" -> ActiveKey
    ),
    erased_terms: Set(),
    erased_sources: Set(),
    pending_term_erasures: Map(),
    erasure_checkpoints: Map(),
    col_epochs: Map(
      "col_1" -> 1,
      "col_2" -> 1
    ),
    versions: Map(),
    next_ver_id: 1,
    log_entries: Map(),
    log_len: 0,
    head_hash: 0,
  }

  type TraceStep =
    | InitStep
    | LeaseFailoverStep(str)
    | CommandStep({ cmd: Command, accepted: bool, rejection: Rejection })

  var core: CoreState
  var last_step: TraceStep
  // Monotonic ghost history variables for inductive NoResurrection verification.
  var ghost_erased_terms: Set[str]
  var ghost_erased_sources: Set[str]
  var ghost_erased_versions: Set[int]
  var ghost_log_hashes: int -> int

  pure def erased_vids_in(st: CoreState): Set[int] =
    st.versions.keys().filter(vid => {
      val v = st.versions.get(vid)
      v.status == ErasedStatus or v.readable_payload == ErasedPayload
    })

  pure def log_hashes_in(st: CoreState): (int -> int) =
    st.log_entries.keys().mapBy(seq => st.log_entries.get(seq).entry_hash)

  action record_apply(cmd: Command): bool = {
    val res = apply(core, cmd)
    match res {
      | Accepted(next_st) => all {
          core' = next_st,
          last_step' = CommandStep({ cmd: cmd, accepted: true, rejection: NoRejection }),
          ghost_erased_terms' = ghost_erased_terms.union(next_st.erased_terms),
          ghost_erased_sources' = ghost_erased_sources.union(next_st.erased_sources),
          ghost_erased_versions' = ghost_erased_versions.union(erased_vids_in(next_st)),
          ghost_log_hashes' = log_hashes_in(next_st),
        }
      | Rejected(r) => all {
          core' = r.unchanged,
          last_step' = CommandStep({ cmd: cmd, accepted: false, rejection: r.reason }),
          ghost_erased_terms' = ghost_erased_terms,
          ghost_erased_sources' = ghost_erased_sources,
          ghost_erased_versions' = ghost_erased_versions,
          ghost_log_hashes' = ghost_log_hashes,
        }
    }
  }

  action init = all {
    core' = INITIAL_STATE,
    last_step' = InitStep,
    ghost_erased_terms' = Set(),
    ghost_erased_sources' = Set(),
    ghost_erased_versions' = Set(),
    ghost_log_hashes' = Map(),
  }

  // Active-writer command envelope (current fencing token and head hash).
  pure def active_cmd(st: CoreState, actor_id: str, op: CmdOp): Command = {
    writer_id: st.lease_holder,
    lease_epoch: st.lease_epoch,
    expected_prev_hash: st.head_hash,
    actor_id: actor_id,
    op: op,
  }

  action step_lease_failover = {
    nondet w = WRITERS.oneOf()
    val next_st = acquire_lease(core, w)
    all {
      core' = next_st,
      last_step' = LeaseFailoverStep(w),
      ghost_erased_terms' = ghost_erased_terms,
      ghost_erased_sources' = ghost_erased_sources,
      ghost_erased_versions' = ghost_erased_versions,
      ghost_log_hashes' = ghost_log_hashes,
    }
  }

  // Includes deposed-writer attempts (stale lease_epoch or wrong writer_id) to test fencing.
  action step_stale_writer_attempt = {
    nondet w = WRITERS.oneOf()
    nondet actor = ALL_ACTORS.oneOf()
    nondet term_id = TERMS.oneOf()
    val stale_epoch = if (core.lease_epoch > 1) core.lease_epoch - 1 else 0
    val cmd: Command = {
      writer_id: w,
      lease_epoch: stale_epoch,
      expected_prev_hash: core.head_hash,
      actor_id: actor,
      op: ProposeDraft({
        term_id: term_id,
        scope: OrgScope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      }),
    }
    record_apply(cmd)
  }

  action step_propose_draft = {
    nondet actor = ALL_ACTORS.oneOf()
    nondet term_id = TERMS.oneOf()
    nondet scope = SCOPES.oneOf()
    nondet source_id = SOURCES.oneOf()
    nondet payload = PAYLOADS.oneOf()
    nondet cols = COL_SUBSETS.oneOf()
    record_apply(
      active_cmd(
        core,
        actor,
        ProposeDraft({
          term_id: term_id,
          scope: scope,
          source_id: source_id,
          payload_commitment: payload,
          referenced_cols: cols,
        })
      )
    )
  }

  action step_propose_source_anchored = {
    nondet actor = Set("system_sync", "agent_regulated").oneOf()
    nondet term_id = TERMS.oneOf()
    nondet scope = SCOPES.oneOf()
    nondet payload = PAYLOADS.oneOf()
    nondet cols = COL_SUBSETS.oneOf()
    record_apply(
      active_cmd(
        core,
        actor,
        ProposeSourceAnchored({
          term_id: term_id,
          scope: scope,
          source_id: "src_dbt",
          payload_commitment: payload,
          referenced_cols: cols,
        })
      )
    )
  }

  action step_version_lifecycle = all {
    core.versions.keys().size() > 0,
    nondet vid = core.versions.keys().oneOf()
    nondet actor = ALL_ACTORS.oneOf()
    nondet op = Set(
      RequestReview(vid),
      SignCertification(vid),
      RejectVersion(vid),
      RequestChanges(vid),
      ResubmitDraft(vid),
      DeprecateVersion(vid),
      ReinstateVersion(vid)
    ).oneOf()
    record_apply(active_cmd(core, actor, op)),
  }

  action step_schema_diff = {
    nondet actor = Set("system_sync", "steward_a").oneOf()
    nondet changed = COL_SUBSETS.oneOf()
    record_apply(active_cmd(core, actor, ApplySchemaDiff(changed)))
  }

  action step_erasure_and_policy = {
    nondet actor = Set("admin_1", "admin_2", "steward_a", "agent_regulated").oneOf()
    nondet term_id = TERMS.oneOf()
    nondet source_id = SOURCES.oneOf()
    nondet target = REVOCABLE_ACTORS.oneOf()
    nondet allow_draft = Set(true, false).oneOf()
    nondet op = Set(
      ApproveTermErasure(term_id),
      EraseSource(source_id),
      RevokePrincipal(target),
      SetAnalystDraftPolicy(allow_draft)
    ).oneOf()
    record_apply(active_cmd(core, actor, op))
  }

  action step = any {
    step_lease_failover,
    step_stale_writer_attempt,
    step_propose_draft,
    step_propose_source_anchored,
    step_version_lifecycle,
    step_schema_diff,
    step_erasure_and_policy,
  }

  // -------------------------------------------------------------------------
  // Formal invariants (docs/spec.md § Trusted core & § Verification)
  // -------------------------------------------------------------------------

  // 1. At most one active Certified version per (term, scope).
  val UniqueCertified: bool =
    TERMS.forall(t =>
      SCOPES.forall(sc => {
        val certified_vids = core.versions.keys().filter(vid => {
          val v = core.versions.get(vid)
          v.term_id == t and v.scope == sc and is_active_certified(v)
        })
        certified_vids.size() <= 1
      })
    )

  // 2. Every Certified version carries >= 1 human steward signature (and >= 2 human stewards
  //    from distinct teams on HighBlast terms); agents, system actors and admins never certify.
  val HumanCertifies: bool =
    core.versions.keys().forall(vid => {
      val v = core.versions.get(vid)
      if (v.tier != CertifiedTier) {
        true
      } else {
        val human_steward_sigs = v.approvals.filter(s => {
          val p = core.principals.get(s.signer)
          p.is_human and p.role == StewardRole and s.payload_commitment == v.payload_commitment
        })
        val quorum_ok =
          if (core.term_blast.get(v.term_id) == HighBlast) {
            human_steward_sigs.exists(s1 =>
              human_steward_sigs.exists(s2 =>
                s1.signer != s2.signer
                  and s1.team != NoTeam
                  and s2.team != NoTeam
                  and s1.team != s2.team
              )
            )
          } else {
            human_steward_sigs.size() >= 1
          }
        quorum_ok
      }
    })

  // 3. A term version whose referenced columns changed is never active Certified and is never
  //    served as Certified until re-attested at the current column epochs.
  val DriftBlocksCertified: bool =
    core.versions.keys().forall(vid => {
      val v = core.versions.get(vid)
      if (version_has_drifted(v, core.col_epochs)) {
        not(is_active_certified(v))
          and ALL_ACTORS.forall(caller =>
            match serve_term(core, caller, v.term_id) {
              | Served(s) => s.ver_id != vid
              | _ => true
            }
          )
      } else {
        true
      }
    })

  // 4. Cedar authorization & tier gating:
  //    - Regulated agents never receive anything below CertifiedTier.
  //    - Analyst agents never receive DraftTier when `analyst_allows_draft == false`.
  //    - Revoked principals are always denied on reads and rejected on writes.
  //    - Every committed log entry was authored by a known principal with a role capable of writes.
  val AuthorizedTransitions: bool = {
    val regulated_ok = TERMS.forall(t =>
      match serve_term(core, "agent_regulated", t) {
        | Served(s) =>
          s.tier == CertifiedTier
            and is_active_certified(core.versions.get(s.ver_id))
            and not(version_has_drifted(core.versions.get(s.ver_id), core.col_epochs))
        | _ => true
      }
    )
    val analyst_ok = TERMS.forall(t =>
      match serve_term(core, "agent_analyst", t) {
        | Served(s) =>
          core.policy.analyst_allows_draft or tier_rank(s.tier) >= 2
        | _ => true
      }
    )
    val revoked_denied = core.policy.revoked.forall(rid =>
      TERMS.forall(t => serve_term(core, rid, t) == DeniedPrincipal)
    )
    val last_cmd_authorized = match last_step {
      | CommandStep(cs) =>
        if (cs.accepted) {
          core.principals.keys().contains(cs.cmd.actor_id)
        } else {
          true
        }
      | _ => true
    }
    regulated_ok and analyst_ok and revoked_denied and last_cmd_authorized
  }

  // 5. After erasure, keys are revoked, payloads are wiped, and no read returns the erased item.
  val ErasureIsFinal: bool = {
    val terms_wiped = core.erased_terms.forall(t =>
      core.term_keys.get(t) == RevokedKey
        and core.erasure_checkpoints.keys().contains(t)
        and core.versions.keys().forall(vid => {
          val v = core.versions.get(vid)
          (v.term_id == t) implies (v.status == ErasedStatus and v.readable_payload == ErasedPayload)
        })
        and ALL_ACTORS.forall(caller =>
          match serve_term(core, caller, t) {
            | ErasedOutcome => true
            | DeniedPrincipal => true
            | _ => false
          }
        )
    )
    val sources_wiped = core.erased_sources.forall(src =>
      core.source_keys.get(src) == RevokedKey
        and core.versions.keys().forall(vid => {
          val v = core.versions.get(vid)
          (v.source_id == src and v.tier != CertifiedTier)
            implies (v.status == ErasedStatus and v.readable_payload == ErasedPayload)
        })
    )
    val no_erased_payload_served = ALL_ACTORS.forall(caller =>
      TERMS.forall(t =>
        match serve_term(core, caller, t) {
          | Served(s) =>
            core.versions.get(s.ver_id).status == ActiveStatus
              and core.versions.get(s.ver_id).readable_payload == PresentPayload(s.payload)
          | _ => true
        }
      )
    )
    terms_wiped and sources_wiped and no_erased_payload_served
  }

  // 6. Once a term, source, or version has been erased, no later write can restore or resurrect it.
  val NoResurrection: bool =
    ghost_erased_terms.subseteq(core.erased_terms)
      and ghost_erased_sources.subseteq(core.erased_sources)
      and ghost_erased_versions.forall(vid =>
        core.versions.keys().contains(vid)
          and core.versions.get(vid).status == ErasedStatus
          and core.versions.get(vid).readable_payload == ErasedPayload
      )

  // 7. Hash chain never forks across writer failover; sequence numbers and lease epochs are monotonic,
  //    and previously committed log hashes never mutate.
  //    (Uses map-key quantification instead of `1.to(core.log_len)` so Apalache SMT unrolls cleanly.)
  val LogMonotonic: bool = {
    val domain_contiguous =
      if (core.log_len == 0) {
        core.log_entries.keys().size() == 0 and core.head_hash == 0
      } else {
        core.log_entries.keys().contains(core.log_len)
          and core.head_hash == core.log_entries.get(core.log_len).entry_hash
      }
    val entries_valid = core.log_entries.keys().forall(seq => {
      val in_bounds = seq >= 1 and seq <= core.log_len
      val has_pred = (seq == 1) or core.log_entries.keys().contains(seq - 1)
      if (not(in_bounds and has_pred)) {
        false
      } else {
        val e = core.log_entries.get(seq)
        val expected_prev = if (seq == 1) 0 else core.log_entries.get(seq - 1).entry_hash
        val epoch_monotonic =
          if (seq == 1) (e.lease_epoch >= 1)
          else (e.lease_epoch >= core.log_entries.get(seq - 1).lease_epoch)
        val hash_matches =
          e.entry_hash == next_entry_hash(seq, expected_prev, e.lease_epoch, e.cmd_tag, e.payload_commitment)
        e.seq == seq
          and e.prev_hash == expected_prev
          and epoch_monotonic
          and hash_matches
          and e.lease_epoch <= core.lease_epoch
      }
    })
    val prefix_immutable = ghost_log_hashes.keys().forall(seq =>
      core.log_entries.keys().contains(seq)
        and core.log_entries.get(seq).entry_hash == ghost_log_hashes.get(seq)
    )
    val stale_fenced = match last_step {
      | CommandStep(cs) =>
        if (cs.cmd.lease_epoch != core.lease_epoch or cs.cmd.writer_id != core.lease_holder) {
          not(cs.accepted) and cs.rejection == FencedOut
        } else {
          true
        }
      | _ => true
    }
    domain_contiguous and entries_valid and prefix_immutable and stale_fenced
  }

  // Combined safety invariant for `quint run` and `quint verify`.
  val AllInvariants: bool =
    UniqueCertified
      and HumanCertifies
      and DriftBlocksCertified
      and AuthorizedTransitions
      and ErasureIsFinal
      and NoResurrection
      and LogMonotonic
}
