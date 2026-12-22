// -*- mode: Bluespec; -*-
//
// Bounded finite-state verification module for exhaustive TLC breadth-first search
// in CI (`quint verify spec/glossary_verify.qnt --backend=tlc --invariant=AllInvariants`).
//
// Imports the exact `glossary_core` pure kernel (`apply`, `serve_term`, `acquire_lease`)
// and checks all seven safety invariants over every interleaving of a finite bounded
// configuration (2 writers with failover, 2 distinct-team stewards, 2 admins, 2 agents,
// 1 system actor, StandardBlast + HighBlast terms, schema drift, and erasure).

module glossary_verify {
  import glossary_core.* from "./glossary_core"

  pure val MAX_LOG_LEN: int = 3
  pure val MAX_LEASE_EPOCH: int = 2
  pure val WRITERS: Set[str] = Set("w1", "w2")
  pure val TERMS: Set[str] = Set("t_std", "t_crit")
  pure val SCOPES: Set[Scope] = Set(OrgScope, TeamAScope)
  pure val SOURCES: Set[str] = Set("src_dbt", "src_docs")
  pure val COL_SUBSETS: Set[Set[str]] = Set(Set("col_1"), Set("col_2"))
  pure val REVOCABLE_ACTORS: Set[str] = Set("steward_a", "agent_regulated", "agent_analyst")

  pure val INITIAL_STATE: CoreState = {
    lease_holder: "w1",
    lease_epoch: 1,
    principals: Map(
      "steward_a" -> { id: "steward_a", role: StewardRole, team: TeamA, home_scope: TeamAScope, is_human: true },
      "steward_b" -> { id: "steward_b", role: StewardRole, team: TeamB, home_scope: OrgScope, is_human: true },
      "admin_1" -> { id: "admin_1", role: AdminRole, team: TeamA, home_scope: OrgScope, is_human: true },
      "admin_2" -> { id: "admin_2", role: AdminRole, team: TeamB, home_scope: OrgScope, is_human: true },
      "agent_regulated" -> { id: "agent_regulated", role: RegulatedAgentRole, team: TeamA, home_scope: TeamAScope, is_human: false },
      "agent_analyst" -> { id: "agent_analyst", role: AnalystAgentRole, team: NoTeam, home_scope: OrgScope, is_human: false },
      "system_sync" -> { id: "system_sync", role: SystemRole, team: NoTeam, home_scope: OrgScope, is_human: false }
    ),
    policy: {
      policy_epoch: 1,
      revoked: Set(),
      analyst_allows_draft: false,
    },
    term_blast: Map("t_std" -> StandardBlast, "t_crit" -> HighBlast),
    term_keys: Map("t_std" -> ActiveKey, "t_crit" -> ActiveKey),
    source_keys: Map("src_dbt" -> ActiveKey, "src_docs" -> ActiveKey),
    erased_terms: Set(),
    erased_sources: Set(),
    pending_term_erasures: Map(),
    erasure_checkpoints: Map(),
    col_epochs: Map("col_1" -> 1, "col_2" -> 1),
    versions: Map(),
    next_ver_id: 1,
    log_entries: Map(),
    log_len: 0,
    head_hash: 0,
  }

  var core: CoreState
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

  pure def active_cmd(st: CoreState, actor_id: str, op: CmdOp): Command = {
    writer_id: st.lease_holder,
    lease_epoch: st.lease_epoch,
    expected_prev_hash: st.head_hash,
    actor_id: actor_id,
    op: op,
  }

  action apply_bounded(cmd: Command): bool = {
    val res = apply(core, cmd)
    match res {
      | Accepted(next_st) => all {
          core' = next_st,
          ghost_erased_terms' = ghost_erased_terms.union(next_st.erased_terms),
          ghost_erased_sources' = ghost_erased_sources.union(next_st.erased_sources),
          ghost_erased_versions' = ghost_erased_versions.union(erased_vids_in(next_st)),
          ghost_log_hashes' = log_hashes_in(next_st),
        }
      | Rejected(r) => all {
          core' = r.unchanged,
          ghost_erased_terms' = ghost_erased_terms,
          ghost_erased_sources' = ghost_erased_sources,
          ghost_erased_versions' = ghost_erased_versions,
          ghost_log_hashes' = ghost_log_hashes,
        }
    }
  }

  action stutter: bool = all {
    core' = core,
    ghost_erased_terms' = ghost_erased_terms,
    ghost_erased_sources' = ghost_erased_sources,
    ghost_erased_versions' = ghost_erased_versions,
    ghost_log_hashes' = ghost_log_hashes,
  }

  action init = all {
    core' = INITIAL_STATE,
    ghost_erased_terms' = Set(),
    ghost_erased_sources' = Set(),
    ghost_erased_versions' = Set(),
    ghost_log_hashes' = Map(),
  }

  action step_failover = all {
    core.lease_epoch < MAX_LEASE_EPOCH,
    nondet w = WRITERS.oneOf()
    all {
      core' = acquire_lease(core, w),
      ghost_erased_terms' = ghost_erased_terms,
      ghost_erased_sources' = ghost_erased_sources,
      ghost_erased_versions' = ghost_erased_versions,
      ghost_log_hashes' = ghost_log_hashes,
    },
  }

  action step_fenced_attempt = all {
    core.log_len < MAX_LOG_LEN,
    nondet w = WRITERS.oneOf()
    val stale_epoch = if (core.lease_epoch > 1) core.lease_epoch - 1 else 0
    apply_bounded({
      writer_id: w,
      lease_epoch: stale_epoch,
      expected_prev_hash: core.head_hash,
      actor_id: "steward_a",
      op: ProposeDraft({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      }),
    }),
  }

  action step_propose = all {
    core.log_len < MAX_LOG_LEN,
    nondet actor = Set("steward_a", "agent_regulated", "system_sync").oneOf()
    nondet term_id = TERMS.oneOf()
    nondet scope = SCOPES.oneOf()
    nondet cols = COL_SUBSETS.oneOf()
    nondet op = Set(
      ProposeDraft({
        term_id: term_id,
        scope: scope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: cols,
      }),
      ProposeSourceAnchored({
        term_id: term_id,
        scope: scope,
        source_id: "src_dbt",
        payload_commitment: 202,
        referenced_cols: cols,
      })
    ).oneOf()
    apply_bounded(active_cmd(core, actor, op)),
  }

  action step_lifecycle = all {
    core.log_len < MAX_LOG_LEN,
    core.versions.keys().size() > 0,
    nondet vid = core.versions.keys().oneOf()
    nondet actor = Set("steward_a", "steward_b", "agent_regulated").oneOf()
    nondet op = Set(
      RequestReview(vid),
      SignCertification(vid),
      RejectVersion(vid),
      RequestChanges(vid),
      ResubmitDraft(vid),
      DeprecateVersion(vid),
      ReinstateVersion(vid)
    ).oneOf()
    apply_bounded(active_cmd(core, actor, op)),
  }

  action step_drift_and_admin = all {
    core.log_len < MAX_LOG_LEN,
    nondet actor = Set("system_sync", "admin_1", "admin_2", "steward_a").oneOf()
    nondet term_id = TERMS.oneOf()
    nondet source_id = SOURCES.oneOf()
    nondet changed = COL_SUBSETS.oneOf()
    nondet target = REVOCABLE_ACTORS.oneOf()
    nondet op = Set(
      ApplySchemaDiff(changed),
      ApproveTermErasure(term_id),
      EraseSource(source_id),
      RevokePrincipal(target)
    ).oneOf()
    apply_bounded(active_cmd(core, actor, op)),
  }

  action step = any {
    step_failover,
    step_fenced_attempt,
    step_propose,
    step_lifecycle,
    step_drift_and_admin,
    all { core.log_len >= MAX_LOG_LEN, stutter },
  }

  val UniqueCertified: bool =
    TERMS.forall(t =>
      SCOPES.forall(sc =>
        core.versions.keys().filter(vid => {
          val v = core.versions.get(vid)
          v.term_id == t and v.scope == sc and is_active_certified(v)
        }).size() <= 1
      )
    )

  val HumanCertifies: bool =
    core.versions.keys().forall(vid => {
      val v = core.versions.get(vid)
      if (v.tier != CertifiedTier) {
        true
      } else {
        val sigs = v.approvals.filter(s => {
          val p = core.principals.get(s.signer)
          p.is_human and p.role == StewardRole and s.payload_commitment == v.payload_commitment
        })
        if (core.term_blast.get(v.term_id) == HighBlast) {
          sigs.exists(s1 => sigs.exists(s2 => s1.signer != s2.signer and s1.team != s2.team))
        } else {
          sigs.size() >= 1
        }
      }
    })

  val DriftBlocksCertified: bool =
    core.versions.keys().forall(vid => {
      val v = core.versions.get(vid)
      version_has_drifted(v, core.col_epochs) implies (v.status != ActiveStatus)
    })

  val AuthorizedTransitions: bool =
    TERMS.forall(t =>
      (match serve_term(core, "agent_regulated", t) {
        | Served(s) => s.tier == CertifiedTier and is_active_certified(core.versions.get(s.ver_id))
        | _ => true
      })
        and (match serve_term(core, "agent_analyst", t) {
          | Served(s) => core.policy.analyst_allows_draft or tier_rank(s.tier) >= 2
          | _ => true
        })
    )
      and core.policy.revoked.forall(rid =>
        TERMS.forall(t => serve_term(core, rid, t) == DeniedPrincipal)
      )

  val ErasureIsFinal: bool =
    core.erased_terms.forall(t =>
      core.term_keys.get(t) == RevokedKey
        and core.versions.keys().forall(vid => {
          val v = core.versions.get(vid)
          (v.term_id == t) implies (v.status == ErasedStatus and v.readable_payload == ErasedPayload)
        })
        and Set("steward_a", "agent_regulated", "agent_analyst").forall(caller =>
          Set(ErasedOutcome, DeniedPrincipal).contains(serve_term(core, caller, t))
        )
    )
      and core.erased_sources.forall(src =>
        core.source_keys.get(src) == RevokedKey
          and core.versions.keys().forall(vid => {
            val v = core.versions.get(vid)
            (v.source_id == src and v.tier != CertifiedTier)
              implies (v.status == ErasedStatus and v.readable_payload == ErasedPayload)
          })
      )

  val NoResurrection: bool =
    ghost_erased_terms.subseteq(core.erased_terms)
      and ghost_erased_sources.subseteq(core.erased_sources)
      and ghost_erased_versions.forall(vid =>
        core.versions.keys().contains(vid)
          and core.versions.get(vid).status == ErasedStatus
          and core.versions.get(vid).readable_payload == ErasedPayload
      )

  val LogMonotonic: bool = {
    val domain_ok =
      if (core.log_len == 0) {
        core.log_entries.keys().size() == 0 and core.head_hash == 0
      } else {
        core.log_entries.keys().contains(core.log_len)
          and core.head_hash == core.log_entries.get(core.log_len).entry_hash
      }
    val chain_ok = core.log_entries.keys().forall(seq => {
      val ok_bounds = seq >= 1 and seq <= core.log_len and ((seq == 1) or core.log_entries.keys().contains(seq - 1))
      if (not(ok_bounds)) {
        false
      } else {
        val e = core.log_entries.get(seq)
        val expected_prev = if (seq == 1) 0 else core.log_entries.get(seq - 1).entry_hash
        val epoch_ok = if (seq == 1) (e.lease_epoch >= 1) else (e.lease_epoch >= core.log_entries.get(seq - 1).lease_epoch)
        e.seq == seq
          and e.prev_hash == expected_prev
          and epoch_ok
          and e.entry_hash == next_entry_hash(seq, expected_prev, e.lease_epoch, e.cmd_tag, e.payload_commitment)
      }
    })
    val immutable_ok = ghost_log_hashes.keys().forall(seq =>
      core.log_entries.keys().contains(seq) and core.log_entries.get(seq).entry_hash == ghost_log_hashes.get(seq)
    )
    domain_ok and chain_ok and immutable_ok
  }

  val AllInvariants: bool =
    UniqueCertified
      and HumanCertifies
      and DriftBlocksCertified
      and AuthorizedTransitions
      and ErasureIsFinal
      and NoResurrection
      and LogMonotonic
}
