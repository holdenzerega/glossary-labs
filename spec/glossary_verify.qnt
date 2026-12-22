// -*- mode: Bluespec; -*-
//
// Bounded finite-state verification module for exhaustive TLC breadth-first search
// in CI (`quint verify spec/glossary_verify.qnt --backend=tlc --invariant=AllInvariants`).
//
// Imports the exact `glossary_core` pure kernel (`apply`, `serve_term`, `acquire_lease`)
// and checks all eleven safety invariants over every interleaving of a finite bounded
// configuration (2 writers with failover, 3 stewards on 2 teams, 2 admins, 2 agents,
// 1 system actor, StandardBlast + HighBlast terms, schema drift, and erasure).
//
// Certifying a HighBlast term alone takes four commands, too deep to reach exhaustively from an
// empty log. So the search starts from every state in `SEEDS`: the empty log, plus states built by
// running real commands through `apply` up to just before the interesting transitions. From the
// empty log it explores EMPTY_DEPTH further commands, and from each other seed SEED_DEPTH.

module glossary_verify {
  import glossary_core.* from "./glossary_core"
  import glossary_invariants.* from "./glossary_invariants"

  pure val EMPTY_DEPTH: int = 3
  pure val SEED_DEPTH: int = 2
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
      "steward_c" -> { id: "steward_c", role: StewardRole, team: TeamA, home_scope: OrgScope, is_human: true },
      "admin_1" -> { id: "admin_1", role: AdminRole, team: TeamA, home_scope: OrgScope, is_human: true },
      "admin_2" -> { id: "admin_2", role: AdminRole, team: TeamB, home_scope: OrgScope, is_human: true },
      "agent_regulated" -> { id: "agent_regulated", role: RegulatedAgentRole, team: TeamA, home_scope: TeamAScope, is_human: false },
      "agent_analyst" -> { id: "agent_analyst", role: AnalystAgentRole, team: NoTeam, home_scope: OrgScope, is_human: false },
      "system_sync" -> { id: "system_sync", role: SystemRole, team: NoTeam, home_scope: OrgScope, is_human: false }
    ),
    policy: {
      policy_epoch: 1,
      bundle_hash: 1,
      revoked: Set(),
      analyst_allows_draft: false,
    },
    term_blast: Map("t_std" -> StandardBlast, "t_crit" -> HighBlast),
    term_keys: Map("t_std" -> ActiveKey, "t_crit" -> ActiveKey),
    source_keys: Map("src_dbt" -> ActiveKey, "src_docs" -> ActiveKey),
    erased_terms: Set(),
    erased_sources: Set(),
    pending_term_erasures: Map(),
    pending_source_erasures: Map(),
    erasure_checkpoints: Map(),
    col_epochs: Map("col_1" -> 1, "col_2" -> 1),
    versions: Map(),
    next_ver_id: 1,
    log_entries: Map(),
    log_len: 0,
    head_hash: GENESIS_HASH,
  }

  pure def run_commands(cmds: List[{ actor: str, op: CmdOp }]): CoreState =
    cmds.foldl(INITIAL_STATE, (st, c) =>
      match apply(st, active_cmd(st, c.actor, c.op)) {
        | Accepted(next_st) => next_st
        | Rejected(_) => st
      }
    )

  pure def draft(term_id: str, scope: Scope, payload: int, col: str): CmdOp =
    ProposeDraft({
      term_id: term_id,
      scope: scope,
      source_id: "src_docs",
      payload_commitment: payload,
      referenced_cols: Set(col),
    })

  // HighBlast version in review with one of its two signatures.
  pure val SEED_HALF_SIGNED: List[{ actor: str, op: CmdOp }] = [
    { actor: "steward_a", op: draft("t_crit", OrgScope, 101, "col_1") },
    { actor: "steward_a", op: RequestReview(1) },
    { actor: "steward_a", op: SignCertification(1) },
  ]

  // HighBlast version already Certified.
  pure val SEED_HIGH_BLAST_CERTIFIED: List[{ actor: str, op: CmdOp }] =
    SEED_HALF_SIGNED.append({ actor: "steward_b", op: SignCertification(1) })

  // Certified v1, with replacement v2 in review.
  pure val SEED_REPLACEMENT: List[{ actor: str, op: CmdOp }] = [
    { actor: "steward_b", op: draft("t_std", OrgScope, 101, "col_1") },
    { actor: "steward_b", op: RequestReview(1) },
    { actor: "steward_b", op: SignCertification(1) },
    { actor: "steward_b", op: draft("t_std", OrgScope, 202, "col_2") },
    { actor: "steward_b", op: RequestReview(2) },
  ]

  // As above, but v1 drifted and is itself back in review.
  pure val SEED_STALE_REVIEW: List[{ actor: str, op: CmdOp }] =
    SEED_REPLACEMENT.concat([
      { actor: "system_sync", op: ApplySchemaDiff(Set("col_1")) },
      { actor: "steward_b", op: RequestReview(1) },
    ])

  // Org and TeamA versions both Certified, on different columns.
  pure val SEED_SCOPE_OVERRIDE: List[{ actor: str, op: CmdOp }] = [
    { actor: "steward_b", op: draft("t_std", OrgScope, 101, "col_1") },
    { actor: "steward_b", op: RequestReview(1) },
    { actor: "steward_b", op: SignCertification(1) },
    { actor: "steward_a", op: draft("t_std", TeamAScope, 202, "col_2") },
    { actor: "steward_a", op: RequestReview(2) },
    { actor: "steward_a", op: SignCertification(2) },
  ]

  // Certified version and a Draft, with term and source erasure each approved by one admin.
  pure val SEED_PENDING_ERASURE: List[{ actor: str, op: CmdOp }] = [
    { actor: "steward_b", op: draft("t_std", OrgScope, 101, "col_1") },
    { actor: "steward_b", op: RequestReview(1) },
    { actor: "steward_b", op: SignCertification(1) },
    { actor: "steward_b", op: draft("t_crit", OrgScope, 202, "col_1") },
    { actor: "admin_1", op: ApproveTermErasure("t_std") },
    { actor: "admin_1", op: ApproveSourceErasure("src_docs") },
  ]

  pure val SEEDS: Set[List[{ actor: str, op: CmdOp }]] = Set(
    [],
    SEED_HALF_SIGNED,
    SEED_HIGH_BLAST_CERTIFIED,
    SEED_REPLACEMENT,
    SEED_STALE_REVIEW,
    SEED_SCOPE_OVERRIDE,
    SEED_PENDING_ERASURE
  )

  var core: CoreState
  // Log length at which exploration stops; fixed by the seed chosen in `init`.
  var max_log_len: int
  // False once a command is accepted that the independent role table forbids.
  var only_authorized: bool
  var ghost_erased_terms: Set[str]
  var ghost_erased_sources: Set[str]
  var ghost_erased_versions: Set[int]
  var ghost_log_hashes: int -> Digest

  pure def erased_vids_in(st: CoreState): Set[int] =
    st.versions.keys().filter(vid => {
      val v = st.versions.get(vid)
      v.status == ErasedStatus or v.readable_payload == ErasedPayload
    })

  pure def log_hashes_in(st: CoreState): (int -> Digest) =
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
          max_log_len' = max_log_len,
          only_authorized' = (only_authorized and command_authorized(core, cmd.actor_id, cmd.op)),
          ghost_erased_terms' = ghost_erased_terms.union(next_st.erased_terms),
          ghost_erased_sources' = ghost_erased_sources.union(next_st.erased_sources),
          ghost_erased_versions' = ghost_erased_versions.union(erased_vids_in(next_st)),
          ghost_log_hashes' = log_hashes_in(next_st),
        }
      | Rejected(r) => all {
          core' = r.unchanged,
          max_log_len' = max_log_len,
          only_authorized' = only_authorized,
          ghost_erased_terms' = ghost_erased_terms,
          ghost_erased_sources' = ghost_erased_sources,
          ghost_erased_versions' = ghost_erased_versions,
          ghost_log_hashes' = ghost_log_hashes,
        }
    }
  }

  action stutter: bool = all {
    core' = core,
    max_log_len' = max_log_len,
    only_authorized' = only_authorized,
    ghost_erased_terms' = ghost_erased_terms,
    ghost_erased_sources' = ghost_erased_sources,
    ghost_erased_versions' = ghost_erased_versions,
    ghost_log_hashes' = ghost_log_hashes,
  }

  action init = {
    nondet seed = SEEDS.oneOf()
    val st = run_commands(seed)
    all {
      core' = st,
      max_log_len' = seed.length() + (if (seed.length() == 0) EMPTY_DEPTH else SEED_DEPTH),
      only_authorized' = true,
      ghost_erased_terms' = st.erased_terms,
      ghost_erased_sources' = st.erased_sources,
      ghost_erased_versions' = erased_vids_in(st),
      ghost_log_hashes' = log_hashes_in(st),
    }
  }

  action step_failover = all {
    core.lease_epoch < MAX_LEASE_EPOCH,
    nondet w = WRITERS.oneOf()
    all {
      core' = acquire_lease(core, w),
      max_log_len' = max_log_len,
      only_authorized' = only_authorized,
      ghost_erased_terms' = ghost_erased_terms,
      ghost_erased_sources' = ghost_erased_sources,
      ghost_erased_versions' = ghost_erased_versions,
      ghost_log_hashes' = ghost_log_hashes,
    },
  }

  action step_fenced_attempt = all {
    core.log_len < max_log_len,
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
    core.log_len < max_log_len,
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
    core.log_len < max_log_len,
    core.versions.keys().size() > 0,
    nondet vid = core.versions.keys().oneOf()
    nondet actor = Set("steward_a", "steward_b", "steward_c", "agent_regulated").oneOf()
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
    core.log_len < max_log_len,
    nondet actor = Set("system_sync", "admin_1", "admin_2", "steward_a").oneOf()
    nondet term_id = TERMS.oneOf()
    nondet source_id = SOURCES.oneOf()
    nondet changed = COL_SUBSETS.oneOf()
    nondet target = REVOCABLE_ACTORS.oneOf()
    nondet op = Set(
      ApplySchemaDiff(changed),
      ApproveTermErasure(term_id),
      ApproveSourceErasure(source_id),
      RevokePrincipal(target),
      ActivatePolicyBundle(2)
    ).oneOf()
    apply_bounded(active_cmd(core, actor, op)),
  }

  action step = any {
    step_failover,
    step_fenced_attempt,
    step_propose,
    step_lifecycle,
    step_drift_and_admin,
    all { core.log_len >= max_log_len, stutter },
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
          sigs.exists(s1 => sigs.exists(s2 => s1.signer != s2.signer and s1.team != NoTeam and s2.team != NoTeam and s1.team != s2.team))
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
      and only_authorized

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
        core.log_entries.keys().size() == 0 and core.head_hash == GENESIS_HASH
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
        val expected_prev = if (seq == 1) GENESIS_HASH else core.log_entries.get(seq - 1).entry_hash
        val epoch_ok = if (seq == 1) (e.body.lease_epoch >= 1) else (e.body.lease_epoch >= core.log_entries.get(seq - 1).body.lease_epoch)
        e.body.seq == seq
          and e.prev_hash == expected_prev
          and epoch_ok
          and e.entry_hash == next_entry_hash(expected_prev, e.body)
      }
    })
    val immutable_ok = ghost_log_hashes.keys().forall(seq =>
      core.log_entries.keys().contains(seq) and core.log_entries.get(seq).entry_hash == ghost_log_hashes.get(seq)
    )
    domain_ok and chain_ok and immutable_ok
  }

  val CertifiedNotShadowed: bool = org_certified_not_shadowed(core)

  val SingleCertifiedLineage: bool = single_certified_lineage(core)

  val TwoPersonErasure: bool = erasures_two_person(core)

  val PolicyBundleLogged: bool = policy_bundle_logged(INITIAL_STATE, core)

  // Every seed command was accepted, so each seed really is the state its comment describes.
  val SeedsApply: bool = SEEDS.forall(seed => run_commands(seed).log_len == seed.length())

  val AllInvariants: bool =
    UniqueCertified
      and HumanCertifies
      and DriftBlocksCertified
      and AuthorizedTransitions
      and ErasureIsFinal
      and NoResurrection
      and LogMonotonic
      and CertifiedNotShadowed
      and SingleCertifiedLineage
      and TwoPersonErasure
      and PolicyBundleLogged
      and SeedsApply

  // -------------------------------------------------------------------------
  // Reachability probes. Each says an interesting state is NOT reached, so TLC must find a
  // violation; `spec/check_reachability.sh` fails if one holds, i.e. if the bounds or seeds
  // stop the exhaustive check from covering that state.
  // -------------------------------------------------------------------------

  def no_certified(status: VersionStatus): bool =
    core.versions.keys().forall(vid => {
      val v = core.versions.get(vid)
      not(v.tier == CertifiedTier and v.status == status)
    })

  val NeverCertifiedSuperseded: bool = no_certified(SupersededStatus)
  val NeverCertifiedErased: bool = no_certified(ErasedStatus)
  val NeverCertifiedReinstated: bool =
    core.log_entries.keys().forall(seq => match core.log_entries.get(seq).body.op {
      | ReinstateVersion(_) => false
      | _ => true
    })
  val NeverHighBlastDrifted: bool =
    core.versions.keys().forall(vid => {
      val v = core.versions.get(vid)
      not(core.term_blast.get(v.term_id) == HighBlast and v.tier == CertifiedTier and v.status == DriftedStatus)
    })
  val NeverSourceErased: bool = core.erased_sources.size() == 0
  val NeverPolicyBundleActivated: bool = core.policy.bundle_hash == INITIAL_STATE.policy.bundle_hash
}
