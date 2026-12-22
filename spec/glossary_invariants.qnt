// -*- mode: Bluespec; -*-
//
// Pure checks over `CoreState` shared by the simulator model (`glossary_model`) and the
// exhaustive TLC configuration (`glossary_verify`), so both check the same properties.

module glossary_invariants {
  import glossary_core.* from "./glossary_core"

  // Role table from docs/spec.md, written independently of `cedar_allows_op` on purpose: a mistake
  // in the core's authorization must disagree with this table rather than be copied into the check.
  pure def role_permits_op(p: Principal, op: CmdOp): bool = {
    val steward = p.role == StewardRole and p.is_human
    val admin = p.role == AdminRole and p.is_human
    val system = p.role == SystemRole
    val agent = p.role == RegulatedAgentRole or p.role == AnalystAgentRole
    match op {
      | ProposeDraft(_) => steward or agent or system
      | RequestReview(_) => steward or agent or system
      | ResubmitDraft(_) => steward or agent or system
      | ProposeSourceAnchored(_) => system
      | ApplySchemaDiff(_) => system
      | SignCertification(_) => steward
      | RejectVersion(_) => steward
      | RequestChanges(_) => steward
      | DeprecateVersion(_) => steward
      | ReinstateVersion(_) => steward
      | ApproveTermErasure(_) => admin
      | ApproveSourceErasure(_) => admin
      | RevokePrincipal(_) => admin
      | SetAnalystDraftPolicy(_) => admin
      | ActivatePolicyBundle(_) => admin
    }
  }

  // Whether `actor_id` may submit `op` under the policy in force in `before` (the pre-state).
  pure def command_authorized(before: CoreState, actor_id: str, op: CmdOp): bool =
    if (not(before.principals.keys().contains(actor_id))) false
    else not(before.policy.revoked.contains(actor_id)) and role_permits_op(before.principals.get(actor_id), op)

  // At most one version per (term, scope) that is, or was and could again become, Certified
  // without an explicit reinstatement. Stops an old version in review replacing a newer one.
  pure def single_certified_lineage(st: CoreState): bool = {
    val live = st.versions.keys().filter(vid => {
      val v = st.versions.get(vid)
      v.tier == CertifiedTier and Set(ActiveStatus, InReviewStatus, DriftedStatus).contains(v.status)
    })
    live.forall(a => live.forall(b =>
      a == b
        or st.versions.get(a).term_id != st.versions.get(b).term_id
        or st.versions.get(a).scope != st.versions.get(b).scope
    ))
  }

  // While an org Certified version is active, nobody is served a lower tier in its place.
  pure def org_certified_not_shadowed(st: CoreState): bool =
    st.versions.keys().forall(vid => {
      val v = st.versions.get(vid)
      (v.scope == OrgScope and is_active_certified(v)) implies
        st.principals.keys().forall(caller =>
          match serve_term(st, caller, v.term_id) {
            | Served(s) => s.tier == CertifiedTier
            | _ => true
          }
        )
    })

  // Every erased term and source was approved by two distinct human admins.
  pure def two_admins_approved(st: CoreState, pending: str -> Set[str], id: str): bool =
    pending.keys().contains(id)
      and pending.get(id).size() >= 2
      and pending.get(id).forall(aid =>
        st.principals.get(aid).is_human and st.principals.get(aid).role == AdminRole
      )

  pure def erasures_two_person(st: CoreState): bool =
    st.erased_terms.forall(t => two_admins_approved(st, st.pending_term_erasures, t))
      and st.erased_sources.forall(src => two_admins_approved(st, st.pending_source_erasures, src))

  // The Cedar bundle in force is the one named by the latest activation in the log, or the initial
  // one if there is none, so the rules can never change without a logged admin command.
  pure def policy_bundle_logged(initial: CoreState, st: CoreState): bool =
    st.head_hash.foldl(initial.policy.bundle_hash, (acc, b) =>
      match b.op {
        | ActivatePolicyBundle(h) => h
        | _ => acc
      }
    ) == st.policy.bundle_hash

  // The log alone rebuilds the state: re-applying every logged operation from `initial` under its
  // recorded writer and lease yields the same entries, versions, keys and policy.
  pure def log_replays(initial: CoreState, st: CoreState): bool = {
    val replayed = st.head_hash.foldl(initial, (acc, b) => {
      val leased = { ...acc, lease_holder: b.writer_id, lease_epoch: b.lease_epoch }
      match apply(leased, {
        writer_id: b.writer_id,
        lease_epoch: b.lease_epoch,
        expected_prev_hash: acc.head_hash,
        actor_id: b.actor_id,
        op: b.op,
      }) {
        | Accepted(next_st) => next_st
        | Rejected(_) => acc
      }
    })
    // Lease acquisitions are not log entries, so only the lease fields may differ.
    { ...replayed, lease_holder: st.lease_holder, lease_epoch: st.lease_epoch } == st
  }
}
