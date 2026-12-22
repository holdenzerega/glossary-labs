// -*- mode: Bluespec; -*-
//
// Deterministic scenario and negative-security tests for the glossary-labs Quint spec.
// Run with: `quint test spec/glossary_tests.qnt`

module glossary_tests {
  import glossary_core.* from "./glossary_core"
  import glossary_invariants.* from "./glossary_invariants"
  import glossary_model.* from "./glossary_model"

  // Every scenario ends here, so each one also checks that its log alone rebuilds its final state.
  action noop_assert_invariants: bool = all {
    assert(AllInvariants),
    assert(log_replays(INITIAL_STATE, core)),
    core' = core,
    last_step' = last_step,
    ghost_erased_terms' = ghost_erased_terms,
    ghost_erased_sources' = ghost_erased_sources,
    ghost_erased_versions' = ghost_erased_versions,
    ghost_log_hashes' = ghost_log_hashes,
  }

  // Helper: assert `cmd` is accepted and advance state.
  action must_accept(actor_id: str, op: CmdOp): bool = {
    val cmd = active_cmd(core, actor_id, op)
    val res = apply(core, cmd)
    all {
      assert(AllInvariants),
      assert(match res {
        | Accepted(_) => true
        | Rejected(_) => false
      }),
      record_apply(cmd),
    }
  }

  // Helper: assert `cmd` is rejected with `expected_reason` and state does not mutate.
  action must_reject(actor_id: str, op: CmdOp, expected_reason: Rejection): bool = {
    val cmd = active_cmd(core, actor_id, op)
    val res = apply(core, cmd)
    all {
      assert(AllInvariants),
      assert(match res {
        | Accepted(_) => false
        | Rejected(r) => r.reason == expected_reason and r.unchanged == core
      }),
      record_apply(cmd),
    }
  }

  // Helper: assert raw `cmd` (e.g. stale writer token) is rejected with `expected_reason`.
  action must_reject_raw(cmd: Command, expected_reason: Rejection): bool = {
    val res = apply(core, cmd)
    all {
      assert(AllInvariants),
      assert(match res {
        | Accepted(_) => false
        | Rejected(r) => r.reason == expected_reason and r.unchanged == core
      }),
      record_apply(cmd),
    }
  }

  // 1. Draft -> InReview -> Certified, candidate v2 does not knock v1 offline,
  //    and certifying v2 atomically supersedes v1.
  run draftToCertifiedAndSupersededTest =
    init
      .then(must_accept("agent_analyst", ProposeDraft({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      })))
      .then(all {
        assert(serve_term(core, "agent_regulated", "t_std") == NotCertified),
        assert(serve_term(core, "agent_analyst", "t_std") == NotCertified),
        assert(match serve_term(core, "steward_a", "t_std") {
          | Served(s) => s.ver_id == 1 and s.tier == DraftTier
          | _ => false
        }),
        must_accept("steward_a", RequestReview(1)),
      })
      .then(must_accept("steward_a", SignCertification(1)))
      .then(all {
        assert(match serve_term(core, "agent_regulated", "t_std") {
          | Served(s) => s.ver_id == 1 and s.tier == CertifiedTier and s.payload == 101
          | _ => false
        }),
        must_accept("steward_b", ProposeDraft({
          term_id: "t_std",
          scope: OrgScope,
          source_id: "src_docs",
          payload_commitment: 202,
          referenced_cols: Set("col_1"),
        })),
      })
      .then(must_accept("steward_b", RequestReview(2)))
      .then(all {
        // v1 stays live as Certified while v2 is InReview!
        assert(match serve_term(core, "agent_regulated", "t_std") {
          | Served(s) => s.ver_id == 1 and s.payload == 101
          | _ => false
        }),
        must_accept("steward_b", SignCertification(2)),
      })
      .then(all {
        assert(core.versions.get(1).status == SupersededStatus),
        assert(is_active_certified(core.versions.get(2))),
        assert(match serve_term(core, "agent_regulated", "t_std") {
          | Served(s) => s.ver_id == 2 and s.payload == 202
          | _ => false
        }),
        noop_assert_invariants,
      })

  // 2. High-blast-radius terms require two human stewards from distinct teams;
  //    agents and duplicate same-team signatures cannot certify.
  run highBlastRadiusDistinctTeamQuorumTest =
    init
      .then(must_accept("system_sync", ProposeSourceAnchored({
        term_id: "t_crit",
        scope: OrgScope,
        source_id: "src_dbt",
        payload_commitment: 101,
        referenced_cols: Set("col_1", "col_2"),
      })))
      .then(all {
        assert(serve_term(core, "agent_regulated", "t_crit") == NotCertified),
        assert(match serve_term(core, "agent_analyst", "t_crit") {
          | Served(s) => s.ver_id == 1 and s.tier == SourceAnchoredTier
          | _ => false
        }),
        must_accept("system_sync", RequestReview(1)),
      })
      .then(must_reject("agent_regulated", SignCertification(1), Unauthorized))
      .then(must_reject("admin_1", SignCertification(1), Unauthorized))
      .then(must_accept("steward_a", SignCertification(1)))
      .then(all {
        // 1 of 2 teams signed: still InReview, not yet Certified.
        assert(core.versions.get(1).status == InReviewStatus),
        assert(core.versions.get(1).tier == SourceAnchoredTier),
        // Duplicate signature from the same steward does not complete quorum.
        must_accept("steward_a", SignCertification(1)),
      })
      .then(all {
        assert(core.versions.get(1).status == InReviewStatus),
        must_accept("steward_b", SignCertification(1)),
      })
      .then(all {
        assert(is_active_certified(core.versions.get(1))),
        assert(match serve_term(core, "agent_regulated", "t_crit") {
          | Served(s) => s.ver_id == 1 and s.tier == CertifiedTier
          | _ => false
        }),
        noop_assert_invariants,
      })

  // 3. Schema drift drops Certified and InReview versions to DriftedStatus and invalidates
  //    pre-drift partial quorum signatures (TOCTOU defense).
  run schemaDriftInvalidatesCertifiedAndStaleQuorumTest =
    init
      .then(must_accept("steward_a", ProposeDraft({
        term_id: "t_crit",
        scope: OrgScope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      })))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(must_accept("steward_a", SignCertification(1)))
      .then(must_accept("system_sync", ApplySchemaDiff(Set("col_1"))))
      .then(all {
        // Schema diff during review knocks v1 to DriftedStatus.
        assert(core.versions.get(1).status == DriftedStatus),
        must_accept("steward_b", RequestReview(1)),
      })
      .then(must_accept("steward_b", SignCertification(1)))
      .then(all {
        // steward_a's signature was at col_1=1, so steward_b signing at col_1=2 is only 1/2 valid!
        assert(core.versions.get(1).status == InReviewStatus),
        assert(core.versions.get(1).tier == DraftTier),
        must_accept("steward_a", SignCertification(1)),
      })
      .then(all {
        assert(is_active_certified(core.versions.get(1))),
        must_accept("system_sync", ApplySchemaDiff(Set("col_1"))),
      })
      .then(all {
        assert(core.versions.get(1).status == DriftedStatus),
        assert(serve_term(core, "agent_regulated", "t_crit") == NotCertified),
        noop_assert_invariants,
      })

  // 4. Team-scoped Certified definitions override OrgScope for team principals; unapproved
  //    team Drafts do not shadow OrgScope Certified; drifted team Certified blocks silent fallback.
  run teamScopeOverrideAndDriftedOverrideTest =
    init
      .then(must_accept("steward_b", ProposeDraft({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      })))
      .then(must_accept("steward_b", RequestReview(1)))
      .then(must_accept("steward_b", SignCertification(1)))
      .then(must_accept("agent_regulated", ProposeDraft({
        term_id: "t_std",
        scope: TeamAScope,
        source_id: "src_docs",
        payload_commitment: 202,
        referenced_cols: Set("col_2"),
      })))
      .then(all {
        assert(match serve_term(core, "agent_regulated", "t_std") {
          | Served(s) => s.ver_id == 1 and s.scope == OrgScope and s.payload == 101
          | _ => false
        }),
        must_accept("steward_a", RequestReview(2)),
      })
      .then(must_accept("steward_a", SignCertification(2)))
      .then(all {
        assert(match serve_term(core, "agent_regulated", "t_std") {
          | Served(s) => s.ver_id == 2 and s.scope == TeamAScope and s.payload == 202
          | _ => false
        }),
        assert(match serve_term(core, "agent_analyst", "t_std") {
          | Served(s) => s.ver_id == 1 and s.scope == OrgScope and s.payload == 101
          | _ => false
        }),
        must_accept("system_sync", ApplySchemaDiff(Set("col_2"))),
      })
      .then(all {
        assert(serve_term(core, "agent_regulated", "t_std") == NotCertified),
        assert(match serve_term(core, "agent_analyst", "t_std") {
          | Served(s) => s.ver_id == 1 and s.payload == 101
          | _ => false
        }),
        noop_assert_invariants,
      })

  // 5. Reject, Resubmit, RequestChanges, Deprecate, and Reinstate (plus drift guard on Reinstate).
  run rejectResubmitDeprecateReinstateTest =
    init
      .then(must_accept("agent_analyst", ProposeDraft({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      })))
      .then(must_accept("agent_analyst", RequestReview(1)))
      .then(must_accept("steward_a", RejectVersion(1)))
      .then(must_reject("agent_regulated", ResubmitDraft(1), Unauthorized))
      .then(must_accept("agent_analyst", ResubmitDraft(1)))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(must_accept("steward_a", RequestChanges(1)))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(must_accept("steward_a", SignCertification(1)))
      .then(must_accept("steward_a", DeprecateVersion(1)))
      .then(all {
        assert(serve_term(core, "agent_regulated", "t_std") == NotCertified),
        must_accept("steward_b", ReinstateVersion(1)),
      })
      .then(all {
        assert(is_active_certified(core.versions.get(1))),
        must_accept("steward_b", DeprecateVersion(1)),
      })
      .then(must_accept("system_sync", ApplySchemaDiff(Set("col_1"))))
      .then(must_reject("steward_b", ReinstateVersion(1), SchemaDrifted))
      .then(noop_assert_invariants)

  // 6. Two-person admin term erasure wipes keys/payloads, preserves log integrity, and blocks resurrection.
  run twoPersonTermErasureAndNoResurrectionTest =
    init
      .then(must_accept("steward_a", ProposeDraft({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_docs",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      })))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(must_accept("steward_a", SignCertification(1)))
      .then(must_reject("steward_a", ApproveTermErasure("t_std"), Unauthorized))
      .then(must_reject("agent_regulated", ApproveTermErasure("t_std"), Unauthorized))
      .then(must_accept("admin_1", ApproveTermErasure("t_std")))
      .then(all {
        assert(not(core.erased_terms.contains("t_std"))),
        must_accept("admin_1", ApproveTermErasure("t_std")),
      })
      .then(all {
        assert(not(core.erased_terms.contains("t_std"))),
        must_accept("admin_2", ApproveTermErasure("t_std")),
      })
      .then(all {
        assert(core.erased_terms.contains("t_std")),
        assert(core.term_keys.get("t_std") == RevokedKey),
        assert(core.versions.get(1).status == ErasedStatus),
        assert(core.versions.get(1).readable_payload == ErasedPayload),
        assert(serve_term(core, "agent_regulated", "t_std") == ErasedOutcome),
        assert(serve_term(core, "steward_a", "t_std") == ErasedOutcome),
        must_reject("steward_a", ProposeDraft({
          term_id: "t_std",
          scope: OrgScope,
          source_id: "src_docs",
          payload_commitment: 202,
          referenced_cols: Set("col_1"),
        }), TermErased),
      })
      .then(must_reject("system_sync", ProposeSourceAnchored({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_dbt",
        payload_commitment: 202,
        referenced_cols: Set("col_1"),
      }), TermErased))
      .then(must_reject("steward_a", ReinstateVersion(1), TermErased))
      .then(noop_assert_invariants)

  // 7. Two-person source erasure revokes uncertified Draft and Source-Anchored versions from that source,
  //    while human-signed Certified versions survive under their term key.
  run sourceErasureWipesUncertifiedAndSparesCertifiedTest =
    init
      .then(must_accept("system_sync", ProposeSourceAnchored({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_dbt",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      })))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(must_accept("steward_a", SignCertification(1)))
      .then(must_accept("system_sync", ProposeSourceAnchored({
        term_id: "t_crit",
        scope: OrgScope,
        source_id: "src_dbt",
        payload_commitment: 202,
        referenced_cols: Set("col_2"),
      })))
      .then(must_reject("steward_a", ApproveSourceErasure("src_dbt"), Unauthorized))
      .then(must_accept("admin_1", ApproveSourceErasure("src_dbt")))
      .then(must_accept("admin_1", ApproveSourceErasure("src_dbt")))
      .then(all {
        // One admin, even approving twice, erases nothing.
        assert(core.source_keys.get("src_dbt") == ActiveKey),
        assert(core.versions.get(2).status == ActiveStatus),
        must_accept("admin_2", ApproveSourceErasure("src_dbt")),
      })
      .then(all {
        assert(core.source_keys.get("src_dbt") == RevokedKey),
        assert(core.versions.get(2).status == ErasedStatus),
        assert(core.versions.get(2).readable_payload == ErasedPayload),
        assert(is_active_certified(core.versions.get(1))),
        assert(match serve_term(core, "agent_regulated", "t_std") {
          | Served(s) => s.ver_id == 1 and s.payload == 101
          | _ => false
        }),
        must_reject("system_sync", ProposeSourceAnchored({
          term_id: "t_crit",
          scope: OrgScope,
          source_id: "src_dbt",
          payload_commitment: 202,
          referenced_cols: Set("col_2"),
        }), SourceErased),
      })
      .then(noop_assert_invariants)

  // 8. Principal revocation and writer lease fencing across failover.
  run principalRevocationAndWriterFencingTest =
    init
      .then(must_accept("system_sync", ProposeSourceAnchored({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_dbt",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      })))
      .then(must_accept("admin_1", RevokePrincipal("agent_analyst")))
      .then(all {
        assert(serve_term(core, "agent_analyst", "t_std") == DeniedPrincipal),
        must_reject("agent_analyst", ProposeDraft({
          term_id: "t_std",
          scope: OrgScope,
          source_id: "src_docs",
          payload_commitment: 202,
          referenced_cols: Set("col_1"),
        }), Unauthorized),
      })
      .then(all {
        core' = acquire_lease(core, "w2"),
        last_step' = LeaseFailoverStep("w2"),
        ghost_erased_terms' = ghost_erased_terms,
        ghost_erased_sources' = ghost_erased_sources,
        ghost_erased_versions' = ghost_erased_versions,
        ghost_log_hashes' = ghost_log_hashes,
      })
      .then(must_reject_raw({
        writer_id: "w1",
        lease_epoch: 1,
        expected_prev_hash: core.head_hash,
        actor_id: "steward_a",
        op: RequestReview(1),
      }, FencedOut))
      .then(must_reject_raw({
        writer_id: "w2",
        lease_epoch: 2,
        expected_prev_hash: GENESIS_HASH,
        actor_id: "steward_a",
        op: RequestReview(1),
      }, FencedOut))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(noop_assert_invariants)

  pure def draft(term_id: str, scope: Scope, source_id: str, payload: int): CmdOp =
    ProposeDraft({
      term_id: term_id,
      scope: scope,
      source_id: source_id,
      payload_commitment: payload,
      referenced_cols: Set("col_1"),
    })

  pure def anchored(term_id: str, scope: Scope, payload: int): CmdOp =
    ProposeSourceAnchored({
      term_id: term_id,
      scope: scope,
      source_id: "src_dbt",
      payload_commitment: payload,
      referenced_cols: Set("col_1"),
    })

  // 9. Two stewards on the same team never satisfy a high-blast quorum.
  run sameTeamStewardsDoNotMeetHighBlastQuorumTest =
    init
      .then(must_accept("steward_a", draft("t_crit", OrgScope, "src_docs", 101)))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(must_accept("steward_a", SignCertification(1)))
      .then(must_accept("steward_c", SignCertification(1)))
      .then(all {
        assert(core.versions.get(1).approvals.size() == 2),
        assert(core.versions.get(1).status == InReviewStatus),
        must_accept("steward_b", SignCertification(1)),
      })
      .then(all {
        assert(is_active_certified(core.versions.get(1))),
        noop_assert_invariants,
      })

  // 10. Unknown terms and sources get a clean answer instead of an evaluation error.
  run unknownTermAndSourceTest =
    init
      .then(all {
        assert(serve_term(core, "steward_a", "t_missing") == NotFound),
        must_reject("steward_a", draft("t_missing", OrgScope, "src_docs", 101), UnknownTerm),
      })
      .then(must_reject("steward_a", draft("t_std", OrgScope, "src_missing", 101), UnknownSource))
      .then(must_reject("system_sync", ProposeSourceAnchored({
        term_id: "t_std",
        scope: OrgScope,
        source_id: "src_missing",
        payload_commitment: 101,
        referenced_cols: Set("col_1"),
      }), UnknownSource))
      .then(must_reject("admin_1", ApproveSourceErasure("src_missing"), UnknownSource))
      .then(noop_assert_invariants)

  // 11. Uncertified team versions never hide an org Certified definition; at equal tiers the team wins.
  run uncertifiedTeamVersionDoesNotShadowOrgCertifiedTest =
    init
      .then(must_accept("system_sync", anchored("t_std", OrgScope, 101)))
      .then(must_accept("system_sync", anchored("t_std", TeamAScope, 202)))
      .then(all {
        assert(match serve_term(core, "steward_a", "t_std") {
          | Served(s) => s.ver_id == 2 and s.scope == TeamAScope
          | _ => false
        }),
        must_accept("steward_b", RequestReview(1)),
      })
      .then(must_accept("steward_b", SignCertification(1)))
      .then(must_accept("agent_analyst", draft("t_std", TeamAScope, "src_docs", 202)))
      .then(all {
        assert(match serve_term(core, "steward_a", "t_std") {
          | Served(s) => s.ver_id == 1 and s.tier == CertifiedTier
          | _ => false
        }),
        noop_assert_invariants,
      })

  // 12. A drifted Certified version waiting for re-review is superseded once a newer version is
  //     certified, so signing it afterwards cannot bring the old definition back.
  run staleReviewCannotReplaceNewerCertifiedTest =
    init
      .then(must_accept("steward_b", draft("t_std", OrgScope, "src_docs", 101)))
      .then(must_accept("steward_b", RequestReview(1)))
      .then(must_accept("steward_b", SignCertification(1)))
      .then(must_accept("system_sync", ApplySchemaDiff(Set("col_1"))))
      .then(must_accept("steward_b", RequestReview(1)))
      .then(must_accept("steward_b", draft("t_std", OrgScope, "src_docs", 202)))
      .then(must_accept("steward_b", RequestReview(2)))
      .then(must_accept("steward_b", SignCertification(2)))
      .then(all {
        assert(core.versions.get(1).status == SupersededStatus),
        must_reject("steward_a", SignCertification(1), InvalidTransition),
      })
      .then(all {
        assert(is_active_certified(core.versions.get(2))),
        noop_assert_invariants,
      })

  // 13. A newer source commit supersedes an older Source-Anchored version even while it is in review,
  //     and certifying an older version leaves a newer Source-Anchored candidate in review alone.
  run newerSourceAnchoredSupersedesOlderInReviewTest =
    init
      .then(must_accept("system_sync", anchored("t_std", OrgScope, 101)))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(must_accept("system_sync", anchored("t_std", OrgScope, 202)))
      .then(all {
        assert(core.versions.get(1).status == SupersededStatus),
        must_reject("steward_a", SignCertification(1), InvalidTransition),
      })
      .then(must_accept("steward_a", draft("t_crit", OrgScope, "src_docs", 101)))
      .then(must_accept("system_sync", anchored("t_crit", OrgScope, 202)))
      .then(must_accept("steward_a", RequestReview(3)))
      .then(must_accept("steward_a", RequestReview(4)))
      .then(must_accept("steward_a", SignCertification(3)))
      .then(must_accept("steward_b", SignCertification(3)))
      .then(all {
        assert(is_active_certified(core.versions.get(3))),
        assert(core.versions.get(4).status == InReviewStatus),
        noop_assert_invariants,
      })

  // 14. The entry hash commits to the actor and the target of a command.
  run logHashBindsActorAndTargetTest =
    init.then(all {
      assert({
        val by_1 = apply(core, active_cmd(core, "admin_1", ApproveTermErasure("t_std")))
        val by_2 = apply(core, active_cmd(core, "admin_2", ApproveTermErasure("t_std")))
        val other = apply(core, active_cmd(core, "admin_1", ApproveTermErasure("t_crit")))
        match by_1 {
          | Accepted(a) => match by_2 {
              | Accepted(b) => match other {
                  | Accepted(c) => a.head_hash != b.head_hash and a.head_hash != c.head_hash
                  | Rejected(_) => false
                }
              | Rejected(_) => false
            }
          | Rejected(_) => false
        }
      }),
      noop_assert_invariants,
    })

  // 15. Only a human admin can replace the Cedar bundle, and doing so is a log entry that commits
  //     to the new bundle.
  run policyBundleActivationIsAdminOnlyAndLoggedTest =
    init
      .then(must_reject("system_sync", ActivatePolicyBundle(2), Unauthorized))
      .then(must_reject("steward_a", ActivatePolicyBundle(2), Unauthorized))
      .then(must_reject("agent_regulated", ActivatePolicyBundle(2), Unauthorized))
      .then(must_reject("admin_1", ActivatePolicyBundle(1), InvalidTransition))
      .then(must_reject("admin_1", ActivatePolicyBundle(-1), InvalidTransition))
      .then(must_accept("admin_1", ActivatePolicyBundle(2)))
      .then(all {
        assert(core.log_len == 1),
        assert(core.policy.bundle_hash == 2),
        assert(core.policy.policy_epoch == 2),
        assert(core.log_entries.get(1).body.op == ActivatePolicyBundle(2)),
        must_accept("admin_2", ActivatePolicyBundle(1)),
      })
      .then(all {
        assert(core.policy.bundle_hash == 1),
        noop_assert_invariants,
      })
}
