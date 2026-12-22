// -*- mode: Bluespec; -*-
//
// Deterministic scenario and negative-security tests for the glossary-labs Quint spec.
// Run with: `quint test spec/glossary_tests.qnt`

module glossary_tests {
  import glossary_core.* from "./glossary_core"
  import glossary_model.* from "./glossary_model"

  action noop_assert_invariants: bool = all {
    assert(AllInvariants),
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

  // 7. Source erasure revokes uncertified Draft and Source-Anchored versions from that source,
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
      .then(must_accept("admin_1", EraseSource("src_dbt")))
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
        expected_prev_hash: 999999,
        actor_id: "steward_a",
        op: RequestReview(1),
      }, FencedOut))
      .then(must_accept("steward_a", RequestReview(1)))
      .then(noop_assert_invariants)
}
