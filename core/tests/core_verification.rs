//! Comprehensive deterministic, cryptographic, RLS storage, and `proptest` property tests
//! for `glossary-core`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use ed25519_dalek::SigningKey;
use proptest::prelude::*;

use glossary_core::SafeAuditEvent;
use glossary_core::kernel::{
    ReplayError, acquire_lease, apply, apply_with_engine, check_state_invariants, replay_log,
    serve_term,
};
use glossary_core::policy::{
    CedarEngine, CedarPolicyBundleRecord, DEFAULT_CEDAR_POLICY, cedar_allows_op, min_tier_for_role,
    role_permits_op,
};
use glossary_core::receipt::{
    ReadReceipt, ReceiptVerifyError, SQL_CONFORMANCE_CHECK_KIND, SignedCheckpoint,
    SnapshotMerkleTree, SqlConformanceAttestation, verify_receipt_offline,
};
use glossary_core::storage::{
    FencedTenantWriter, MemoryTenantLogStore, POSTGRES_TENANT_LOG_MIGRATION_SQL,
    PersistedLogRecord, StorageError, TenantLogStore, TenantSession, TenantSnapshot, WriterLease,
};
use glossary_core::types::{
    BlastRadius, CmdOp, Command, CoreState, Edge, EdgeKind, Evidence, GENESIS_HASH, KeyStatus,
    MetricSpec, PayloadCommitment, PayloadOpt, PolicyState, Principal, ProposalParams, ReadOutcome,
    Rejection, RequiredDimension, Role, Scope, Team, TermKind, TermPayload, Tier, VersionStatus,
};

fn model_initial_state() -> CoreState {
    let principals = BTreeMap::from([
        (
            "steward_a".to_string(),
            Principal {
                id: "steward_a".to_string(),
                role: Role::Steward,
                team: Team::team_a(),
                home_scope: Scope::team_a(),
                is_human: true,
            },
        ),
        (
            "steward_b".to_string(),
            Principal {
                id: "steward_b".to_string(),
                role: Role::Steward,
                team: Team::team_b(),
                home_scope: Scope::Org,
                is_human: true,
            },
        ),
        (
            "steward_c".to_string(),
            Principal {
                id: "steward_c".to_string(),
                role: Role::Steward,
                team: Team::team_a(),
                home_scope: Scope::Org,
                is_human: true,
            },
        ),
        (
            "admin_1".to_string(),
            Principal {
                id: "admin_1".to_string(),
                role: Role::Admin,
                team: Team::team_a(),
                home_scope: Scope::Org,
                is_human: true,
            },
        ),
        (
            "admin_2".to_string(),
            Principal {
                id: "admin_2".to_string(),
                role: Role::Admin,
                team: Team::team_b(),
                home_scope: Scope::Org,
                is_human: true,
            },
        ),
        (
            "agent_regulated".to_string(),
            Principal {
                id: "agent_regulated".to_string(),
                role: Role::RegulatedAgent,
                team: Team::team_a(),
                home_scope: Scope::team_a(),
                is_human: false,
            },
        ),
        (
            "agent_analyst".to_string(),
            Principal {
                id: "agent_analyst".to_string(),
                role: Role::AnalystAgent,
                team: Team::NoTeam,
                home_scope: Scope::Org,
                is_human: false,
            },
        ),
        (
            "system_sync".to_string(),
            Principal {
                id: "system_sync".to_string(),
                role: Role::System,
                team: Team::NoTeam,
                home_scope: Scope::Org,
                is_human: false,
            },
        ),
    ]);

    CoreState {
        lease_holder: "w1".to_string(),
        lease_epoch: 1,
        principals,
        policy: PolicyState {
            policy_epoch: 1,
            bundle_hash: PayloadCommitment::Symbolic(1),
            revoked: BTreeSet::new(),
            analyst_allows_draft: false,
        },
        term_blast: BTreeMap::from([
            ("t_std".to_string(), BlastRadius::Standard),
            ("t_crit".to_string(), BlastRadius::High),
        ]),
        term_keys: BTreeMap::from([
            ("t_std".to_string(), KeyStatus::Active),
            ("t_crit".to_string(), KeyStatus::Active),
        ]),
        source_keys: BTreeMap::from([
            ("src_dbt".to_string(), KeyStatus::Active),
            ("src_docs".to_string(), KeyStatus::Active),
        ]),
        erased_terms: BTreeSet::new(),
        erased_sources: BTreeSet::new(),
        pending_term_erasures: BTreeMap::new(),
        pending_source_erasures: BTreeMap::new(),
        erasure_checkpoints: BTreeMap::new(),
        col_epochs: BTreeMap::from([("col_1".to_string(), 1), ("col_2".to_string(), 1)]),
        versions: BTreeMap::new(),
        next_ver_id: 1,
        log_entries: BTreeMap::new(),
        log_len: 0,
        head_hash: GENESIS_HASH,
    }
}

fn active_cmd(st: &CoreState, actor_id: &str, op: CmdOp) -> Command {
    Command {
        writer_id: st.lease_holder.clone(),
        lease_epoch: st.lease_epoch,
        expected_prev_hash: st.head_hash,
        actor_id: actor_id.to_string(),
        op,
    }
}

fn draft_op(term_id: &str, scope: Scope, source_id: &str, payload: i64, col: &str) -> CmdOp {
    CmdOp::ProposeDraft(ProposalParams {
        term_id: term_id.to_string(),
        scope,
        source_id: source_id.to_string(),
        payload_commitment: PayloadCommitment::Symbolic(payload),
        referenced_cols: BTreeSet::from([col.to_string()]),
    })
}

fn anchored_op(term_id: &str, scope: Scope, payload: i64, col: &str) -> CmdOp {
    CmdOp::ProposeSourceAnchored(ProposalParams {
        term_id: term_id.to_string(),
        scope,
        source_id: "src_dbt".to_string(),
        payload_commitment: PayloadCommitment::Symbolic(payload),
        referenced_cols: BTreeSet::from([col.to_string()]),
    })
}

#[test]
fn cedar_policy_exhaustively_matches_independent_role_table_and_tier_floors() {
    let roles = [
        Role::Steward,
        Role::Admin,
        Role::RegulatedAgent,
        Role::AnalystAgent,
        Role::System,
    ];
    let sample_ops = [
        draft_op("t_std", Scope::Org, "src_docs", 101, "col_1"),
        anchored_op("t_std", Scope::Org, 202, "col_1"),
        CmdOp::RequestReview(1),
        CmdOp::SignCertification(1),
        CmdOp::RejectVersion(1),
        CmdOp::RequestChanges(1),
        CmdOp::ResubmitDraft(1),
        CmdOp::DeprecateVersion(1),
        CmdOp::ReinstateVersion(1),
        CmdOp::ApplySchemaDiff(BTreeSet::from(["col_1".to_string()])),
        CmdOp::ApproveTermErasure("t_std".to_string()),
        CmdOp::ApproveSourceErasure("src_dbt".to_string()),
        CmdOp::RevokePrincipal("agent_analyst".to_string()),
        CmdOp::SetAnalystDraftPolicy(true),
        CmdOp::ActivatePolicyBundle(PayloadCommitment::Symbolic(2)),
    ];

    for role in roles {
        for is_human in [false, true] {
            let principal = Principal {
                id: "actor_x".to_string(),
                role,
                team: Team::team_a(),
                home_scope: Scope::Org,
                is_human,
            };

            for revoked in [false, true] {
                for analyst_allows_draft in [false, true] {
                    let mut rev_set = BTreeSet::new();
                    if revoked {
                        rev_set.insert("actor_x".to_string());
                    }
                    let policy = PolicyState {
                        policy_epoch: 1,
                        bundle_hash: PayloadCommitment::Symbolic(1),
                        revoked: rev_set,
                        analyst_allows_draft,
                    };

                    for op in &sample_ops {
                        let cedar_verdict = cedar_allows_op(&policy, &principal, op);
                        let spec_verdict = !revoked && role_permits_op(&principal, op);
                        assert_eq!(
                            cedar_verdict, spec_verdict,
                            "Cedar/spec mismatch for role={role:?} is_human={is_human} revoked={revoked} op={op:?}"
                        );
                    }

                    if !revoked {
                        let expected_floor = match role {
                            Role::RegulatedAgent => 3,
                            Role::AnalystAgent => {
                                if analyst_allows_draft {
                                    1
                                } else {
                                    2
                                }
                            }
                            Role::Steward | Role::Admin | Role::System => 1,
                        };
                        assert_eq!(min_tier_for_role(&policy, &principal), expected_floor);
                    } else {
                        assert_eq!(min_tier_for_role(&policy, &principal), u8::MAX);
                    }
                }
            }
        }
    }
}

#[test]
fn custom_cedar_forbid_policy_blocks_otherwise_allowed_operation() {
    let custom_src = format!(
        "{}\nforbid(principal == Principal::\"steward_a\", action == Action::\"DeprecateVersion\", resource);",
        glossary_core::policy::DEFAULT_CEDAR_POLICY
    );
    let custom_engine = CedarEngine::from_cedar_str(&custom_src).unwrap();

    let mut st = model_initial_state();
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "steward_a",
            draft_op("t_std", Scope::Org, "src_docs", 101, "col_1"),
        ),
    )
    .unwrap();
    (st, _) = apply(&st, &active_cmd(&st, "steward_a", CmdOp::RequestReview(1))).unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_a", CmdOp::SignCertification(1)),
    )
    .unwrap();

    let dep_by_a = active_cmd(&st, "steward_a", CmdOp::DeprecateVersion(1));
    assert_eq!(
        apply_with_engine(&st, &dep_by_a, &custom_engine),
        Err(Rejection::Unauthorized)
    );

    let dep_by_b = active_cmd(&st, "steward_b", CmdOp::DeprecateVersion(1));
    let (st2, _) = apply_with_engine(&st, &dep_by_b, &custom_engine).unwrap();
    assert_eq!(st2.versions[&1].status, VersionStatus::Deprecated);
}

#[test]
fn high_blast_quorum_toctou_drift_scope_override_and_stale_review_supersession() {
    let mut st = model_initial_state();

    // 1. High-blast term requires distinct teams: steward_a + steward_c (both TeamA) do NOT certify.
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "steward_a",
            draft_op("t_crit", Scope::Org, "src_docs", 101, "col_1"),
        ),
    )
    .unwrap();
    (st, _) = apply(&st, &active_cmd(&st, "steward_a", CmdOp::RequestReview(1))).unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_a", CmdOp::SignCertification(1)),
    )
    .unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_c", CmdOp::SignCertification(1)),
    )
    .unwrap();
    assert_eq!(st.versions[&1].status, VersionStatus::InReview);
    assert_eq!(st.versions[&1].tier, Tier::Draft);

    // 2. Schema drift mid-quorum invalidates pre-drift signatures (TOCTOU defense).
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "system_sync",
            CmdOp::ApplySchemaDiff(BTreeSet::from(["col_1".to_string()])),
        ),
    )
    .unwrap();
    assert_eq!(st.versions[&1].status, VersionStatus::Drifted);
    (st, _) = apply(&st, &active_cmd(&st, "steward_b", CmdOp::RequestReview(1))).unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_b", CmdOp::SignCertification(1)),
    )
    .unwrap();
    assert_eq!(st.versions[&1].status, VersionStatus::InReview);

    // Re-signing at col_1=2 by steward_a completes the distinct-team quorum.
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_a", CmdOp::SignCertification(1)),
    )
    .unwrap();
    assert!(st.versions[&1].is_active_certified());

    // 3. Uncertified team SourceAnchored version cannot shadow OrgScope Certified!
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "system_sync",
            anchored_op("t_crit", Scope::team_a(), 202, "col_2"),
        ),
    )
    .unwrap();
    match serve_term(&st, "steward_a", "t_crit") {
        ReadOutcome::Served(s) => {
            assert_eq!(s.ver_id, 1);
            assert_eq!(s.tier, Tier::Certified);
            assert_eq!(s.scope, Scope::Org);
        }
        other => panic!("expected OrgScope Certified v1, got {other:?}"),
    }

    // 4. Stale re-review of drifted v1 is superseded when replacement v3 is certified.
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "system_sync",
            CmdOp::ApplySchemaDiff(BTreeSet::from(["col_1".to_string()])),
        ),
    )
    .unwrap();
    (st, _) = apply(&st, &active_cmd(&st, "steward_a", CmdOp::RequestReview(1))).unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "steward_a",
            draft_op("t_crit", Scope::Org, "src_docs", 303, "col_2"),
        ),
    )
    .unwrap();
    (st, _) = apply(&st, &active_cmd(&st, "steward_a", CmdOp::RequestReview(3))).unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_a", CmdOp::SignCertification(3)),
    )
    .unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_b", CmdOp::SignCertification(3)),
    )
    .unwrap();
    assert_eq!(st.versions[&1].status, VersionStatus::Superseded);
    assert_eq!(
        apply(
            &st,
            &active_cmd(&st, "steward_b", CmdOp::SignCertification(1))
        ),
        Err(Rejection::InvalidTransition)
    );

    check_state_invariants(&st).unwrap();
    let entries: Vec<_> = st.log_entries.values().cloned().collect();
    assert_eq!(replay_log(&model_initial_state(), &entries).unwrap(), st);
}

#[test]
fn merkle_receipt_verifies_offline_with_compact_proof_and_survives_sibling_erasure() {
    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let verifying_key = signing_key.verifying_key();

    // Build a 1,000-term state to verify O(log2 N) proof compactness (< 500 bytes at ~1k-10k terms)
    // and offline verification survival after another term in that snapshot is erased.
    let mut st = model_initial_state();
    for idx in 0..1_000 {
        let tid = format!("term_{idx:04}");
        st.term_blast.insert(tid.clone(), BlastRadius::Standard);
        st.term_keys.insert(tid.clone(), KeyStatus::Active);

        let salt = [idx as u8; 16];
        let payload = TermPayload {
            term_id: tid.clone(),
            kind: TermKind::Metric,
            name: format!("Metric {idx}"),
            aliases: vec![format!("m_{idx}")],
            definition: "Net settled payment volume excluding reversals".to_string(),
            metric: Some(MetricSpec {
                expression: "SUM(settled_amount_cents) / 100.0".to_string(),
                grain: "transaction_id".to_string(),
                joins: vec![],
                mandatory_filters: vec!["status = 'SETTLED'".to_string()],
                required_dimensions: vec![RequiredDimension {
                    name: "currency_basis".to_string(),
                    allowed_values: vec!["settlement".to_string(), "presentment".to_string()],
                    default: Some("settlement".to_string()),
                    must_clarify: false,
                }],
                dialect_sql: BTreeMap::from([(
                    "snowflake".to_string(),
                    "SUM(settled_amount_cents) / 100.0".to_string(),
                )]),
            }),
            owner_id: "dir_usr_42".to_string(),
            tags: vec!["finance".to_string()],
            edges: vec![Edge {
                from: tid.clone(),
                to: "payments.settled_amount_cents".to_string(),
                kind: EdgeKind::BackedByColumn,
            }],
            evidence: vec![Evidence {
                term_id: tid.clone(),
                source_uri: "dbt://models/marts/payments.yml".to_string(),
                git_sha: Some("4f9c2e1a7b3d".to_string()),
                pr_approver: Some("steward_a".to_string()),
                span: "L12-L34".to_string(),
                extractor_version: "0.1.0".to_string(),
                confidence_bps: 10_000,
            }],
        };
        let commitment = PayloadCommitment::from_term_payload(&salt, &payload);

        let prop = CmdOp::ProposeSourceAnchored(ProposalParams {
            term_id: tid,
            scope: Scope::Org,
            source_id: "src_dbt".to_string(),
            payload_commitment: commitment,
            referenced_cols: BTreeSet::from(["col_1".to_string()]),
        });
        (st, _) = apply(&st, &active_cmd(&st, "system_sync", prop)).unwrap();
    }

    // Certify term_0042 (`ver_id == 43`) so a regulated agent can read it.
    (st, _) = apply(&st, &active_cmd(&st, "steward_a", CmdOp::RequestReview(43))).unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(&st, "steward_a", CmdOp::SignCertification(43)),
    )
    .unwrap();

    let ReadOutcome::Served(served_42) = serve_term(&st, "agent_regulated", "term_0042") else {
        panic!("expected term_0042 to be served as Certified");
    };

    let tree_ckpt_1 = SnapshotMerkleTree::from_core_state("tenant_acme", &st);
    assert_eq!(tree_ckpt_1.leaf_count(), 1_000);
    let signed_ckpt_1 =
        SignedCheckpoint::sign("tenant_acme", &st, &tree_ckpt_1, &signing_key).unwrap();
    signed_ckpt_1.verify(&verifying_key).unwrap();

    let mut receipt = ReadReceipt::issue(
        "tenant_acme",
        &st,
        &tree_ckpt_1,
        CedarEngine::global_default(),
        "agent_regulated",
        Scope::Org,
        &[served_42],
        1_798_000_123_456,
        None,
        &signing_key,
    )
    .unwrap();

    // At 1,000 terms, Merkle depth is 10 steps * 33 bytes = 330 bytes (< 500 bytes target!).
    assert!(receipt.term_proofs[0].path.len() <= 10);
    let raw_proof_bytes = receipt.term_proofs[0].path.len() * 33;
    assert!(raw_proof_bytes < 500);

    // Attach a `verify_sql` conformance check and verify offline.
    let sql_check = SqlConformanceAttestation::new(
        "SELECT SUM(settled_amount_cents) / 100.0 FROM payments WHERE status = 'SETTLED'",
        true,
        true,
        true,
        vec![],
    );
    assert_eq!(sql_check.check_kind, SQL_CONFORMANCE_CHECK_KIND);
    receipt.attach_sql_conformance(sql_check, &signing_key);

    // Now erase sibling `term_0043` via two-person admin approval.
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "admin_1",
            CmdOp::ApproveTermErasure("term_0043".to_string()),
        ),
    )
    .unwrap();
    (st, _) = apply(
        &st,
        &active_cmd(
            &st,
            "admin_2",
            CmdOp::ApproveTermErasure("term_0043".to_string()),
        ),
    )
    .unwrap();
    assert!(st.erased_terms.contains("term_0043"));

    // Auditor years later has ONLY `verifying_key` and `signed_ckpt_1.state_merkle_root`:
    // receipt for `term_0042` still verifies offline cleanly!
    verify_receipt_offline(&receipt, &verifying_key, signed_ckpt_1.state_merkle_root).unwrap();

    // Tampering with the checkpoint root, signature, or conformance label must fail closed.
    let wrong_root = SnapshotMerkleTree::from_core_state("tenant_acme", &st).root();
    assert_eq!(
        verify_receipt_offline(&receipt, &verifying_key, wrong_root),
        Err(ReceiptVerifyError::CheckpointRootMismatch)
    );

    let mut bad_label = receipt.clone();
    bad_label.sql_conformance.as_mut().unwrap().check_kind = "proof_of_compliance".to_string();
    assert_eq!(
        verify_receipt_offline(&bad_label, &verifying_key, signed_ckpt_1.state_merkle_root),
        Err(ReceiptVerifyError::InvalidConformanceLabel)
    );

    let mut tampered_policy = receipt.clone();
    tampered_policy.policy_decision.timestamp_unix_ms += 1;
    assert_eq!(
        verify_receipt_offline(
            &tampered_policy,
            &verifying_key,
            signed_ckpt_1.state_merkle_root
        ),
        Err(ReceiptVerifyError::InvalidReceiptSignature)
    );

    // Unauthorized receipt issuance must fail closed:
    // `term_0001` (`ver_id == 2`) is only `SourceAnchored`, so `agent_regulated` cannot be issued a receipt for it!
    let ReadOutcome::Served(served_01_analyst) = serve_term(&st, "agent_analyst", "term_0001")
    else {
        panic!("expected term_0001 to be served to analyst");
    };

    // The state has moved on since `tree_ckpt_1`, so neither a receipt nor a checkpoint may be
    // signed over its outdated root.
    let stale = ReceiptVerifyError::StaleSnapshot {
        tree_seq: signed_ckpt_1.checkpoint_seq,
        state_seq: st.log_len,
    };
    assert_eq!(
        ReadReceipt::issue(
            "tenant_acme",
            &st,
            &tree_ckpt_1,
            CedarEngine::global_default(),
            "agent_analyst",
            Scope::Org,
            std::slice::from_ref(&served_01_analyst),
            1_798_000_123_456,
            None,
            &signing_key,
        ),
        Err(stale)
    );
    assert!(matches!(
        SignedCheckpoint::sign("tenant_acme", &st, &tree_ckpt_1, &signing_key),
        Err(ReceiptVerifyError::StaleSnapshot { .. })
    ));
    let tree_ckpt_2 = SnapshotMerkleTree::from_core_state("tenant_acme", &st);
    assert_eq!(
        ReadReceipt::issue(
            "tenant_acme",
            &st,
            &tree_ckpt_2,
            CedarEngine::global_default(),
            "agent_regulated",
            Scope::team_a(),
            std::slice::from_ref(&served_01_analyst),
            1_798_000_123_456,
            None,
            &signing_key,
        ),
        Err(ReceiptVerifyError::UnauthorizedTermRead {
            caller_id: "agent_regulated".to_string(),
            term_id: "term_0001".to_string(),
            ver_id: 2,
        })
    );

    // Forged resolved_scope or unknown caller must also fail closed.
    assert_eq!(
        ReadReceipt::issue(
            "tenant_acme",
            &st,
            &tree_ckpt_2,
            CedarEngine::global_default(),
            "ghost_caller",
            Scope::Org,
            std::slice::from_ref(&served_01_analyst),
            1_798_000_123_456,
            None,
            &signing_key,
        ),
        Err(ReceiptVerifyError::UnauthorizedCaller {
            caller_id: "ghost_caller".to_string(),
        })
    );
    assert_eq!(
        ReadReceipt::issue(
            "tenant_acme",
            &st,
            &tree_ckpt_2,
            CedarEngine::global_default(),
            "agent_analyst",
            Scope::team_a(),
            std::slice::from_ref(&served_01_analyst),
            1_798_000_123_456,
            None,
            &signing_key,
        ),
        Err(ReceiptVerifyError::InvalidResolvedScope)
    );
}

#[test]
fn storage_enforces_rls_fencing_policy_schedule_tail_integrity_and_scoped_ciphertext_erasure() {
    assert!(POSTGRES_TENANT_LOG_MIGRATION_SQL.contains("FORCE ROW LEVEL SECURITY"));
    assert!(POSTGRES_TENANT_LOG_MIGRATION_SQL.contains("tenant_isolation_log_p0"));
    assert!(POSTGRES_TENANT_LOG_MIGRATION_SQL.contains("pg_advisory_xact_lock"));

    let store = MemoryTenantLogStore::new();
    let init_st = model_initial_state();

    let mut w1_acme =
        FencedTenantWriter::recover_and_acquire("tenant_acme", "w1", &init_st, store.clone())
            .unwrap();
    assert_eq!(w1_acme.lease_epoch(), 1);

    // Non-term commands (`ApplySchemaDiff`) must never accept unattributed `encrypted_payload`s.
    assert_eq!(
        w1_acme.execute(
            "system_sync",
            CmdOp::ApplySchemaDiff(BTreeSet::from(["col_1".to_string()])),
            Some(b"stray_unattributed_ciphertext".to_vec()),
        ),
        Err(StorageError::UnattributedPayload {
            action: "ApplySchemaDiff"
        })
    );

    // Propose v1 (`t_std`, `src_dbt`) AND attach a payload on `RequestReview(1)` too!
    let e1 = w1_acme
        .execute(
            "system_sync",
            anchored_op("t_std", Scope::Org, 101, "col_1"),
            Some(b"ciphertext_v1_proposal".to_vec()),
        )
        .unwrap();
    let audit = SafeAuditEvent::from_log_entry("tenant_acme", &e1);
    assert_eq!(audit.action, "ProposeSourceAnchored");

    w1_acme
        .execute(
            "steward_a",
            CmdOp::RequestReview(1),
            Some(b"ciphertext_v1_review_note".to_vec()),
        )
        .unwrap();
    w1_acme
        .execute("steward_a", CmdOp::SignCertification(1), None)
        .unwrap();

    // Under default policy, `steward_a` can deprecate v1, and `steward_b` reinstates v1.
    w1_acme
        .execute("steward_a", CmdOp::DeprecateVersion(1), None)
        .unwrap();
    w1_acme
        .execute("steward_b", CmdOp::ReinstateVersion(1), None)
        .unwrap();

    // Activate a tightened Cedar policy as `seq = 6`, in force from `seq = 7`, forbidding `steward_a` from `DeprecateVersion`.
    let tightened = format!(
        "{}\nforbid(principal == Principal::\"steward_a\", action == Action::\"DeprecateVersion\", resource);",
        glossary_core::policy::DEFAULT_CEDAR_POLICY
    );
    let activation = w1_acme
        .activate_cedar_policy("admin_1", &tightened)
        .unwrap();
    assert_eq!(activation.body.seq, 6);
    assert_eq!(activation.body.actor_id, "admin_1");
    assert_eq!(
        w1_acme.execute("steward_a", CmdOp::DeprecateVersion(1), None),
        Err(StorageError::Rejected(Rejection::Unauthorized))
    );

    // Propose uncertified v2 (`t_crit`, `src_dbt`) with payloads on BOTH `ProposeSourceAnchored` and `RequestReview(2)`.
    w1_acme
        .execute(
            "system_sync",
            anchored_op("t_crit", Scope::Org, 202, "col_2"),
            Some(b"ciphertext_v2_source_key".to_vec()),
        )
        .unwrap();
    w1_acme
        .execute(
            "steward_b",
            CmdOp::RequestReview(2),
            Some(b"ciphertext_v2_review_note".to_vec()),
        )
        .unwrap();

    // RLS blocks cross-tenant reads from another tenant's session!
    let other_session = TenantSession::new("tenant_globex");
    assert!(matches!(
        store.read_log(&other_session, "tenant_acme"),
        Err(StorageError::RlsTenantViolation { .. })
    ));

    // Failover: `w2` acquires lease for `tenant_acme` (replaying `w1`'s 8 log entries across the policy upgrade!)
    // and permanently deposes `w1`.
    let mut w2_acme =
        FencedTenantWriter::recover_and_acquire("tenant_acme", "w2", &init_st, store.clone())
            .unwrap();
    assert_eq!(w2_acme.lease_epoch(), 2);
    assert_eq!(w2_acme.state().log_len, 8);

    // Tightened Cedar policy persisted and remains enforced on `w2` after failover!
    assert_eq!(
        w2_acme.execute("steward_a", CmdOp::DeprecateVersion(1), None),
        Err(StorageError::Rejected(Rejection::Unauthorized))
    );

    // Deposed `w1` gets non-retryable `WriterDeposed` (distinct from `HeadConflict`).
    let deposed_err = w1_acme
        .execute("steward_b", CmdOp::RejectVersion(2), None)
        .unwrap_err();
    assert!(matches!(deposed_err, StorageError::WriterDeposed { .. }));
    assert!(!deposed_err.is_retryable());

    // Two-admin source erasure on `src_dbt` wipes BOTH v2's proposal ciphertext AND v2's RequestReview ciphertext,
    // while sparing Certified v1's proposal + RequestReview ciphertexts!
    w2_acme
        .execute(
            "admin_1",
            CmdOp::ApproveSourceErasure("src_dbt".to_string()),
            None,
        )
        .unwrap();
    w2_acme
        .execute(
            "admin_2",
            CmdOp::ApproveSourceErasure("src_dbt".to_string()),
            None,
        )
        .unwrap();

    let acme_session = TenantSession::new("tenant_acme");
    let rows = store.read_log(&acme_session, "tenant_acme").unwrap();
    assert_eq!(
        rows[0].encrypted_payload.as_deref(),
        Some(b"ciphertext_v1_proposal".as_slice())
    );
    assert_eq!(
        rows[1].encrypted_payload.as_deref(),
        Some(b"ciphertext_v1_review_note".as_slice())
    );
    assert_eq!(rows[6].encrypted_payload, None);
    assert_eq!(rows[7].encrypted_payload, None);

    // Two-admin term erasure on `t_std` wipes ALL remaining ciphertexts (including `RequestReview(1)`!).
    w2_acme
        .execute(
            "admin_1",
            CmdOp::ApproveTermErasure("t_std".to_string()),
            None,
        )
        .unwrap();
    w2_acme
        .execute(
            "admin_2",
            CmdOp::ApproveTermErasure("t_std".to_string()),
            None,
        )
        .unwrap();

    let rows_after_term_erase = store.read_log(&acme_session, "tenant_acme").unwrap();
    assert!(
        rows_after_term_erase
            .iter()
            .all(|r| r.encrypted_payload.is_none())
    );

    let w3_recovered =
        FencedTenantWriter::recover_and_acquire("tenant_acme", "w3", &init_st, store.clone())
            .unwrap();
    assert!(w3_recovered.state().erased_terms.contains("t_std"));
    assert!(w3_recovered.state().erased_sources.contains("src_dbt"));
    check_state_invariants(w3_recovered.state()).unwrap();

    // Missing tail row relative to lease head must fail closed with `CorruptOrTruncatedLog`.
    store.simulate_tail_truncation("tenant_acme");
    let trunc_res = FencedTenantWriter::recover_and_acquire("tenant_acme", "w4", &init_st, store);
    assert!(matches!(
        trunc_res,
        Err(StorageError::CorruptOrTruncatedLog { .. })
    ));
}

/// Wraps the in-memory store to lose the reply of a committed append, or to alter stored bundles.
#[derive(Clone, Default)]
struct FaultyStore {
    inner: MemoryTenantLogStore,
    lose_next_reply: Arc<AtomicBool>,
    drop_bundles_from_seq: Arc<AtomicI64>,
}

impl FaultyStore {
    fn alter(&self, mut snap: TenantSnapshot) -> TenantSnapshot {
        let from = self.drop_bundles_from_seq.load(Ordering::SeqCst);
        if from > 0 {
            snap.policy_bundles.retain(|b| b.effective_from_seq < from);
        }
        snap
    }
}

impl TenantLogStore for FaultyStore {
    fn acquire_writer_lease(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<WriterLease, StorageError> {
        self.inner
            .acquire_writer_lease(session, tenant_id, writer_id)
    }

    fn append_fenced(
        &self,
        session: &TenantSession,
        record: PersistedLogRecord,
        promoted: Option<i64>,
        purge_term: Option<&str>,
        purge_source: Option<&str>,
        bundle: Option<&CedarPolicyBundleRecord>,
    ) -> Result<(), StorageError> {
        self.inner
            .append_fenced(session, record, promoted, purge_term, purge_source, bundle)?;
        if self.lose_next_reply.swap(false, Ordering::SeqCst) {
            return Err(StorageError::Backend("connection closed".to_string()));
        }
        Ok(())
    }

    fn read_log(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<PersistedLogRecord>, StorageError> {
        self.inner.read_log(session, tenant_id)
    }

    fn read_policy_bundles(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<CedarPolicyBundleRecord>, StorageError> {
        self.inner.read_policy_bundles(session, tenant_id)
    }

    fn put_checkpoint(
        &self,
        session: &TenantSession,
        checkpoint: SignedCheckpoint,
    ) -> Result<(), StorageError> {
        self.inner.put_checkpoint(session, checkpoint)
    }

    fn get_checkpoint(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        checkpoint_seq: i64,
    ) -> Result<Option<SignedCheckpoint>, StorageError> {
        self.inner
            .get_checkpoint(session, tenant_id, checkpoint_seq)
    }

    fn acquire_lease_and_read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
        starting_bundle: &CedarPolicyBundleRecord,
    ) -> Result<TenantSnapshot, StorageError> {
        self.inner
            .acquire_lease_and_read_snapshot(session, tenant_id, writer_id, starting_bundle)
            .map(|s| self.alter(s))
    }

    fn read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Option<TenantSnapshot>, StorageError> {
        Ok(self
            .inner
            .read_snapshot(session, tenant_id)?
            .map(|s| self.alter(s)))
    }
}

#[test]
fn logs_replay_under_the_starting_policy_saved_with_the_tenant_not_the_compiled_default() {
    let store = MemoryTenantLogStore::new();
    let init = model_initial_state();

    // Stand in for an earlier build whose default policy also let stewards submit schema diffs.
    let older_default = CedarEngine::from_cedar_str(&format!(
        "{DEFAULT_CEDAR_POLICY}\npermit(principal == Principal::\"steward_a\", action == Action::\"ApplySchemaDiff\", resource);"
    ))
    .unwrap();
    store
        .acquire_lease_and_read_snapshot(
            &TenantSession::new("acme"),
            "acme",
            "w0",
            &older_default.to_record(1),
        )
        .unwrap();

    let mut w1 =
        FencedTenantWriter::recover_and_acquire("acme", "w1", &init, store.clone()).unwrap();
    w1.execute(
        "steward_a",
        CmdOp::ApplySchemaDiff(BTreeSet::from(["col_1".to_string()])),
        None,
    )
    .unwrap();

    let w2 = FencedTenantWriter::recover_and_acquire("acme", "w2", &init, store.clone()).unwrap();
    assert_eq!(w2.state().log_len, 1);
    assert_eq!(
        w2.current_cedar_engine().source_hash(),
        older_default.source_hash()
    );

    // A brand-new tenant gets the current default, saved at sequence 1.
    FencedTenantWriter::recover_and_acquire("globex", "w1", &init, store.clone()).unwrap();
    assert_eq!(
        store
            .read_policy_bundles(&TenantSession::new("globex"), "globex")
            .unwrap(),
        vec![CedarEngine::global_default().to_record(1)]
    );
}

#[test]
fn policy_activation_is_admin_only_logged_and_checked_on_recovery() {
    let store = FaultyStore::default();
    let init = model_initial_state();
    let mut w =
        FencedTenantWriter::recover_and_acquire("acme", "w1", &init, store.clone()).unwrap();
    let unauthorized = Err(StorageError::Rejected(Rejection::Unauthorized));
    let allow_all = "permit(principal, action, resource);";

    for actor in ["system_sync", "steward_a", "agent_regulated"] {
        assert_eq!(w.activate_cedar_policy(actor, allow_all), unauthorized);
    }
    assert_eq!(w.state().log_len, 0);

    let entry = w.activate_cedar_policy("admin_1", allow_all).unwrap();
    let allow_all_hash = CedarEngine::from_cedar_str(allow_all)
        .unwrap()
        .bundle_commitment();
    assert_eq!(entry.body.seq, 1);
    assert_eq!(entry.body.op, CmdOp::ActivatePolicyBundle(allow_all_hash));
    assert_eq!(w.state().policy.bundle_hash, allow_all_hash);

    // Even a bundle that permits everything does not let another role replace the bundle.
    assert_eq!(
        w.activate_cedar_policy("system_sync", DEFAULT_CEDAR_POLICY),
        unauthorized
    );
    // The bundle's text has to come with its hash.
    assert!(matches!(
        w.execute(
            "admin_1",
            CmdOp::ActivatePolicyBundle(CedarEngine::global_default().bundle_commitment()),
            None
        ),
        Err(StorageError::Policy(_))
    ));
    // A bundle nobody could replace afterwards is refused, and so is the one already in force.
    assert!(matches!(
        w.activate_cedar_policy("admin_1", "forbid(principal, action, resource);"),
        Err(StorageError::Policy(_))
    ));
    assert_eq!(
        w.activate_cedar_policy("admin_1", allow_all),
        Err(StorageError::Rejected(Rejection::InvalidTransition))
    );
    assert_eq!(w.state().log_len, 1);
    w.execute(
        "system_sync",
        anchored_op("t_std", Scope::Org, 101, "col_1"),
        None,
    )
    .unwrap();
    check_state_invariants(w.state()).unwrap();

    // Recovery refuses a history whose bundles are not the ones the log names.
    store.drop_bundles_from_seq.store(2, Ordering::SeqCst);
    assert_eq!(
        FencedTenantWriter::recover_and_acquire("acme", "w2", &init, store.clone()).err(),
        Some(StorageError::Replay(ReplayError::PolicyBundleMismatch {
            seq: 2
        }))
    );
    store.drop_bundles_from_seq.store(1, Ordering::SeqCst);
    assert!(matches!(
        FencedTenantWriter::recover_and_acquire("acme", "w2", &init, store.clone()).err(),
        Some(StorageError::Policy(_))
    ));
    store.drop_bundles_from_seq.store(0, Ordering::SeqCst);
    let w2 = FencedTenantWriter::recover_and_acquire("acme", "w2", &init, store).unwrap();
    assert_eq!(w2.state().policy.bundle_hash, allow_all_hash);
}

#[test]
fn writer_resyncs_after_an_append_whose_reply_was_lost() {
    let store = FaultyStore::default();
    let init = model_initial_state();
    let mut w =
        FencedTenantWriter::recover_and_acquire("acme", "w1", &init, store.clone()).unwrap();
    let propose = anchored_op("t_std", Scope::Org, 101, "col_1");

    store.lose_next_reply.store(true, Ordering::SeqCst);
    let lost = w.execute("system_sync", propose.clone(), None).unwrap_err();
    assert!(!lost.is_retryable());
    assert_eq!(w.state().log_len, 0);

    // Repeating the command could write it twice, so the writer refuses until it has resynced.
    assert_eq!(
        w.execute("system_sync", propose.clone(), None),
        Err(StorageError::ResyncRequired)
    );
    let landed = w.resync().unwrap().expect("the append had committed");
    assert_eq!(landed.body.op, propose);
    assert_eq!(w.state().log_len, 1);
    w.execute("steward_a", CmdOp::RequestReview(1), None)
        .unwrap();
    assert_eq!(w.resync(), Ok(None));

    // Resyncing never takes the lease back from a newer writer.
    store.lose_next_reply.store(true, Ordering::SeqCst);
    w.execute("steward_a", CmdOp::SignCertification(1), None)
        .unwrap_err();
    FencedTenantWriter::recover_and_acquire("acme", "w2", &init, store).unwrap();
    assert!(matches!(
        w.resync(),
        Err(StorageError::WriterDeposed { .. })
    ));
}

// ---------------------------------------------------------------------------
// Property-based randomized multi-actor verification (`proptest`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum FuzzAction {
    Failover(usize),
    StaleAttempt(usize, usize),
    ProposeDraft {
        actor: usize,
        term: usize,
        scope_team: bool,
        src: usize,
        payload: i64,
        cols_mask: u8,
    },
    ProposeAnchored {
        actor: usize,
        term: usize,
        scope_team: bool,
        payload: i64,
        cols_mask: u8,
    },
    Lifecycle {
        actor: usize,
        vid_seed: usize,
        kind: u8,
    },
    SchemaDiff {
        actor: usize,
        cols_mask: u8,
    },
    AdminOp {
        actor: usize,
        kind: u8,
        target: usize,
    },
}

fn arb_fuzz_action() -> impl Strategy<Value = FuzzAction> {
    prop_oneof![
        (0usize..2).prop_map(FuzzAction::Failover),
        (0usize..2, 0usize..8).prop_map(|(w, a)| FuzzAction::StaleAttempt(w, a)),
        (
            0usize..8,
            0usize..2,
            any::<bool>(),
            0usize..2,
            -1i64..300,
            1u8..4
        )
            .prop_map(|(actor, term, scope_team, src, payload, cols_mask)| {
                FuzzAction::ProposeDraft {
                    actor,
                    term,
                    scope_team,
                    src,
                    payload,
                    cols_mask,
                }
            }),
        (0usize..8, 0usize..2, any::<bool>(), 100i64..300, 1u8..4).prop_map(
            |(actor, term, scope_team, payload, cols_mask)| FuzzAction::ProposeAnchored {
                actor,
                term,
                scope_team,
                payload,
                cols_mask,
            }
        ),
        (0usize..8, 0usize..12, 0u8..7).prop_map(|(actor, vid_seed, kind)| FuzzAction::Lifecycle {
            actor,
            vid_seed,
            kind
        }),
        (0usize..8, 0u8..4)
            .prop_map(|(actor, cols_mask)| FuzzAction::SchemaDiff { actor, cols_mask }),
        (0usize..8, 0u8..5, 0usize..3).prop_map(|(actor, kind, target)| FuzzAction::AdminOp {
            actor,
            kind,
            target
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn proptest_invariants_no_resurrection_receipts_and_log_replay_hold(
        actions in prop::collection::vec(arb_fuzz_action(), 1..35)
    ) {
        let writers = ["w1", "w2"];
        let actors = [
            "steward_a",
            "steward_b",
            "steward_c",
            "admin_1",
            "admin_2",
            "agent_regulated",
            "agent_analyst",
            "system_sync",
        ];
        let terms = ["t_std", "t_crit"];
        let sources = ["src_dbt", "src_docs"];
        let revocable = ["steward_a", "agent_regulated", "agent_analyst"];

        let initial = model_initial_state();
        let mut st = initial.clone();
        let mut ghost_erased_terms = BTreeSet::new();
        let mut ghost_erased_sources = BTreeSet::new();
        let mut ghost_erased_vids = BTreeSet::new();

        let signing_key = SigningKey::from_bytes(&[0x19u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let decode_cols = |mask: u8| -> BTreeSet<String> {
            let mut s = BTreeSet::new();
            if mask & 1 != 0 {
                s.insert("col_1".to_string());
            }
            if mask & 2 != 0 {
                s.insert("col_2".to_string());
            }
            s
        };

        for act in actions {
            match act {
                FuzzAction::Failover(w) => {
                    st = acquire_lease(&st, writers[w]);
                }
                FuzzAction::StaleAttempt(w, a) => {
                    let stale_cmd = Command {
                        writer_id: writers[w].to_string(),
                        lease_epoch: st.lease_epoch.saturating_sub(1),
                        expected_prev_hash: st.head_hash,
                        actor_id: actors[a].to_string(),
                        op: draft_op("t_std", Scope::Org, "src_docs", 101, "col_1"),
                    };
                    prop_assert_eq!(apply(&st, &stale_cmd), Err(Rejection::FencedOut));
                }
                FuzzAction::ProposeDraft { actor, term, scope_team, src, payload, cols_mask } => {
                    let op = CmdOp::ProposeDraft(ProposalParams {
                        term_id: terms[term].to_string(),
                        scope: if scope_team { Scope::team_a() } else { Scope::Org },
                        source_id: sources[src].to_string(),
                        payload_commitment: PayloadCommitment::Symbolic(payload),
                        referenced_cols: decode_cols(cols_mask),
                    });
                    if let Ok((next_st, _)) = apply(&st, &active_cmd(&st, actors[actor], op)) {
                        st = next_st;
                    }
                }
                FuzzAction::ProposeAnchored { actor, term, scope_team, payload, cols_mask } => {
                    let op = CmdOp::ProposeSourceAnchored(ProposalParams {
                        term_id: terms[term].to_string(),
                        scope: if scope_team { Scope::team_a() } else { Scope::Org },
                        source_id: "src_dbt".to_string(),
                        payload_commitment: PayloadCommitment::Symbolic(payload),
                        referenced_cols: decode_cols(cols_mask),
                    });
                    if let Ok((next_st, _)) = apply(&st, &active_cmd(&st, actors[actor], op)) {
                        st = next_st;
                    }
                }
                FuzzAction::Lifecycle { actor, vid_seed, kind } => {
                    let vid = if st.versions.is_empty() {
                        1
                    } else {
                        ((vid_seed % st.versions.len()) as i64) + 1
                    };
                    let op = match kind {
                        0 => CmdOp::RequestReview(vid),
                        1 => CmdOp::SignCertification(vid),
                        2 => CmdOp::RejectVersion(vid),
                        3 => CmdOp::RequestChanges(vid),
                        4 => CmdOp::ResubmitDraft(vid),
                        5 => CmdOp::DeprecateVersion(vid),
                        _ => CmdOp::ReinstateVersion(vid),
                    };
                    if let Ok((next_st, _)) = apply(&st, &active_cmd(&st, actors[actor], op)) {
                        st = next_st;
                    }
                }
                FuzzAction::SchemaDiff { actor, cols_mask } => {
                    let op = CmdOp::ApplySchemaDiff(decode_cols(cols_mask));
                    if let Ok((next_st, _)) = apply(&st, &active_cmd(&st, actors[actor], op)) {
                        st = next_st;
                    }
                }
                FuzzAction::AdminOp { actor, kind, target } => {
                    let op = match kind {
                        0 => CmdOp::ApproveTermErasure(terms[target % 2].to_string()),
                        1 => CmdOp::ApproveSourceErasure(sources[target % 2].to_string()),
                        2 => CmdOp::RevokePrincipal(revocable[target % 3].to_string()),
                        3 => CmdOp::SetAnalystDraftPolicy(target % 2 == 0),
                        _ => CmdOp::ActivatePolicyBundle(PayloadCommitment::Symbolic(target as i64)),
                    };
                    if let Ok((next_st, _)) = apply(&st, &active_cmd(&st, actors[actor], op)) {
                        st = next_st;
                    }
                }
            }

            prop_assert_eq!(check_state_invariants(&st), Ok(()));

            // Monotonic NoResurrection check against ghost history sets.
            prop_assert!(ghost_erased_terms.is_subset(&st.erased_terms));
            prop_assert!(ghost_erased_sources.is_subset(&st.erased_sources));
            for &vid in &ghost_erased_vids {
                let v = &st.versions[&vid];
                prop_assert_eq!(v.status, VersionStatus::Erased);
                prop_assert_eq!(v.readable_payload, PayloadOpt::Erased);
            }
            ghost_erased_terms.extend(st.erased_terms.iter().cloned());
            ghost_erased_sources.extend(st.erased_sources.iter().cloned());
            for (&vid, v) in &st.versions {
                if v.status == VersionStatus::Erased || v.readable_payload == PayloadOpt::Erased {
                    ghost_erased_vids.insert(vid);
                }
            }
        }

        // End-of-sequence receipt check & deterministic log replay check.
        let tree = SnapshotMerkleTree::from_core_state("prop_tenant", &st);
        for actor in actors {
            for term in terms {
                if let ReadOutcome::Served(s) = serve_term(&st, actor, term) {
                    let receipt = ReadReceipt::issue(
                        "prop_tenant",
                        &st,
                        &tree,
                        CedarEngine::global_default(),
                        actor,
                        s.scope.clone(),
                        &[s],
                        1_798_000_000_000,
                        None,
                        &signing_key,
                    )
                    .unwrap();
                    prop_assert_eq!(
                        verify_receipt_offline(&receipt, &verifying_key, tree.root()),
                        Ok(())
                    );
                }
            }
        }

        let entries: Vec<_> = st.log_entries.values().cloned().collect();
        let mut replayed = replay_log(&initial, &entries).unwrap();
        replayed.lease_holder = st.lease_holder.clone();
        replayed.lease_epoch = st.lease_epoch;
        prop_assert_eq!(replayed, st);
    }
}
