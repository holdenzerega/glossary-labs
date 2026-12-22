//! Live PostgreSQL 17 integration tests verifying `0001_tenant_log.sql` and [`PostgresTenantLogStore`].
//!
//! Covers:
//! 1. Partition-level Row-Level Security (`tenant_log` AND direct `tenant_log_p0..p3` queries)
//!    under `glossary_app` (`NOSUPERUSER NOBYPASSRLS`) and blank/unset session isolation.
//! 2. In-SQL ciphertext erasure on both `Propose*` and lifecycle operations (`RequestReview`),
//!    preserving `Certified` term-key ciphertexts across source erasure and purging everything on
//!    term erasure, plus database check-constraint rejection of unattributed ciphertexts.
//! 3. Atomic lease-first failover, distinct non-retryable `WriterDeposed` (`GF001`) vs retryable
//!    `HeadConflict` (`GF002`), and truncated-tail `CorruptOrTruncatedLog` detection.
//! 4. Historical Cedar policy bundle tightening persisted in `tenant_policy_bundles`, replaying
//!    earlier log entries under their historical policy while enforcing the new policy post-recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::env;

use ed25519_dalek::SigningKey;
use postgres::{Client, NoTls};

use glossary_core::kernel::check_state_invariants;
use glossary_core::policy::DEFAULT_CEDAR_POLICY;
use glossary_core::postgres_store::PostgresTenantLogStore;
use glossary_core::receipt::{SignedCheckpoint, SnapshotMerkleTree};
use glossary_core::storage::{
    FencedTenantWriter, PersistedLogRecord, StorageError, TenantLogStore, TenantSession,
};
use glossary_core::types::{
    BlastRadius, CmdOp, CoreState, GENESIS_HASH, KeyStatus, LogBody, LogEntry, PayloadCommitment,
    PolicyState, Principal, ProposalParams, Rejection, Role, Scope, Team, Tier, next_entry_hash,
};

fn pg_url() -> Option<String> {
    match env::var("GLOSSARY_TEST_POSTGRES_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ => {
            if env::var("GLOSSARY_REQUIRE_POSTGRES_TESTS").as_deref() == Ok("1") {
                panic!(
                    "GLOSSARY_REQUIRE_POSTGRES_TESTS=1 is set, but GLOSSARY_TEST_POSTGRES_URL is missing"
                );
            }
            eprintln!("skipping live Postgres test (set GLOSSARY_TEST_POSTGRES_URL to enable)");
            None
        }
    }
}

fn initial_state() -> CoreState {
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

fn anchored_op(term_id: &str, payload: i64, col: &str) -> CmdOp {
    CmdOp::ProposeSourceAnchored(ProposalParams {
        term_id: term_id.to_string(),
        scope: Scope::Org,
        source_id: "src_dbt".to_string(),
        payload_commitment: PayloadCommitment::Symbolic(payload),
        referenced_cols: BTreeSet::from([col.to_string()]),
    })
}

fn reset_schema(url: &str) -> PostgresTenantLogStore {
    let mut admin = Client::connect(url, NoTls).expect("failed to connect to test Postgres");
    admin
        .batch_execute(
            "DROP TABLE IF EXISTS tenant_checkpoints, tenant_policy_bundles, tenant_log, tenant_writer_leases CASCADE;",
        )
        .expect("failed to clean tables");
    let store = PostgresTenantLogStore::connect(url).unwrap();
    store.apply_migration().unwrap();
    // Apply a second time to verify idempotency of `0001_tenant_log.sql`.
    store.apply_migration().unwrap();
    store
}

#[test]
fn postgres_live_partition_rls_erasure_fencing_policy_replay_and_truncation_suite() {
    let Some(url) = pg_url() else {
        return;
    };

    let store = reset_schema(&url);
    let init = initial_state();

    // -----------------------------------------------------------------------
    // 1. Write tenant "acme" rows and checkpoints, then attack RLS directly in SQL
    //    (both via parent `tenant_log` AND direct partition tables `tenant_log_p0..p3`).
    // -----------------------------------------------------------------------
    let mut w1_acme =
        FencedTenantWriter::recover_and_acquire("acme", "w1", &init, store.clone()).unwrap();
    assert_eq!(w1_acme.lease_epoch(), 1);

    w1_acme
        .execute(
            "system_sync",
            anchored_op("t_std", 101, "col_1"),
            Some(b"pg_cipher_v1_proposal".to_vec()),
        )
        .unwrap();
    w1_acme
        .execute(
            "steward_a",
            CmdOp::RequestReview(1),
            Some(b"pg_cipher_v1_review_note".to_vec()),
        )
        .unwrap();
    w1_acme
        .execute("steward_a", CmdOp::SignCertification(1), None)
        .unwrap();

    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let tree = SnapshotMerkleTree::from_core_state("acme", w1_acme.state());
    let ckpt = SignedCheckpoint::sign("acme", w1_acme.state(), &tree, &signing_key);
    let acme_session = TenantSession::new("acme");
    store.put_checkpoint(&acme_session, ckpt.clone()).unwrap();
    assert_eq!(
        store.get_checkpoint(&acme_session, "acme", 3).unwrap(),
        Some(ckpt)
    );

    // Raw SQL attack as non-superuser `glossary_app` acting for `"globex"` and unset tenant:
    let mut raw = Client::connect(&url, NoTls).unwrap();
    raw.batch_execute("SET ROLE glossary_app; SET app.current_tenant_id = 'globex';")
        .unwrap();

    let parent_rows = raw
        .query("SELECT tenant_id, seq FROM tenant_log", &[])
        .unwrap();
    assert!(
        parent_rows.is_empty(),
        "globex read acme rows from tenant_log!"
    );

    let partition_rows = raw
        .query(
            "SELECT tenant_id, seq FROM tenant_log_p0
             UNION ALL SELECT tenant_id, seq FROM tenant_log_p1
             UNION ALL SELECT tenant_id, seq FROM tenant_log_p2
             UNION ALL SELECT tenant_id, seq FROM tenant_log_p3",
            &[],
        )
        .unwrap();
    assert!(
        partition_rows.is_empty(),
        "globex read acme rows via direct partition table scan!"
    );

    let lease_rows = raw
        .query("SELECT tenant_id FROM tenant_writer_leases", &[])
        .unwrap();
    assert!(lease_rows.is_empty());

    let ckpt_rows = raw
        .query("SELECT tenant_id FROM tenant_checkpoints", &[])
        .unwrap();
    assert!(ckpt_rows.is_empty());

    // Cross-tenant write attempt as `globex` into `acme` must fail PostgreSQL RLS WITH CHECK (`42501`).
    let cross_write_err = raw
        .execute(
            "SELECT * FROM acquire_tenant_writer_lease('acme', 'evil_w')",
            &[],
        )
        .unwrap_err();
    assert_eq!(
        cross_write_err.as_db_error().unwrap().code().code(),
        "42501"
    );

    // Unset / blank `app.current_tenant_id` must also see 0 rows across all partitions.
    raw.batch_execute("RESET app.current_tenant_id;").unwrap();
    let blank_rows = raw
        .query(
            "SELECT tenant_id FROM tenant_log_p0
             UNION ALL SELECT tenant_id FROM tenant_log_p1
             UNION ALL SELECT tenant_id FROM tenant_log_p2
             UNION ALL SELECT tenant_id FROM tenant_log_p3",
            &[],
        )
        .unwrap();
    assert!(blank_rows.is_empty());
    drop(raw);

    // -----------------------------------------------------------------------
    // 2. Historical Cedar policy upgrade persisted in Postgres (`tenant_policy_bundles`).
    //    `steward_a` runs `DeprecateVersion(1)` under v1 (`seq = 4`), `steward_b` reinstates (`seq = 5`),
    //    then `w1` activates a tightened Cedar policy forbidding `steward_a` from `DeprecateVersion`.
    // -----------------------------------------------------------------------
    w1_acme
        .execute("steward_a", CmdOp::DeprecateVersion(1), None)
        .unwrap();
    w1_acme
        .execute("steward_b", CmdOp::ReinstateVersion(1), None)
        .unwrap();

    let tightened_cedar = format!(
        "{DEFAULT_CEDAR_POLICY}\nforbid(principal == Principal::\"steward_a\", action == Action::\"DeprecateVersion\", resource);"
    );
    let pol_rec = w1_acme.activate_cedar_policy(&tightened_cedar).unwrap();
    assert_eq!(pol_rec.effective_from_seq, 6);
    assert_eq!(
        w1_acme.execute("steward_a", CmdOp::DeprecateVersion(1), None),
        Err(StorageError::Rejected(Rejection::Unauthorized))
    );

    // Add uncertified v2 (`t_crit`, `src_dbt`) with ciphertexts on BOTH proposal (`seq = 6`) and RequestReview (`seq = 7`).
    w1_acme
        .execute(
            "system_sync",
            anchored_op("t_crit", 202, "col_2"),
            Some(b"pg_cipher_v2_proposal".to_vec()),
        )
        .unwrap();
    w1_acme
        .execute(
            "steward_b",
            CmdOp::RequestReview(2),
            Some(b"pg_cipher_v2_review_note".to_vec()),
        )
        .unwrap();

    // -----------------------------------------------------------------------
    // 3. Failover to `w2`: atomic lease-first recovery replays `seq = 1..5` under policy v1 and
    //    `seq = 6..7` under tightened policy v2, while `w1` gets non-retryable `WriterDeposed` (`GF001`)
    //    and active-lease head mismatch gets retryable `HeadConflict` (`GF002`).
    // -----------------------------------------------------------------------
    let w2_store = PostgresTenantLogStore::connect(&url).unwrap();
    let mut w2_acme =
        FencedTenantWriter::recover_and_acquire("acme", "w2", &init, w2_store.clone()).unwrap();
    assert_eq!(w2_acme.lease_epoch(), 2);
    assert_eq!(w2_acme.state().log_len, 7);

    // Tightened policy is still active on `w2` after recovery!
    assert_eq!(
        w2_acme.execute("steward_a", CmdOp::DeprecateVersion(1), None),
        Err(StorageError::Rejected(Rejection::Unauthorized))
    );

    // Deposed `w1` attempting a late append gets `WriterDeposed` (`GF001`, `!is_retryable()`).
    let deposed = w1_acme
        .execute("steward_b", CmdOp::RejectVersion(2), None)
        .unwrap_err();
    assert!(matches!(
        deposed,
        StorageError::WriterDeposed {
            ref writer_id,
            lease_epoch: 1
        } if writer_id == "w1"
    ));
    assert!(!deposed.is_retryable());

    // Active writer `w2` presenting a stale sequence number gets `HeadConflict` (`GF002`, `is_retryable()`).
    let stale_body = LogBody {
        seq: 99,
        lease_epoch: 2,
        writer_id: "w2".to_string(),
        actor_id: "steward_b".to_string(),
        op: CmdOp::RejectVersion(2),
        payload_commitment: PayloadCommitment::Symbolic(202),
    };
    let head_conflict = w2_store
        .append_fenced(
            &acme_session,
            PersistedLogRecord {
                tenant_id: "acme".to_string(),
                entry: LogEntry {
                    prev_hash: w2_acme.state().head_hash,
                    entry_hash: next_entry_hash(w2_acme.state().head_hash, &stale_body),
                    body: stale_body,
                },
                ver_id: Some(2),
                term_id: Some("t_crit".to_string()),
                source_id: Some("src_dbt".to_string()),
                tier: Some(Tier::SourceAnchored),
                encrypted_payload: None,
            },
            None,
            None,
            None,
        )
        .unwrap_err();
    assert!(matches!(head_conflict, StorageError::HeadConflict { .. }));
    assert!(head_conflict.is_retryable());

    // Database CHECK constraint also rejects unattributed `encrypted_payload` (`term_id = NULL`) in SQL!
    let unattr_body = LogBody {
        seq: 8,
        lease_epoch: 2,
        writer_id: "w2".to_string(),
        actor_id: "system_sync".to_string(),
        op: CmdOp::ApplySchemaDiff(BTreeSet::from(["col_1".to_string()])),
        payload_commitment: PayloadCommitment::Symbolic(1),
    };
    let unattr_err = w2_store
        .append_fenced(
            &acme_session,
            PersistedLogRecord {
                tenant_id: "acme".to_string(),
                entry: LogEntry {
                    prev_hash: w2_acme.state().head_hash,
                    entry_hash: next_entry_hash(w2_acme.state().head_hash, &unattr_body),
                    body: unattr_body,
                },
                ver_id: None,
                term_id: None,
                source_id: None,
                tier: None,
                encrypted_payload: Some(b"illegal_unattributed_blob".to_vec()),
            },
            None,
            None,
            None,
        )
        .unwrap_err();
    assert!(matches!(
        unattr_err,
        StorageError::UnattributedPayload { .. }
    ));

    // -----------------------------------------------------------------------
    // 4. In-SQL ciphertext erasure:
    //    - Source erasure on `src_dbt` purges BOTH `seq = 6` (`ProposeSourceAnchored`) and `seq = 7`
    //      (`RequestReview`) on uncertified `v2`, while sparing Certified `v1` (`seq = 1, 2`).
    //    - Term erasure on `t_std` purges ALL remaining ciphertexts (`seq = 1` AND `seq = 2` `RequestReview`)!
    // -----------------------------------------------------------------------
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

    let rows_after_src = w2_store.read_log(&acme_session, "acme").unwrap();
    assert_eq!(
        rows_after_src[0].encrypted_payload.as_deref(),
        Some(b"pg_cipher_v1_proposal".as_slice())
    );
    assert_eq!(
        rows_after_src[1].encrypted_payload.as_deref(),
        Some(b"pg_cipher_v1_review_note".as_slice())
    );
    assert_eq!(rows_after_src[5].encrypted_payload, None);
    assert_eq!(rows_after_src[6].encrypted_payload, None);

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

    let rows_after_term = w2_store.read_log(&acme_session, "acme").unwrap();
    assert!(
        rows_after_term
            .iter()
            .all(|r| r.encrypted_payload.is_none()),
        "expected every encrypted_payload in Postgres to be NULL after source + term erasure"
    );

    // Recovery after full erasure still replays the hash chain and passes all formal invariants!
    let w3_store = PostgresTenantLogStore::connect(&url).unwrap();
    let w3_acme = FencedTenantWriter::recover_and_acquire("acme", "w3", &init, w3_store).unwrap();
    assert_eq!(w3_acme.state().log_len, 11);
    assert!(w3_acme.state().erased_terms.contains("t_std"));
    assert!(w3_acme.state().erased_sources.contains("src_dbt"));
    check_state_invariants(w3_acme.state()).unwrap();

    // -----------------------------------------------------------------------
    // 5. Missing tail entry detection (`CorruptOrTruncatedLog`):
    //    Delete the last row (`seq = 11`) as superuser/owner (note `glossary_app` has NO DELETE grant!)
    //    and verify `recover_and_acquire` rejects the truncated log!
    // -----------------------------------------------------------------------
    let mut owner = Client::connect(&url, NoTls).unwrap();
    owner
        .batch_execute("SET ROLE glossary_app; SET app.current_tenant_id = 'acme';")
        .unwrap();
    let delete_as_app = owner.execute("DELETE FROM tenant_log WHERE seq = 11", &[]);
    assert!(
        delete_as_app.is_err(),
        "glossary_app must not have DELETE privilege on append-only tenant_log"
    );

    owner.batch_execute("RESET ROLE;").unwrap();
    let deleted = owner
        .execute(
            "DELETE FROM tenant_log WHERE tenant_id = 'acme' AND seq = 11",
            &[],
        )
        .unwrap();
    assert_eq!(deleted, 1);

    let w4_store = PostgresTenantLogStore::connect(&url).unwrap();
    let truncated = FencedTenantWriter::recover_and_acquire("acme", "w4", &init, w4_store);
    assert!(
        matches!(
            truncated,
            Err(StorageError::CorruptOrTruncatedLog {
                expected_seq: 11,
                actual_seq: 10,
                ..
            })
        ),
        "expected CorruptOrTruncatedLog on missing tail entry"
    );
}
