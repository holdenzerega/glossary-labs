# Trusted core (`core/`)

Domain-agnostic Rust trusted core (`glossary-core`) implementing the verified
state machine, real Cedar policy authorization, offline-verifiable Merkle
receipts, partitioned Postgres 17 log store, and Quint ITF trace-replay driver
specified in [docs/spec.md](../docs/spec.md) and [spec/](../spec/README.md).

## Layout

- [`src/types.rs`](src/types.rs): domain-agnostic lifecycle types, canonical
  length-prefixed SHA-256 hash chain (`next_entry_hash`), salted
  `PayloadCommitment`, and logical term/metric payload schemas (`TermPayload`,
  `MetricSpec`, `RequiredDimension`, `Edge`, `Evidence`).
- [`policies/default.cedar`](policies/default.cedar) & [`src/policy.rs`](src/policy.rs):
  real `cedar-policy` evaluation for write commands and read tier floors,
  historical `CedarPolicySchedule` for replaying log entries under the exact
  policy active at each sequence position (each tenant's starting bundle is saved
  with it, and later ones are logged `ActivatePolicyBundle` commands only a human
  admin can submit), and the independent `role_permits_op`
  cross-check from [`spec/glossary_invariants.qnt`](../spec/glossary_invariants.qnt).
- [`src/kernel.rs`](src/kernel.rs): pure, clockless, I/O-free `apply()`,
  `serve_term()`, `acquire_lease()`, deterministic `replay_log()` /
  `replay_log_with_schedule()`, and all formal state invariants
  (`check_state_invariants`).
- [`src/receipt.rs`](src/receipt.rs): RFC 6962 domain-separated SHA-256 Merkle
  snapshot trees (`0x00` leaf / `0x01` internal node), Ed25519-signed
  checkpoints and fail-closed `ReadReceipt::issue`, `SqlConformanceAttestation`
  (`check_kind = "structural_conformance_check"`), and `verify_receipt_offline`
  requiring only the tenant's public key and checkpoint root—even after sibling
  terms in that snapshot are erased.
- [`migrations/0001_tenant_log.sql`](migrations/0001_tenant_log.sql),
  [`src/storage.rs`](src/storage.rs), & [`src/postgres_store.rs`](src/postgres_store.rs):
  Postgres 17 hash-partitioned `tenant_log` with `FORCE ROW LEVEL SECURITY` on
  both parent tables and every child partition (`tenant_log_p0..p3`) under
  `glossary_app` (`NOSUPERUSER NOBYPASSRLS`), atomic single-transaction
  lease-first failover + tail-completeness verification, distinct SQLSTATEs
  (`GF001` deposed writer vs `GF002` head conflict, which needs
  `FencedTenantWriter::resync`), automatic retry of serialization conflicts, and
  in-SQL scoped ciphertext erasure across all version/term operations.
- [`src/itf.rs`](src/itf.rs) & [`src/bin/replay_itf.rs`](src/bin/replay_itf.rs):
  Quint `.itf.json` trace parser and multi-worker replay CLI verifying step-by-step
  equivalence (`CoreState`, exact `Rejection`, Cedar verdicts, read outcomes,
  offline Merkle receipts, and end-of-trace log replay).
- [`tests/core_verification.rs`](tests/core_verification.rs) &
  [`tests/postgres_integration.rs`](tests/postgres_integration.rs): exhaustive
  Cedar/spec cross-product test, 1,000-term compact Merkle receipt &
  sibling-erasure survival test, live PostgreSQL 17 partition-RLS/erasure/fencing
  integration suite, and 256-case `proptest` randomized property suite.

## Database roles

Every transaction runs as `glossary_app`, so the login role must be allowed to
`SET ROLE` to it. The migration creates `glossary_app` and grants it to the role
that runs the migration (a database owner with `CREATEROLE` is enough; it need not
be a superuser). If the service logs in as a different role, grant it once (this
syntax needs Postgres 16 or later):

```sql
GRANT glossary_app TO my_service_login WITH INHERIT FALSE, SET TRUE;
```

## Running checks locally

```bash
# 1. Unit, cryptographic receipt, RLS storage, proptest, and live Postgres 17 suite
GLOSSARY_TEST_POSTGRES_URL="postgres://postgres:postgres@127.0.0.1:5432/glossary_test" \
GLOSSARY_REQUIRE_POSTGRES_TESTS=1 \
cargo test --manifest-path core/Cargo.toml
cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings

# 2. Replay Quint ITF traces step-for-step against the Rust core
cargo run --release --manifest-path core/Cargo.toml --bin replay_itf -- \
  quint --spec spec/glossary_model.qnt --traces 1000 --batch-size 250 --require-witnesses

# 3. Full 10,000-trace PR gate (sharded across 4 CI runners on every PR). CI derives each
#    shard's seed from the workflow run and prints it; pass it as --seed-base to reproduce.
cargo run --release --manifest-path core/Cargo.toml --bin replay_itf -- \
  quint --spec spec/glossary_model.qnt --traces 10000 --batch-size 500 --require-witnesses
```
