# Trusted core (`core/`)

Domain-agnostic Rust trusted core (`glossary-core`) implementing the verified
state machine, real Cedar policy authorization, offline-verifiable Merkle
receipts, partitioned Postgres 17 log schema, and Quint ITF trace-replay driver
specified in [docs/spec.md](../docs/spec.md) and [spec/](../spec/README.md).

## Layout

- [`src/types.rs`](src/types.rs): domain-agnostic lifecycle types, canonical
  length-prefixed SHA-256 hash chain (`next_entry_hash`), salted
  `PayloadCommitment`, and logical term/metric payload schemas (`TermPayload`,
  `MetricSpec`, `RequiredDimension`, `Edge`, `Evidence`).
- [`policies/default.cedar`](policies/default.cedar) & [`src/policy.rs`](src/policy.rs):
  real `cedar-policy` evaluation for write commands and read tier floors, plus
  the independent `role_permits_op` cross-check from
  [`spec/glossary_invariants.qnt`](../spec/glossary_invariants.qnt).
- [`src/kernel.rs`](src/kernel.rs): pure, clockless, I/O-free `apply()`,
  `serve_term()`, `acquire_lease()`, deterministic `replay_log()`, and all
  formal state invariants (`check_state_invariants`).
- [`src/receipt.rs`](src/receipt.rs): RFC 6962 domain-separated SHA-256 Merkle
  snapshot trees (`0x00` leaf / `0x01` internal node), Ed25519-signed
  checkpoints and `ReadReceipt`s, `SqlConformanceAttestation`
  (`check_kind = "structural_conformance_check"`), and `verify_receipt_offline`
  requiring only the tenant's public key and checkpoint root—even after sibling
  terms in that snapshot are erased.
- [`migrations/0001_tenant_log.sql`](migrations/0001_tenant_log.sql) &
  [`src/storage.rs`](src/storage.rs): Postgres 17 hash-partitioned `tenant_log`
  with `FORCE ROW LEVEL SECURITY`, `pg_advisory_xact_lock` + monotonic
  `lease_epoch` writer fencing, `FencedTenantWriter` crash recovery, and scoped
  ciphertext erasure.
- [`src/itf.rs`](src/itf.rs) & [`src/bin/replay_itf.rs`](src/bin/replay_itf.rs):
  Quint `.itf.json` trace parser and multi-worker replay CLI verifying step-by-step
  equivalence (`CoreState`, exact `Rejection`, Cedar verdicts, read outcomes,
  offline Merkle receipts, and end-of-trace log replay).
- [`tests/core_verification.rs`](tests/core_verification.rs): exhaustive
  1,120-case Cedar/spec cross-product test, custom Cedar `forbid` test,
  1,000-term compact Merkle receipt & sibling-erasure survival test, multi-tenant
  RLS & fencing storage tests, and 256-case `proptest` randomized property suite.

## Running checks locally

```bash
# 1. Unit, cryptographic receipt, RLS storage, and proptest property suite
cargo test --manifest-path core/Cargo.toml
cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings

# 2. Replay Quint ITF traces step-for-step against the Rust core
cargo run --release --manifest-path core/Cargo.toml --bin replay_itf -- \
  quint --spec spec/glossary_model.qnt --traces 1000 --batch-size 250 --require-witnesses

# 3. Full 10,000-trace PR gate (sharded across 4 CI runners on every PR)
cargo run --release --manifest-path core/Cargo.toml --bin replay_itf -- \
  quint --spec spec/glossary_model.qnt --traces 10000 --batch-size 500 --require-witnesses
```
