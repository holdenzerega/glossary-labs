# Formal specification (`spec/`)

Domain-agnostic Quint specification of the `glossary-labs` trusted core
([docs/spec.md](../docs/spec.md)): term version lifecycle, assurance tiers,
distinct-team steward quorums, schema-epoch drift gating, Cedar authorization,
two-person scoped crypto-erasure, and writer lease fencing over a hash-chained
log.

## Files

- [`glossary_core.qnt`](glossary_core.qnt): pure functional transition kernel
  `apply(state, command) -> ApplyResult` and server-side read evaluator
  `serve_term(state, caller_id, term_id) -> ReadOutcome`. Holds zero mutable
  globals so the Rust `core/` crate mirrors its types and branching 1-to-1.
- [`glossary_model.qnt`](glossary_model.qnt): bounded multi-actor state machine
  (2 writers with failover, 2 human stewards on distinct teams, 2 tenant admins,
  2 AI agents with distinct Cedar tier floors, 1 deterministic system sync
  actor, 2 scopes, 2 terms with `StandardBlast` and `HighBlast`, 2 sources, and
  2 warehouse columns) plus all seven safety invariants.
- [`glossary_verify.qnt`](glossary_verify.qnt): finite-state configuration over
  `glossary_core` (`MAX_LOG_LEN = 3`, `MAX_LEASE_EPOCH = 2`, no per-step trace
  metadata duplication) so TLC exhaustively breadth-first checks all ~956k
  reachable distinct states in CI.
- [`glossary_tests.qnt`](glossary_tests.qnt): deterministic `quint test`
  scenarios covering positive lifecycle flows, TOCTOU schema-drift races,
  distinct-team quorum enforcement, scope overrides, two-person erasure,
  no-resurrection, principal revocation, and writer fencing.

## Verified invariants

1. `UniqueCertified`: at most one active `Certified` version per `(term, scope)`.
2. `HumanCertifies`: every `Certified` version carries at least one human steward
   signature (and at least two human stewards from distinct teams on
   `HighBlast` terms); agents, system actors, and non-steward admins never
   certify.
3. `DriftBlocksCertified`: any version whose referenced columns advanced past
   its `attested_cols` epoch is never active `Certified` and is never served.
4. `AuthorizedTransitions`: regulated agents receive `Certified` versions only,
   analyst agents respect the Cedar `analyst_allows_draft` policy, and revoked
   principals are denied on both reads and writes.
5. `ErasureIsFinal`: after two-admin term erasure (or source erasure for
   uncertified versions), keys are `RevokedKey`, payloads are `ErasedPayload`,
   and no read returns the erased payload.
6. `NoResurrection`: tracked against monotonic ghost history sets—once a term,
   source, or version is erased, no later command or writer failover can restore
   it.
7. `LogMonotonic`: log sequence numbers are contiguous `1..N`, every entry's
   `prev_hash` links to the prior `entry_hash`, `lease_epoch` is non-decreasing,
   prior log hashes never mutate, and deposed writers fail with `FencedOut`.

## Running checks and generating ITF traces

```bash
# 1. Type and effect check
quint typecheck spec/glossary_core.qnt
quint typecheck spec/glossary_model.qnt
quint typecheck spec/glossary_verify.qnt
quint typecheck spec/glossary_tests.qnt

# 2. Deterministic scenario & negative-security unit tests
quint test --backend=rust spec/glossary_tests.qnt

# 3. 10,000 randomized traces in the Rust simulator (PR gate)
quint run spec/glossary_model.qnt --backend=rust --max-samples=10000 --max-steps=20 \
  --invariants UniqueCertified HumanCertifies DriftBlocksCertified \
               AuthorizedTransitions ErasureIsFinal NoResurrection LogMonotonic

# 4. Export ITF traces for model-based replay against the Rust core
quint run spec/glossary_model.qnt --backend=rust --max-samples=100 --n-traces=100 \
  --max-steps=20 --out-itf='out/trace_{seq}.itf.json' --invariant=AllInvariants

# 5. Exhaustive breadth-first model checking via TLC (~956k distinct states)
quint verify spec/glossary_verify.qnt --backend=tlc --invariant=AllInvariants
```
