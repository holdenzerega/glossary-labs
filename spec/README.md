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
- [`glossary_invariants.qnt`](glossary_invariants.qnt): pure checks shared by the
  simulator model and the TLC configuration, including a role table written
  independently of the core's Cedar check and a log replay function.
- [`glossary_model.qnt`](glossary_model.qnt): bounded multi-actor state machine
  (2 writers with failover, 3 human stewards on 2 teams, 2 tenant admins,
  2 AI agents with distinct Cedar tier floors, 1 deterministic system sync
  actor, 2 scopes, 2 terms with `StandardBlast` and `HighBlast`, 2 sources, and
  2 warehouse columns) plus all eleven safety invariants and reachability witnesses.
- [`glossary_verify.qnt`](glossary_verify.qnt): finite-state configuration over
  `glossary_core` that TLC checks exhaustively in CI (~1.37M distinct states).
  It explores 3 commands from an empty log and 2 commands from each of six
  seeds: states built by real commands up to just before a quorum completes, a
  replacement is certified, a stale review is signed, a scope override drifts, or
  an erasure gets its second approval. This is a bounded check, not a proof for
  logs of any length.
- [`check_reachability.sh`](check_reachability.sh): fails if TLC's bounds stop
  covering superseded, erased, reinstated or drifted certified versions, or a
  policy bundle change.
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
8. `CertifiedNotShadowed`: while an org `Certified` version is active, no caller is
   served a lower tier in its place. A team version overrides the org default only
   at the same or a higher tier.
9. `SingleCertifiedLineage`: at most one version per `(term, scope)` is certified,
   drifted from certified, or back in review after certification, so signing a
   stale review cannot replace a newer definition.
10. `TwoPersonErasure`: every erased term and source was approved by two distinct
    human admins.
11. `PolicyBundleLogged`: the Cedar bundle in force is the one named by the latest
    `ActivatePolicyBundle` log entry (or the initial one), and only a human admin can
    submit that command. The rules inside a bundle are not modelled.

`AuthorizedTransitions` also checks every accepted command against the
independent role table. Each unit test ends by replaying its log from the initial
state and comparing the result.

Hashes are modelled as ideal: a digest is the sequence of entry bodies it commits
to. The Rust core must hash the same fields (sequence, lease epoch, writer, actor,
full operation and payload commitment) together with the previous hash.

## Running checks and generating ITF traces

```bash
# 1. Type and effect check
quint typecheck spec/glossary_core.qnt
quint typecheck spec/glossary_invariants.qnt
quint typecheck spec/glossary_model.qnt
quint typecheck spec/glossary_verify.qnt
quint typecheck spec/glossary_tests.qnt

# 2. Deterministic scenario & negative-security unit tests
quint test --backend=rust spec/glossary_tests.qnt

# 3. 10,000 randomized traces in the Rust simulator (PR gate)
quint run spec/glossary_model.qnt --backend=rust --max-samples=10000 --max-steps=20 \
  --invariants UniqueCertified HumanCertifies DriftBlocksCertified \
               AuthorizedTransitions ErasureIsFinal NoResurrection LogMonotonic \
               CertifiedNotShadowed SingleCertifiedLineage TwoPersonErasure \
               PolicyBundleLogged \
  --witnesses ReachesHighBlastCertified ReachesCertifiedSuperseded ReachesCertifiedDrifted \
              ReachesCertifiedErased ReachesCertifiedDeprecated ReachesSourceErased \
              ReachesPolicyBundleActivated

# 4. Export ITF traces for model-based replay against the Rust core
quint run spec/glossary_model.qnt --backend=rust --max-samples=100 --n-traces=100 \
  --max-steps=20 --out-itf='out/trace_{seq}.itf.json' --invariant=AllInvariants

# 5. Exhaustive breadth-first model checking via TLC (~1.37M distinct states)
quint verify spec/glossary_verify.qnt --backend=tlc --invariant=AllInvariants

# 6. Confirm the TLC bounds still reach the interesting states
spec/check_reachability.sh
```
