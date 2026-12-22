# glossary-labs

A verified context layer for any organization running AI agents: certified
definitions, executable metrics and business rules, served to any agent in under
20 ms with an offline-verifiable receipt and SQL conformance check. The build
spec is [docs/spec.md](docs/spec.md) (synced with the
[source doc](https://claude.ai/artifact/9t5XTPNjgSMPSdfANzUiJ7)).

## What is here (week 1–2)

The spec's parallel build tracks:

1. **Snowflake and dbt conflict miner (`miner/`):** works zero-config on any
   company's dbt project and query history, ships optional starter ontology
   packs (`--pack fintech`, `--pack pc`, `--pack saas`), and is tested against a
   deterministic fixture warehouse.
2. **Formal specification (`spec/`):** domain-agnostic Quint model of the
   trusted core (`apply`, `serve_term`, assurance tiers, distinct-team quorums,
   schema-epoch drift gating, Cedar authorization, two-person erasure, and
   writer lease fencing), verified in CI with `quint test`, 10,000 randomized
   traces, ITF trace generation, and exhaustive TLC model checking.
3. **Rust trusted core (`core/`):** pure Rust `apply()` and `serve_term()`,
   real `cedar-policy` authorization, SHA-256 Merkle checkpoints and
   Ed25519-signed offline-verifiable receipts, partitioned Postgres 17
   hash-chained log DDL with Row-Level Security and advisory-lock fencing, and
   a CI driver replaying 10,000 Quint ITF traces per PR step-for-step.

```
docs/spec.md                 build spec (horizontal platform + optional starter packs)
spec/                        Quint formal spec, unit tests, and exhaustive TLC verifier (`spec/README.md`)
core/                        Rust crate `glossary-core`, Cedar policies, Postgres DDL, ITF replay (`core/README.md`)
miner/                       Python package `glossary-miner` (sqlglot + DuckDB + starter packs)
fixtures/pc_warehouse/       deterministic fixture warehouse generator, dbt manifest, cohorts, query history
examples/                    conflict reports generated from the fixture (CI checks they are current)
```

Planned next: regional Rust API & streamable-HTTP MCP serving gateway
(`ground_question`, `lookup_term`, `verify_sql`, `report_gap`) and the Claude
extractor for unmapped query-history aggregates.

## Quick start

```bash
cd miner && pip install -e '.[dev]' && pytest -q && cd ..

glossary-miner build-fixture --out fixtures/pc_warehouse

# 1. Zero-pack mode (any org's warehouse + dbt manifest / query history):
#    catches the 3 dbt-anchored conflicts (incurred_loss, loss_ratio, written_premium).
glossary-miner mine \
  --warehouse duckdb:fixtures/pc_warehouse/warehouse.duckdb \
  --history  fixtures/pc_warehouse/query_history.jsonl \
  --manifest fixtures/pc_warehouse/dbt/manifest.json \
  --cohort   fixtures/pc_warehouse/cohorts/ca_2026_10.toml \
  --git-sha 4f9c2e1a7b3d --out out/

# 2. With an optional starter pack (--pack {fintech,pc,saas} and/or --ontology custom.toml):
#    bridges domain synonyms (active_policies / policies_in_force / pif -> active_policy_count).
glossary-miner mine \
  --warehouse duckdb:fixtures/pc_warehouse/warehouse.duckdb \
  --history  fixtures/pc_warehouse/query_history.jsonl \
  --manifest fixtures/pc_warehouse/dbt/manifest.json \
  --cohort   fixtures/pc_warehouse/cohorts/ca_2026_10.toml \
  --pack pc \
  --git-sha 4f9c2e1a7b3d --out out/
```

Example output (with `--pack pc`): [examples/conflict_report_ca_2026_10.md](examples/conflict_report_ca_2026_10.md).
Without `--pack pc`, the miner catches 3 conflicts where analysts and dbt share
a metric name (`incurred_loss`, `loss_ratio`, `written_premium`). Adding
`--pack pc` catches the 4th headline conflict across team shorthands:
Underwriting (`active_policies`) and Claims (`policies_in_force`) count active
Commercial Auto policies 4.2% apart, because Claims filters `status = 'ACTIVE'`
and drops policies with a pending cancellation.

## How the miner works

1. **Collect.** Query history in the shape of `SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY`
   (top 1,000 query shapes by frequency; literals are fingerprinted away) and dbt
   semantic-layer metrics from `manifest.json`.
2. **Extract measures (zero-config + optional packs).** `Manifest` seeds canonical
   term names and non-colliding labels from dbt automatically, and optional
   starter packs (`--pack fintech`, `--pack pc`, `--pack saas`, or `--ontology
   custom.toml`) add cross-team domain synonyms (`tpv` -> `gross_payment_volume`,
   `pif` -> `active_policy_count`) and required dimensions. sqlglot parses each
   query; aggregate output columns matching a known term—or unmapped non-noise
   aliases computed with two or more distinct aggregate formulas/table grains
   (never filter-only slices or date reruns)—become single-measure queries with
   GROUP BY, ORDER BY and LIMIT removed. Remaining unknown aggregates are listed
   as candidate Draft terms.
3. **Normalize.** Filters on cohort columns (segment/line of business, accounting
   month) are stripped, so the same query rerun for different months is one variant.
   dbt metrics are **Source-Anchored**, cited by unique_id and git SHA; query
   history is **Observed**. Nothing is auto-approved.
4. **Measure on a closed cohort.** Each variant is rewritten for one deterministic
   slice (for example one closed accounting month and one product line or segment),
   predicates injected in every scope, `CURRENT_DATE` pinned, and transpiled to
   the warehouse dialect. Never random sampling: it breaks joins and drops
   fat-tailed events (large chargebacks, enterprise renewals, or hurricane claims;
   see the HO report).
5. **Compare.** Variants more than 0.5% apart are a conflict. The report shows
   each value, who runs it and how often, a structural diff against the
   reference and against the nearest variant (which usually isolates the one
   filter that matters), a likely cause, and the required dimension that would
   resolve it when both definitions are legitimate.

### Cost and safety caps

Every query on a customer warehouse goes through `Warehouse.run`, which enforces:

- a read-only guard: one SELECT, no DML, DDL, `USE`, `SET` or session commands;
- a per-run query budget (`--max-queries`, default 500);
- a per-query timeout (`--timeout`, default 60 s): `STATEMENT_TIMEOUT_IN_SECONDS`
  on Snowflake, an interrupt timer on DuckDB;
- a scanned-bytes cap (`--max-scanned-bytes`): Snowflake `EXPLAIN USING JSON`
  is checked before the query runs, and the query is refused over the cap;
- on Snowflake, a dedicated low-priority role and warehouse, and a `QUERY_TAG`
  so the customer can audit every query we ran.

### Not done yet

- `SnowflakeWarehouse` is written against Snowflake's documented session
  parameters and EXPLAIN output and unit-tested with a fake connection, but has
  not run against a live account. CLI support for it comes with Partner 1 creds.
- dbt: `simple`, `ratio` and `derived` metrics compile (including nested metrics,
  `fill_nulls_with`, `median`/`percentile`, and `Dimension` / `TimeDimension` /
  `Entity` filter templates). Multi-period `cumulative`, `conversion` and
  `offset_window` metrics cannot run on a single closed cohort and are listed
  under skipped dbt metrics rather than halting the run. So are metrics whose
  filter needs a join to another semantic model, such as
  `{{ Dimension('customer__region') }}` on an orders measure.
- Measures are found by alias. A metric computed under a name the ontology does
  not know lands in the unmapped list rather than being clustered; the Claude
  extractor (weeks 2 to 4) proposes those mappings as Drafts.
- `EXPLAIN` validation of each variant and multi-dialect transpile checks
  (spec step 3) are next.
