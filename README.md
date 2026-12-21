# glossary-labs

A verified context layer for AI agents in P&C insurance: certified definitions,
metrics and business rules, served to any agent with a receipt that proves which
definition was used. The build spec is [docs/spec.md](docs/spec.md), exported from
the [source-of-truth doc](https://claude.ai/artifact/9t5XTPNjgSMPSdfANzUiJ7).

## What is here (week 1)

The spec's first move: the **Snowflake and dbt conflict miner**, our Partner 1
demo, plus the **P&C fixture warehouse** it is built and tested against.

```
docs/spec.md                 build spec (exported; edit the doc, then re-export)
miner/                       Python package `glossary-miner` (sqlglot + DuckDB)
fixtures/pc_warehouse/       deterministic P&C warehouse generator inputs, dbt manifest, cohorts, query history
examples/                    conflict reports generated from the fixture (CI checks they are current)
```

Planned next, in parallel per the spec: `spec/` (Quint: lifecycle, assurance
tiers, Cedar authorization, erasure) and `core/` (pure Rust `apply()` over a
Postgres per-tenant hash-chained log).

## Quick start

```bash
cd miner && pip install -e '.[dev]' && pytest -q && cd ..

glossary-miner build-fixture --out fixtures/pc_warehouse
glossary-miner mine \
  --warehouse duckdb:fixtures/pc_warehouse/warehouse.duckdb \
  --history  fixtures/pc_warehouse/query_history.jsonl \
  --manifest fixtures/pc_warehouse/dbt/manifest.json \
  --cohort   fixtures/pc_warehouse/cohorts/ca_2026_10.toml \
  --git-sha 4f9c2e1a7b3d --out out/
```

Output: [examples/conflict_report_ca_2026_10.md](examples/conflict_report_ca_2026_10.md).
The headline on the fixture: Underwriting and Claims count active Commercial
Auto policies 4.2% apart, because Claims filters `status = 'ACTIVE'` and drops
policies with a pending cancellation.

## How the miner works

1. **Collect.** Query history in the shape of `SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY`
   (top 1,000 query shapes by frequency; literals are fingerprinted away) and dbt
   semantic-layer metrics from `manifest.json`.
2. **Extract measures.** sqlglot parses each query (Snowflake dialect). Every
   aggregate output column whose alias maps to a term in the P&C seed ontology
   (`pif`, `gwp`, `lr` ...) becomes a single-measure query with GROUP BY, ORDER BY
   and LIMIT removed. Unknown aggregates are listed as candidate Draft terms.
3. **Normalize.** Filters on cohort columns (line of business, accounting month)
   are stripped, so the same query rerun for different months is one variant.
   dbt metrics are **Source-Anchored**, cited by unique_id and git SHA; query
   history is **Observed**. Nothing is auto-approved.
4. **Measure on a closed cohort.** Each variant is rewritten for one deterministic
   slice (for example Commercial Auto, October 2026, as of 2026-11-01), predicates
   injected in every scope, `CURRENT_DATE` pinned, and transpiled to the
   warehouse dialect. Never random sampling: it breaks joins and drops the
   hurricane claims that move a loss ratio (see the HO report).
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
- dbt: simple and ratio metrics only (no derived or cumulative), and filters
  only of the `{{ Dimension('entity__column') }}` form.
- Measures are found by alias. A metric computed under a name the ontology does
  not know lands in the unmapped list rather than being clustered; the Claude
  extractor (weeks 2 to 4) proposes those mappings as Drafts.
- `EXPLAIN` validation of each variant and multi-dialect transpile checks
  (spec step 3) are next.
