> Exported from the source-of-truth Claude Doc on 2026-12-21: https://claude.ai/artifact/9t5XTPNjgSMPSdfANzUiJ7 (updated in-repo on 2026-12-21 for Day-1 horizontal positioning with optional starter packs).
> Keep the doc and this file in sync. The architecture diagram lives in the source doc.

# Build spec: verified context layer for AI agents

2026-12-21 · Holden

## Thesis

We build the verified context layer any organization trusts its AI agents with: certified definitions, executable metrics and business rules, served to any agent in under 20 ms. Each answer carries a receipt proving which definition was used and whether the agent’s SQL conformed to it.

What we know about the incumbent is inference from its public positioning (event-sourced core, formal verification in Quint and TLC, crypto-erasure). We match that where customers pay for it, and spend the rest of our effort on agent accuracy and staleness.

- **Smarter:** definitions are executable and know when they are ambiguous. A metric carries its expression, joins, mandatory filters and required dimensions (for example live vs contracted ARR, settled vs authorized volume, or accident vs calendar year). When a question leaves one open, the agent is told to ask or to use the approved default.
- **Faster:** one `ground_question` call resolves every term in a question server-side and returns a compact, signed grounding bundle. A draft glossary arrives in one afternoon, labelled as draft, and certification happens in Slack and GitHub where stewards already work.
- **Better:** every answer carries an assurance tier (Certified, Source-Anchored, Draft) and an offline-verifiable receipt. `verify_sql` checks the agent’s generated SQL against the certified metric and signs the result into the receipt.

**Design principles**

1. The LLM proposes; the state machine decides. Nothing becomes Certified without a human signature.
2. One hash-chained log per tenant is the source of truth. Indexes, embeddings and caches are derived and rebuildable.
3. Assurance is labelled, never implied. A receipt always says who or what stands behind a definition.
4. PII is scrubbed at ingestion; erasure is scoped to tenant, scope, source and term.
5. Formally verify where a bug is a breach (lifecycle, authorization, erasure); test everything else conventionally.
6. Build the boring version until a customer pays for the clever one.

## The eight-week v0

Two of us ship v0 in eight weeks, sequenced so the conflict report, our sales demo, exists by week 4, before the trusted core is finished.

| Weeks | Build | Done when |
|---|---|---|
| 1 to 4 | Snowflake and dbt connectors as Fargate jobs; zero-config horizontal miner (dbt manifests, LookML, query history) plus optional starter ontology packs (`fintech`, `pc`, `saas`); Claude extractor; Python sqlglot for parsing and transpiling; conflict report on closed cohorts with query cost caps | Report run on Partner 1’s warehouse, with SQL diffs and the size of each disagreement |
| 1 to 5, in parallel | Quint spec of lifecycle, assurance tiers, Cedar authorization and erasure; pure Rust `apply()`; Postgres per-tenant hash-chained log; ITF trace replay in CI | 10k replayed traces per PR match the core; invariants pass in Apalache |
| 4 to 7 | Regional Rust API and streamable-HTTP MCP server (`ground_question`, `lookup_term`, `verify_sql`, `report_gap`); server-side exact, BM25 and brute-force vector search; Merkle-proof receipts; thin HTTP SDKs for Python and TypeScript | p99 under 20 ms in region; a receipt verifies offline with only the checkpoint root |
| 6 to 8 | Slack approval cards showing the empirical effect of each change; minimal Next.js view for conflicts, history and diffs | A steward certifies 50 terms from Slack in one sitting |

**Cut from v0, and what brings each back**

- GitHub PR bot for dbt drift: week 9, once Slack approval proves the flow.
- Confluence and other unstructured sources: after week 8, as Draft tier only. They are the lowest-assurance input and the demo does not need them.
- Local in-process snapshots: only when a customer needs air-gapped or sub-millisecond non-LLM lookups.
- FoundationDB, full-system deterministic simulation, a Firecracker fleet: only when Postgres and Fargate stop being enough.

**First move:** the Snowflake and dbt conflict miner. It is the demo that signs Partner 1, it works zero-config on any org’s dbt project and query history (with optional starter packs for common industry synonyms), it tests our riskiest assumption (that real, measurable definition conflicts exist), and it does not depend on the core. The Quint spec starts the same week, from the lifecycle under Trusted core.

**Dogfooding, adjusted:** our internal intake product has no Snowflake or dbt. Its need is mapping messy user answers to canonical schema fields, so it dogfoods the mapping term type and `ground_question`, not the conflict miner. Partner 1 is the first live customer warehouse test of the miner.

## Design review decisions, Dec 21

Holden’s review reshaped the infrastructure plan and product positioning (horizontal platform from Day 1, with industry starter packs as optional accelerators). Each point, what we now do, and where I still differ:

| Point | Decision | Where I differ |
|---|---|---|
| Day-1 positioning | Horizontal verified context layer for any AI-using org; vertical ontologies ship as optional starter packs (`--pack fintech`, `--pack pc`, `--pack saas`), and zero-pack mode works directly from dbt + query history | None. Zero domain assumptions enter `spec/`, `core/`, `miner/` or `serving/`. |
| In-process SDK latency | Serve from regional API nodes, p99 under 20 ms; SDKs are thin HTTP clients | None. A 5 MB bundle and local query embeddings could not both hold. |
| Key hierarchy and PII | Scrub and tokenize PII at ingestion; keys per tenant, scope, source and term; log commits to ciphertext hashes | Scrubbing misses some PII, so raw chunks keep per-source keys and a short TTL. Owners are directory ids, so removing a person is a directory delete. |
| Auto-approve | Replaced by assurance tiers | Source-Anchored can still be wrong or poisoned through a merged dbt PR. Receipts carry the git SHA and PR approver, and sensitive agents get Certified terms only. |
| Metric DSL in Rust | Python sqlglot; a Drifted state on schema change; closed-cohort comparisons with cost caps | I keep a typed metric record (expression, grain, joins, mandatory filters, required dimensions) over SQL. `verify_sql` and disambiguation depend on it. It is a schema, not a new language. |
| Read receipts | Merkle inclusion proofs and a signed policy-decision commitment; `verify_sql` result signed in | `verify_sql` checks structure, not full semantic equivalence, and says nothing about the agent’s prose. We call it a conformance check, not proof of compliance. |
| FoundationDB | Postgres per-tenant log with advisory-lock fencing | None. |
| Firecracker on EKS | Fargate tasks with per-run IAM roles | Fargate cold starts take tens of seconds: fine for sync jobs, wrong for anything interactive. |
| Verification scope | Quint and ITF replay on lifecycle, authorization and erasure; no full-system simulation in v0 | Agreed, but isolation then rests on RLS, per-tenant signing keys and property tests. We stop calling isolation verified. |
| Schedule and SOC 2 | Type I at month 6, Type II at month 12 | None. |
| `ground_question` under 50 ms | Ship it | Holds only with lexical and vector matching. An LLM entity pass costs hundreds of milliseconds, so it is an opt-in slow path. |
| v0 in 8 weeks | The plan above | The full list was more than two people ship in 8 weeks, so the GitHub bot and Confluence move past week 8. |

## Scope for v1

v1 follows v0 through month 12 with five design partners across metric-dense, high-accountability organizations (fintech and payments, insurance, healthcare, and B2B SaaS). The platform is horizontal from day one; optional starter packs remove cold-start friction in regulated domains without locking the engine to one industry.

| Area | In v1 | Out of v1 |
|---|---|---|
| Sources | Snowflake, BigQuery, Postgres, dbt, Looker, GitHub, CSV upload; Confluence, Notion, Google Drive and Slack as Draft tier only | Tableau, Power BI, Jira, email, SharePoint |
| Term types | Business term, metric (typed record over SQL), enum, rule, acronym, mapping (source field to canonical field), each with required dimensions and defaults | Ontologies over 50k terms |
| Assurance | Certified, Source-Anchored and Draft tiers; Drifted and Deprecated states |  |
| Serving | MCP server, REST API, thin Python and TypeScript SDKs, `ground_question`, `verify_sql` | In-process snapshots, end-user chat UI, BI plugins |
| Review | Slack and Teams cards, GitHub PR bot; web app for conflicts, lineage diffs, Cedar policy and time travel | Mobile app, workflow builder |
| Trust | Per-tenant log, Merkle-proof receipts, scoped crypto-erasure, SSO, SCIM, RBAC, audit export | Customer-managed HSM, FedRAMP |
| Deployment | Multi-tenant SaaS on AWS (us-east, eu-west); single-tenant VPC on the same Postgres stack | On-prem, air-gapped |
| Starter packs | Optional, bundled free (`--pack`): Fintech & payments (GPV, net settled volume, auth rate, chargebacks, take rate), P&C insurance (ACORD-aligned fields, written vs earned premium, paid vs incurred loss), B2B SaaS (ARR, MRR, NRR, churn); pack-free mode works on any warehouse | Custom regulatory packs (paid add-on) |

## Architecture

The system splits into a slow, human-gated write path and a fast, server-side read path that never calls back into it.

*[Diagram: system architecture · write path above, read path below — see the source doc]*

Only the trusted core changes approved state; extraction and agents can only propose. Gaps that agents report through `report_gap` flow back into extraction as new proposals.

## Trusted core

The core is a pure Rust function, `apply(state, command) -> Result<(state, [event]), rejection>`, run by one writer per tenant over an append-only, hash-chained log in Postgres. It has no clock, randomness or I/O; time, ids, the actor and external facts such as schema diffs arrive as fields of commands. It is the only code that changes certified state.

**Log and storage**

- One `tenant_log` table, partitioned by tenant: sequence number, previous-entry hash, command hash, actor, and the event payload encrypted under its term or scope key.
- The hash chain and Merkle checkpoints commit to ciphertext hashes and salted payload commitments, never plaintext, so destroying a key never breaks replay or checkpoint verification.
- One writer per tenant via a Postgres advisory lock, plus a fencing token checked on every append. Appends and state updates run `SERIALIZABLE`.
- Connector fetches are not log events. Each sync writes a content-addressed manifest to S3 and appends one pointer entry, so the log holds governance changes only.
- The same schema runs in SaaS and single-tenant VPC deployments.

**Term lifecycle**

| State | Entered by | Next states | Who moves it |
|---|---|---|---|
| Draft | Extractor, agent or human proposal | In review, Rejected | Proposer, system |
| Source-Anchored | Deterministic miner, from version-controlled code with a git SHA | In review, Drifted, Superseded | System, on a new commit |
| In review | Steward request or routing rule | Certified, Rejected, Draft | Term owner or steward |
| Certified | Human steward signature; two stewards from different teams for high-blast-radius terms | Drifted, Superseded, Deprecated | Steward |
| Drifted | Schema diff touching a referenced table or column | In review, Deprecated | System raises; steward clears |
| Superseded | A newer version at the same or a higher tier | (terminal for that version) | Core only |
| Deprecated | Steward | Certified (reinstate), Erased | Steward |
| Rejected | Reviewer | Draft (resubmit) | Proposer |
| Erased | Erasure command | (terminal) | Tenant admin, two-person approval |

**Invariants** (each is also a Quint invariant)

1. At most one Certified version per term per scope.
2. Every Certified version carries at least one human signature; agents and policies never certify.
3. A term whose referenced columns changed is Drifted until re-reviewed, and is never served as Certified meanwhile.
4. No transition without an actor whose role permits it under the Cedar policy in force at that log position.
5. After an erasure checkpoint, no read returns the erased payload.

**Data model** (logical)

- `Term { id, scope, kind, name, aliases[], definition, metric?, tier, owner_id, tags[], version, status }`
- `Metric { expression, grain, joins[], mandatory_filters[], required_dimensions[], dialect_sql{} }`
- `RequiredDimension { name, allowed_values[], default?, must_clarify }`, for example `basis: accident_year | calendar_year` or `reinsurance: gross | net`.
- `Edge { from, to, kind: depends_on | synonym_of | conflicts_with | maps_to | backed_by_column }`
- `Evidence { term_id, source_uri, git_sha?, pr_approver?, span, extractor_version, confidence }`
- `Policy` in Cedar, evaluated inside the core and again at the serving gateway.

## Ingestion and extraction

Extraction delivers a draft glossary and a conflict report in one afternoon; certification of the core terms follows in Slack and GitHub within two weeks (target).

**Connectors**

- Each sync runs as an AWS Fargate task with a per-run IAM role and credentials scoped to one tenant and one source. No shared workers.
- Warehouse connectors read schemas, column comments, dbt manifests, LookML and query history (top 1,000 queries by frequency). Query history shows how people actually compute “premium” or “active policy”.
- PII is scrubbed or tokenized before text reaches extraction. Raw chunks sit in S3, encrypted per source, with a 30-day TTL once extracted.
- Schema diffs from each sync become commands to the core, which marks affected terms Drifted.

**Extraction pipeline** (Python)

1. **Deterministic mining:** dbt metrics, LookML measures, column comments and glossary-shaped tables seed canonical terms automatically (no starter pack required), and multi-variant query-history aliases self-cluster to surface disagreements out of the box. Optional starter packs (`--pack fintech`, `--pack pc`, `--pack saas`) bridge cross-team shorthand synonyms and suggest domain-specific required dimensions. dbt/LookML output is Source-Anchored, cited by git SHA or schema version.
2. **LLM proposal:** Claude reads clustered evidence and emits structured Draft proposals (JSON schema enforced) with citations to source spans. No citation, no proposal. Slack, Drive and Confluence only ever produce Drafts.
3. **Parse and compile:** sqlglot parses each expression, transpiles it per dialect, and checks it with `EXPLAIN` on the warehouse. Failures go back to the model once, then to review.
4. **Conflict detection:** near-duplicate terms are run on a deterministic closed cohort (for example one closed accounting month and one product line or segment), never a random sample, so joins stay intact and tail events stay in. Results more than 0.5% apart become a conflict, shown with both SQL texts and the gap.
5. **Cost control:** every query on a customer warehouse runs under a dedicated low-priority role, a timeout (default 60 s) and a scanned-bytes cap the customer sets.
6. **Routing:** proposals go to the term owner, ranked by blast radius (the queries and agents that use the term). Nothing is approved automatically.

**Evals**

- Gold sets across horizontal SQL/dbt benchmarks and starter packs (starting with 400 hand-labelled terms across design partners in fintech, insurance and SaaS): definition precision, SQL equivalence on closed cohorts, citation accuracy, required-dimension recall.
- Every model or prompt change runs the suite in CI; no regression above 1 point ships.
- Every `report_gap`, abstention and steward edit becomes a labelled example.

## Serving

Agents call regional API nodes that hold each tenant’s read model in memory: p99 under 20 ms in region, a receipt on every response, and erasure or revocation effective within a second because no copy lives in the customer’s process.

**Read model**

- An index builder rebuilds it on every tier or status change: term table, alias trie, BM25 index, int8 embedding matrix, dialect SQL and the Cedar policy bundle.
- At 10k terms, brute-force SIMD dot product over int8 vectors is exact and takes about 0.3 ms, so there is no graph index. Revisit past 100k terms.
- Query embeddings come from a self-hosted model in the same region. Lexical matching runs first, so only questions that miss it pay for an embedding call.

**Interfaces**

| Call | Returns |
|---|---|
| `ground_question(question, warehouse, actor)` | Every term in the question, resolved for the actor’s scope: definitions, joins, mandatory filters, and open required dimensions with their defaults or a must-clarify flag. One bundle under 1,000 tokens, plus a receipt. |
| `lookup_term(name)` | One term as a prompt-ready block under 300 tokens: definition, expression, caveats, tier, three related terms |
| `verify_sql(sql, receipt)` | A conformance check of the agent’s SQL against the certified metrics it used (expression present, mandatory filters present, grain correct), signed into the receipt |
| `report_gap(text)` | Logs a missing or ambiguous term as a Draft proposal |

All four are served over streamable-HTTP MCP, REST, and thin Python and TypeScript SDKs.

**Receipts**

A receipt holds the checkpoint root and sequence number. For every term used, it adds a Merkle inclusion proof (about 500 bytes at 10k terms) from `H(term_id || version || salt || payload_hash)` to that root. It also carries a signed policy-decision commitment (principal hash, scope, policy bundle hash, timestamp) and the `verify_sql` result when one ran.

An auditor needs only the signed checkpoint roots to verify a receipt years later, even after other terms in that snapshot are erased. `verify_sql` checks structure, not full semantic equivalence, and says nothing about the prose answer the agent writes, so receipts label it a conformance check.

**Retrieval and scope**

- Exact and alias match first, then BM25, then vectors, fused with reciprocal rank fusion. Exact terms win ties (“revenue” vs “net revenue retention”, “loss” vs “loss ratio”).
- The caller’s identity sets the scope; an agent cannot pick its own. A team-scoped definition (for example Card Risk or Commercial Lines) overrides the org default for agents acting for that team.
- Cedar policy sets a minimum tier per agent role, configured as policy data per tenant. High-stakes financial or regulated agents (revenue recognition, card risk, underwriting, claims, clinical triage) get Certified terms only; anything lower comes back marked not certified.

## Security, tenancy and erasure

Erasure is scoped to tenant, scope, source and term, and personal data is kept out of the glossary at ingestion. One key revocation therefore erases one well-defined thing, with no collateral damage.

**Key hierarchy**

1. **Tenant root key:** in AWS KMS, or the customer’s KMS in the VPC option.
2. **Scope keys:** one per org scope, wrapped by the root key.
3. **Source keys:** one per connected source, for raw chunks and sync manifests.
4. **Term keys:** one per term, for every version’s payload and its derived artifacts.

Erasing a term revokes its key. Erasing a source revokes the source key and every Draft that cites only that source. A request about a person is handled upstream: PII is scrubbed before extraction, and owners are stored as directory ids, so removing a person deletes a directory entry, not glossary history.

KMS deletion has a mandatory waiting period, so erasure is two-phase. The wrapped key is revoked at once (reads fail within a second, since all reads are server-side), and KMS deletion is scheduled; the receipt shows both times.

**Derived data**

| Derived data | Control |
|---|---|
| Embeddings and indexes | Held in memory on read nodes and rebuilt without the erased item on every Erased event. Embeddings never leave our boundary. |
| Raw source chunks | Encrypted per source in S3; 30-day TTL after extraction |
| Logs and traces | A logging type that cannot hold term payloads, only ids and hashes, enforced by a lint |
| LLM providers | Zero-retention terms only; no prompt caching beyond the request |
| Backups | Ciphertext only; a backup restored after erasure yields unreadable entries |

We cannot erase what an external agent already read and stored. Receipts tell the customer which agents read an erased term, and when.

**Tenancy**

- Tenant id is in every key, table partition and signing key. Postgres row-level security enforces it on every query, and the serving gateway checks it again.
- Sync jobs run as separate Fargate tasks per tenant and source, with no network path to other tenants.
- Single-tenant VPC ships the same images via Terraform.

**Poisoning defense**

A wrong definition misleads every agent, whether it was planted or just mistaken. Pattern filters catch only crude injection, so the control is assurance, not detection.

- Unstructured sources produce Drafts only, and Drafts never satisfy a policy that requires Certified.
- Certified needs a human signature; high-blast-radius terms need two stewards from different teams.
- Source-Anchored terms cite the git SHA and PR approver, so a poisoned dbt change traces back to a reviewed merge.
- Each Slack approval card shows the empirical effect of the change (for example “shifts Q3 net settled volume by -1.8%” or “shifts Q3 loss ratio by +1.2%”), so stewards judge numbers, not prose.
- Agents propose but never certify, and their proposals are rate-limited per tenant.

**Compliance:** SOC 2 Type I at month 6, Type II at month 12, ISO 27001 after that; GDPR erasure with receipts.

## Verification

We formally verify the three places where a bug is a breach (term lifecycle, Cedar authorization, erasure) and test the rest conventionally. Our materials claim exactly that and nothing more.

| Layer | Covers | Tooling | Gate |
|---|---|---|---|
| Spec | Lifecycle, tiers, authorization and erasure over all interleavings of a small model (2 writers, 2 stewards, 2 agents, 1 erasure, lease loss) | Quint, with Apalache and TLC as checkers | Every PR touching `core/`, `policy/` or the spec |
| Model-based tests | The Rust core matches the spec step for step | Quint ITF traces replayed by a Rust driver | 10k traces per PR, 1M nightly |
| Property tests | Index builder, receipt builder, `verify_sql`, tenant isolation at the gateway | proptest and Hypothesis; Postgres RLS tests | Every PR |
| Trace checking | Production log segments are behaviors the spec allows | Sampled log converted to ITF | Weekly, from month 6 |

**Spec invariants**

- `UniqueCertified`: at most one Certified version per term and scope.
- `HumanCertifies`: every Certified version has a human signature.
- `DriftBlocksCertified`: a term with a changed referenced column is not served as Certified.
- `ErasureIsFinal`: after an erasure checkpoint, no read returns the erased payload.
- `NoResurrection`: a write after erasure cannot restore erased content.
- `LogMonotonic`: the hash chain never forks across writer failover.

**Outside the verified boundary:** the index builder, sqlglot transpilation, KMS wrapping, the gateway and the SDKs. A bug there can still break isolation or erasure, so they carry property tests, RLS and per-tenant signing keys, and we describe isolation as tested, not verified. Full-system deterministic simulation waits until we run distributed components that need it.

Every incident adds a regression trace, and a new invariant when it touches the protocol. Verification says nothing about whether an extracted definition is correct (evals and stewards cover that), about latency, or about the LLM.

## Stack decisions

Rust for the core and serving, Python for extraction and SQL, TypeScript for the web app, and Postgres for everything stateful. Each choice is the boring one unless the boring one loses a stated goal.

| Layer | Choice | Why | Rejected |
|---|---|---|---|
| Trusted core and serving | Rust (tokio, axum) | Pure, deterministic core; Quint ITF replay; predictable p99 | Go |
| Log, state, app data | Postgres 17 (Aurora), partitioned per tenant, row-level security | A glossary sees under one write per second; one engine for SaaS and VPC | FoundationDB (ops cost for scale we will not have) |
| Blobs | S3 with per-source and per-term keys | Manifests, raw chunks, backups |  |
| Search | In-memory alias trie, Tantivy BM25 and int8 vectors on read nodes | Exact first; brute force beats a graph index at this size | Elasticsearch, Pinecone, HNSW |
| Policy | Cedar | Total, analyzable, fast | OPA/Rego |
| Extraction and SQL | Python 3.13, Pydantic, sqlglot | Proven dialect handling; fast iteration on prompts and evals | A Rust SQL compiler |
| Models | Claude via AWS Bedrock (Opus for extraction, Haiku for routing); self-hosted open-weight embedding model | No retention, in-region processing |  |
| Sync isolation | AWS Fargate tasks, per-run IAM roles | MicroVM isolation without a bare-metal fleet | Firecracker on EKS |
| Review surfaces | Slack and Teams apps, GitHub App, Next.js web app | Stewards already work in the first three | Inbox-only web app |
| Formal methods | Quint, Apalache, TLC | Readable specs and trace generation | TLA+ only |
| Infra | AWS, ECS on Fargate, Terraform | KMS, Bedrock, customer demand | Multi-cloud at v1 |
| Observability | OpenTelemetry, ClickHouse | Cheap queries over agent usage |  |
| Identity | WorkOS for SSO and SCIM | Enterprise SSO in weeks | Building it |

## Service levels

These are the numbers we publish and page on, measured from the customer’s side.

| Measure | Target | Notes |
|---|---|---|
| `lookup_term` and `ground_question` | p50 under 8 ms, p99 under 20 ms in region on a lexical hit; p99 under 50 ms with an embedding call | Server-side |
| `verify_sql` | p99 under 100 ms | sqlglot parse and AST checks |
| Certification visible to all agents | p99 under 5 s | Per-tenant index rebuild |
| Revocation and erasure: reads fail | Under 1 s | All reads are server-side |
| Erasure: indexes rebuilt, chunks purged | Under 15 min | Receipt issued |
| Initial sync to draft glossary and conflict report | Under 4 hours for a 2k-table warehouse | Design-partner benchmark |
| Draft to certified core glossary (top 200 terms) | Under 2 weeks | Slack and GitHub review |
| Write throughput | 50 commands/s per tenant | Far above real need |
| Read availability | 99.95% monthly in v1, 99.99% after | Read nodes keep serving if the write path is down |
| Write and review availability | 99.9% monthly |  |
| Extraction quality | Definition precision 90%+, SQL equivalence 95%+ on gold sets | Eval gate |

## Team and roadmap

Two founders build v0 in eight weeks. We grow to 11 people by month 6, reach GA in month 9, and receive the SOC 2 Type II report in month 12.

| Hire | When | Owns |
|---|---|---|
| Founders (2) | Week 1 | Core and Quint spec; conflict miner and extraction |
| Applied ML engineer with warehouse experience | Month 2 | Extractor, evals, sqlglot work |
| Rust backend engineer | Month 3 | Serving, receipts, `verify_sql` |
| Analytics & ontology lead (regulated data stacks) | Month 3 | Starter ontology packs, eval gold sets, design partners |
| Product engineer | Month 4 | Slack, GitHub and web review surfaces |
| Security engineer who has run a SOC 2 | Month 4 | KMS, erasure, tenancy, audit |
| Two engineers, a designer, a solutions engineer | Months 5 to 6 | Connectors, web app, partner onboarding |

*[Diagram: 12-month roadmap · 5 phases, 4 gates — see the source doc]*

A phase starts only when the gate above it passes; a missed gate moves the dates, never the bar.

## Risks and kill criteria

The biggest risk is still staleness: definitions change faster than stewards review them. The second is that the conflicts our demo depends on turn out to be rare, which we test first.

| Risk | Likelihood | Mitigation | Kill or pivot signal |
|---|---|---|---|
| Review fatigue | High | Slack and GitHub approvals, blast-radius ranking, empirical diff on every card, Drifted alerts | Median Draft age over 14 days at 3 of 5 partners by month 6 |
| Few measurable conflicts in real warehouses | Medium | Week-4 conflict report on Partner 1 | Fewer than 5 conflicts that Partner 1 cares about |
| Platforms bundle it (Snowflake, Databricks, dbt semantic layer, model vendors) | High | Stay warehouse- and agent-neutral; own assurance tiers, receipts and `verify_sql` | A major warehouse ships certified, agent-facing definitions with receipts before our GA |
| Incumbent head start | Medium | Executable SQL conformance checks, disambiguation, zero-config conflict report + starter packs | We lose 3 head-to-head evaluations on quality |
| Typed metric record too rigid for real-world metrics | Medium | Raw-SQL escape hatch, never Certified without review | Over 30% of partner metrics need it |
| Our queries cost partners money | Medium | Dedicated role, timeouts, byte caps, closed cohorts | A partner turns off query access |
| Source-Anchored poisoning through dbt | Low | PR approver in every receipt; Certified-only policy for sensitive agents |  |

**Commercial decisions**

- **Pricing:** a platform fee by tier (SaaS or VPC) plus a fee per certified term or active connector. Reads and agent seats are never metered, so no team caches stale definitions to save money.
- **Starter packs:** bundled free (`fintech`, `pc`, `saas`, plus zero-pack mode for any org). Paid add-ons are VPC deployment, the audit verifier and custom regulatory packs.
- **Review surfaces:** most single-term approvals happen in Slack, Teams and GitHub. The web app handles conflicts, lineage diffs, Cedar policy and audit time travel.

