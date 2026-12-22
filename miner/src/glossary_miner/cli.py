"""glossary-miner CLI.

  glossary-miner build-fixture --out ../fixtures/pc_warehouse
  glossary-miner mine --warehouse duckdb:../fixtures/pc_warehouse/warehouse.duckdb \\
      --history ../fixtures/pc_warehouse/query_history.jsonl \\
      --manifest ../fixtures/pc_warehouse/dbt/manifest.json \\
      --cohort ../fixtures/pc_warehouse/cohorts/ca_2026_10.toml --pack pc --out out/
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import fixture
from .cohort import load_cohort
from .compare import DEFAULT_TOLERANCE, compare_terms
from .dbt import Manifest
from .history import load_jsonl, top_queries
from .measures import merge_variants, variants_from_history
from .ontology import available_packs, load_ontology
from .report import to_json, to_markdown
from .warehouse import CostCaps, open_warehouse


def cmd_build_fixture(a: argparse.Namespace) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    counts = fixture.build_warehouse(out / "warehouse.duckdb", seed=a.seed)
    n = fixture.write_history(out / "query_history.jsonl", seed=a.seed)
    for t, c in counts.items():
        print(f"{t:22s} {c:>8,d} rows")
    print(f"{'query_history':22s} {n:>8,d} records")
    return 0


def mine(
    warehouse: str,
    history: str | None,
    manifest: str | None,
    cohort_path: str,
    ontology_path: str | None = None,
    caps: CostCaps | None = None,
    tolerance: float = DEFAULT_TOLERANCE,
    top_n: int = 1000,
    git_sha: str | None = None,
    history_dialect: str = "snowflake",
    pack: str | None = None,
):
    cohort = load_cohort(cohort_path)
    ont = load_ontology(ontology_path, pack=pack)
    caps = caps or CostCaps()
    dbt_manifest = Manifest.load(manifest) if manifest else None
    if dbt_manifest:
        dbt_manifest.seed_ontology(ont)
    hist_vs, unmapped, n_records, n_fps = [], [], 0, 0
    if history:
        recs = load_jsonl(history)
        kept, counts = top_queries(recs, history_dialect, top_n)
        n_records, n_fps = len(recs), len(counts)
        hist_vs, unmapped = variants_from_history(kept, ont, cohort, history_dialect)
    dbt_vs = dbt_manifest.variants(ont, cohort, git_sha=git_sha) if dbt_manifest else []
    variants = merge_variants(dbt_vs, hist_vs)
    wh = open_warehouse(warehouse, caps)
    findings = compare_terms(variants, wh, cohort, ont, tolerance)
    meta = {
        "tolerance": tolerance,
        "queries_run": wh.budget.used,
        "query_budget": caps.max_queries,
        "budget_exhausted": wh.budget.exhausted,
        "variants_skipped": wh.budget.skipped,
        "timeout_s": caps.timeout_s,
        "max_scanned_bytes": caps.max_scanned_bytes,
        "history_records": n_records,
        "history_fingerprints": n_fps,
        "dbt_metrics": len(dbt_vs),
        "dbt_skipped": [
            {"name": s.name, "unique_id": s.unique_id, "type": s.metric_type, "reason": s.reason}
            for s in (dbt_manifest.skipped if dbt_manifest else [])
        ],
        "variants": len(variants),
        "git_sha": git_sha,
        "pack": pack,
    }
    return findings, cohort, meta, unmapped


def cmd_mine(a: argparse.Namespace) -> int:
    caps = CostCaps(timeout_s=a.timeout, max_scanned_bytes=a.max_scanned_bytes, max_queries=a.max_queries)
    findings, cohort, meta, unmapped = mine(
        a.warehouse,
        a.history,
        a.manifest,
        a.cohort,
        a.ontology,
        caps,
        a.tolerance,
        a.top,
        a.git_sha,
        pack=a.pack,
    )
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"conflict_report_{cohort.name.lower().replace('-', '_')}"
    (out / f"{stem}.md").write_text(to_markdown(findings, cohort, meta, unmapped))
    (out / f"{stem}.json").write_text(to_json(findings, cohort, meta))
    n = sum(f.status == "CONFLICT" for f in findings)
    print(f"{n} conflicting terms of {len(findings)}; report at {out / (stem + '.md')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="glossary-miner")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build-fixture", help="build the P&C fixture warehouse and query history")
    b.add_argument("--out", required=True)
    b.add_argument("--seed", type=int, default=fixture.SEED)
    b.set_defaults(fn=cmd_build_fixture)

    packs = available_packs()
    m = sub.add_parser("mine", help="mine definitions and write a conflict report")
    m.add_argument("--warehouse", required=True, help="duckdb:<path>")
    m.add_argument("--history", help="query history JSONL (ACCOUNT_USAGE.QUERY_HISTORY shape)")
    m.add_argument("--manifest", help="dbt manifest.json")
    m.add_argument("--cohort", required=True, help="cohort TOML")
    m.add_argument("--pack", choices=packs, help=f"optional starter ontology pack ({', '.join(packs)})")
    m.add_argument("--ontology", help="custom ontology TOML (can be layered on top of --pack)")
    m.add_argument("--git-sha", help="git SHA of the dbt project, cited on Source-Anchored variants")
    m.add_argument("--tolerance", type=float, default=DEFAULT_TOLERANCE)
    m.add_argument("--top", type=int, default=1000, help="keep the N most frequent query shapes")
    m.add_argument("--timeout", type=float, default=60.0, help="per-query timeout, seconds")
    m.add_argument("--max-scanned-bytes", type=int, default=None)
    m.add_argument("--max-queries", type=int, default=500, help="query budget for the run")
    m.add_argument("--out", required=True)
    m.set_defaults(fn=cmd_mine)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
