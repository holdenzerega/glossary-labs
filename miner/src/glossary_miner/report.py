"""Conflict report: Markdown for people, JSON for the core and the Slack cards."""

from __future__ import annotations

import json
from typing import Any

from .cohort import Cohort
from .compare import Comparison, Measured, TermFinding
from .measures import Unmapped


def _fmt(v: float | None) -> str:
    if v is None:
        return "n/a"
    if abs(v) < 10 and v != int(v):
        return f"{v:.4f}"
    return f"{v:,.0f}"


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def _who(m: Measured) -> str:
    v = m.variant
    if v.dbt_unique_id:
        sha = f" @ `{v.git_sha[:10]}`" if v.git_sha else ""
        return f"dbt `{v.dbt_unique_id}`{sha}"
    roles = ", ".join(f"{r} ({n})" for r, n in v.roles.most_common(3))
    return roles or "query history"


def _headline(f: TermFinding) -> str:
    if f.status != "CONFLICT":
        return ""
    lo = min(f.classes, key=lambda c: c[0].value)
    hi = max(f.classes, key=lambda c: c[0].value)
    return (
        f"Definitions of **{f.term}** disagree by up to **{_pct(f.spread)}** on this cohort: "
        f"{_fmt(lo[0].value)} ({_who(lo[0])}) vs {_fmt(hi[0].value)} ({_who(hi[0])})."
    )


def _diff_lines(d) -> list[str]:
    out = []
    for x in d.filters_added:
        out.append(f"  - adds filter `{x}`")
    for x in d.filters_removed:
        out.append(f"  - drops filter `{x}`")
    for x in d.tables_added:
        out.append(f"  - also reads `{x}`")
    for x in d.tables_removed:
        out.append(f"  - does not read `{x}`")
    for x in d.joins_added:
        out.append(f"  - adds join on `{x}`")
    for x in d.joins_removed:
        out.append(f"  - drops join on `{x}`")
    for x in d.aggregates_added:
        out.append(f"  - aggregates `{x}`")
    for x in d.aggregates_removed:
        out.append(f"  - does not aggregate `{x}`")
    if d.measure_ref != d.measure_other and max(len(d.measure_ref), len(d.measure_other)) <= 80:
        out.append(f"  - outputs `{d.measure_other}` where the other outputs `{d.measure_ref}`")
    return out or ["  - no structural difference after normalization"]


def to_markdown(findings: list[TermFinding], cohort: Cohort, meta: dict[str, Any], unmapped: list[Unmapped]) -> str:
    conflicts = [f for f in findings if f.status == "CONFLICT"]
    L = [
        "# Definition conflict report",
        "",
        f"Cohort: **{cohort.describe()}**. Tolerance: {_pct(meta['tolerance'])}. "
        f"Queries run: {meta['queries_run']} of a budget of {meta['query_budget']}, "
        f"timeout {meta['timeout_s']:.0f}s each.",
        "",
        f"Mined {meta['history_records']} query-history records ({meta['history_fingerprints']} distinct shapes) "
        f"and {meta['dbt_metrics']} dbt metrics into {meta['variants']} variants of {len(findings)} terms. "
        f"**{len(conflicts)} terms conflict.**",
        "",
    ]
    if meta.get("budget_exhausted"):
        skipped = meta.get("variants_skipped", 0)
        L += [
            f"> **Note:** Query budget exhausted ({meta['queries_run']} of {meta['query_budget']} queries run); "
            f"{skipped} lower-frequency variant(s) were not measured.",
            "",
        ]
    L += [
        "| Term | Status | Variants | Spread | Reference value |",
        "|---|---|---|---|---|",
    ]
    for f in findings:
        n = sum(len(c) for c in f.classes) + len(f.errors)
        ref = _fmt(f.reference.value) if f.reference else "n/a"
        L.append(f"| {f.term} | {f.status} | {n} | {_pct(f.spread) if f.status == 'CONFLICT' else '-'} | {ref} |")
    L.append("")

    for f in findings:
        L += [f"## {f.term}: {f.status.lower()}", ""]
        if f.description:
            L += [f"_{f.description}_", ""]
        if f.status == "CONFLICT":
            L += [_headline(f), ""]
        if f.reference:
            r = f.reference
            L += [
                f"Reference: {_who(r)}, tier **{r.variant.tier}**, value **{_fmt(r.value)}**.",
                "",
                "| Variant | Tier | Used by | Runs | Value | Gap vs reference | Likely cause |",
                "|---|---|---|---|---|---|---|",
                f"| reference | {r.variant.tier} | {_who(r)} | {r.variant.runs or '-'} | {_fmt(r.value)} | - | - |",
            ]
            for i, c in enumerate(f.comparisons, 1):
                m = c.other
                agree = "agrees" if c.gap <= meta["tolerance"] else _pct(c.gap)
                causes = "; ".join(c.causes) if c.gap > meta["tolerance"] else "-"
                L.append(
                    f"| v{i} | {m.variant.tier} | {_who(m)} | {m.variant.runs} | {_fmt(m.value)} | {agree} | {causes} |"
                )
            L.append("")
            names = {id(r): "the reference"} | {id(c.other): f"v{i}" for i, c in enumerate(f.comparisons, 1)}
            for i, c in enumerate(f.comparisons, 1):
                tag = "agrees, despite different SQL" if c.gap <= meta["tolerance"] else f"differs by {_pct(c.gap)}"
                L.append(f"- **v{i}** ({tag}). Against the reference it:")
                L += _diff_lines(c.diff)
                if c.closest is not None and c.gap > meta["tolerance"]:
                    L.append(f"  - Closest variant is {names[id(c.closest)]} ({_fmt(c.closest.value)}). Against that one, v{i}:")
                    L += ["  " + x for x in _diff_lines(c.closest_diff)]
            if f.comparisons:
                L.append("")
            if f.status == "CONFLICT" and f.required_dimensions:
                L += [
                    "If these are both correct for their teams, the fix is a required dimension on the term, "
                    "not a winner: " + ", ".join(f"`{d}`" for d in f.required_dimensions) + ".",
                    "",
                ]
            L += ["<details><summary>SQL as mined (source dialect, cohort filters removed)</summary>", ""]
            for i, m in enumerate([r] + [c.other for c in f.comparisons]):
                L += [f"**{'reference' if i == 0 else f'v{i}'}**", "", "```sql", m.variant.sql, "```", ""]
            L += ["</details>", ""]
        for m in f.errors:
            L += [f"- Could not measure {_who(m)}: {m.error}", ""]

    if unmapped:
        L += [
            "## Aggregates not mapped to a term",
            "",
            "These output columns aggregate data but match no term in the ontology. "
            "They are candidates for new Draft terms.",
            "",
        ]
        L += [f"- `{u.alias}` ({u.runs} runs)" for u in unmapped[:25]]
        L.append("")
    if meta.get("dbt_skipped"):
        L += [
            "## Skipped dbt metrics",
            "",
            "These dbt metrics use constructs that cannot be evaluated on a single closed cohort and were skipped.",
            "",
        ]
        for s in meta["dbt_skipped"]:
            L.append(f"- `{s['unique_id']}` ({s['type']}): {s['reason']}")
        L.append("")
    return "\n".join(L)


def _measured_json(m: Measured) -> dict[str, Any]:
    v = m.variant
    return {
        "tier": v.tier,
        "value": m.value,
        "error": m.error,
        "runs": v.runs,
        "roles": dict(v.roles),
        "users": sorted(v.users),
        "aliases": dict(v.aliases),
        "query_ids": v.query_ids[:50],
        "dbt_unique_id": v.dbt_unique_id,
        "git_sha": v.git_sha,
        "sql_source_dialect": v.sql,
        "sql_run": m.sql_run,
    }


def to_json(findings: list[TermFinding], cohort: Cohort, meta: dict[str, Any]) -> str:
    out = {
        "cohort": {"name": cohort.name, "as_of": cohort.as_of, "params": cohort.params},
        "meta": meta,
        "terms": [
            {
                "term": f.term,
                "status": f.status,
                "spread": f.spread,
                "required_dimensions": f.required_dimensions,
                "reference": _measured_json(f.reference) if f.reference else None,
                "comparisons": [
                    {
                        "variant": _measured_json(c.other),
                        "gap": c.gap,
                        "likely_causes": c.causes,
                        "diff": c.diff.__dict__,
                "closest_diff": c.closest_diff.__dict__ if c.closest_diff else None,
                    }
                    for c in f.comparisons
                ],
                "errors": [_measured_json(m) for m in f.errors],
            }
            for f in findings
        ],
    }
    return json.dumps(out, indent=2, default=str)
