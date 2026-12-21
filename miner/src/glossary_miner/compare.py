"""Measure every variant on the cohort and group them by agreement."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal
import math

from sqlglot import exp

from .cohort import Cohort, apply_cohort
from .measures import TIER_SOURCE_ANCHORED, Variant
from .ontology import Ontology
from .warehouse import BudgetExceeded, Warehouse

DEFAULT_TOLERANCE = 0.005  # 0.5%, per the spec


@dataclass
class Measured:
    variant: Variant
    value: float | None
    sql_run: str
    error: str | None = None
    elapsed_ms: float | None = None


@dataclass
class StructuralDiff:
    tables_added: list[str]
    tables_removed: list[str]
    filters_added: list[str]
    filters_removed: list[str]
    joins_added: list[str]
    joins_removed: list[str]
    aggregates_added: list[str]
    aggregates_removed: list[str]
    measure_ref: str
    measure_other: str

    @property
    def fragments(self) -> list[str]:
        out = self.tables_added + self.tables_removed + self.filters_added + self.filters_removed
        out += self.joins_added + self.joins_removed
        out += self.aggregates_added + self.aggregates_removed
        return out

    @property
    def cause_fragments(self) -> list[str]:
        # Joins mostly reflect which tables a query reaches through, not what it means.
        return (
            self.tables_added + self.tables_removed + self.filters_added + self.filters_removed
            + self.aggregates_added + self.aggregates_removed
        )

    @property
    def empty(self) -> bool:
        return not self.fragments


@dataclass
class Comparison:
    other: Measured
    gap: float  # relative to the reference
    diff: StructuralDiff
    causes: list[str]
    closest: Measured | None = None  # structurally nearest other variant, when it is not the reference
    closest_diff: StructuralDiff | None = None


@dataclass
class TermFinding:
    term: str
    status: str  # CONFLICT | CONSISTENT | SINGLE | ERROR
    reference: Measured | None
    classes: list[list[Measured]]  # agreement classes; classes[0] holds the reference
    comparisons: list[Comparison] = field(default_factory=list)
    errors: list[Measured] = field(default_factory=list)
    spread: float = 0.0
    description: str = ""
    required_dimensions: list[str] = field(default_factory=list)


def rel_gap(a: float, b: float) -> float:
    if a == b:
        return 0.0
    denom = max(abs(a), abs(b))
    return abs(a - b) / denom if denom else 0.0


def _coerce_numeric(val: object) -> tuple[float | None, str | None]:
    if val is None:
        return None, "returned NULL on this cohort"
    if isinstance(val, bool) or not isinstance(val, (int, float, Decimal)):
        return None, f"non-numeric result ({type(val).__name__})"
    fval = float(val)
    if not math.isfinite(fval):
        return None, f"non-finite numeric result ({fval})"
    return fval, None


def measure_variant(v: Variant, wh: Warehouse, cohort: Cohort) -> Measured:
    tree = apply_cohort(v.tree, cohort, dialect=v.dialect)
    sql = tree.sql(dialect=wh.dialect)
    try:
        res = wh.run(sql)
    except BudgetExceeded:
        raise
    except Exception as e:  # timeout, scan cap, SQL error: record and move on
        return Measured(v, None, sql, error=f"{type(e).__name__}: {e}")
    if len(res.rows) != 1 or len(res.rows[0]) != 1:
        return Measured(v, None, sql, error=f"not a single value on this cohort ({len(res.rows)} rows)")
    num, err = _coerce_numeric(res.rows[0][0])
    return Measured(v, num, sql, error=err, elapsed_ms=res.elapsed_ms)


_DBT_PREFIXES = ("fct_", "dim_", "stg_", "int_", "mart_")


def _base_table(name: str) -> str:
    """`analytics.fct_claim_transactions` and `claim_transactions` are the same table for diffing."""
    n = name.lower()
    for p in _DBT_PREFIXES:
        if n.startswith(p):
            return n[len(p):]
    return n


def _flat_conjuncts(e: exp.Expression) -> list[exp.Expression]:
    while isinstance(e, exp.Paren):
        e = e.this
    if isinstance(e, exp.And):
        return [c for part in (e.left, e.right) for c in _flat_conjuncts(part)]
    return [e]


def _normalize_bool(node: exp.Expression) -> exp.Expression:
    # `x = FALSE` -> `NOT x`, `x = TRUE` -> `x`, so equivalent spellings diff as equal.
    if isinstance(node, (exp.EQ, exp.NEQ)) and isinstance(node.expression, exp.Boolean):
        truth = node.expression.this if isinstance(node, exp.EQ) else not node.expression.this
        return node.this.copy() if truth else exp.Not(this=node.this.copy())
    return node


def _features(tree: exp.Expression, dialect: str) -> dict[str, object]:
    t = tree.copy()
    ctes = {c.alias_or_name.lower() for c in t.find_all(exp.CTE)}
    real = [tb for tb in t.find_all(exp.Table) if tb.name.lower() not in ctes]
    alias_to_table = {tb.alias_or_name.lower(): _base_table(tb.name) for tb in real}
    tables = {_base_table(tb.name) for tb in real}
    t = t.transform(_normalize_bool)

    def unqualified(e: exp.Expression) -> str:
        e = e.copy()
        for col in e.find_all(exp.Column):
            col.set("table", None)
        return e.sql(dialect=dialect)

    def qualified(e: exp.Expression) -> str:
        e = e.copy()
        for col in e.find_all(exp.Column):
            if col.table and col.table.lower() in alias_to_table:
                col.set("table", exp.to_identifier(alias_to_table[col.table.lower()]))
        return e.sql(dialect=dialect)

    filters: set[str] = set()
    for w in t.find_all(exp.Where):
        filters |= {unqualified(c) for c in _flat_conjuncts(w.this)}
    joins = {qualified(j.args["on"]) for j in t.find_all(exp.Join) if j.args.get("on") is not None}
    measure = unqualified(t.expressions[0].unalias())
    aggregates = {unqualified(a) for a in t.find_all(exp.AggFunc)}
    return {"tables": tables, "filters": filters, "joins": joins, "measure": measure, "aggregates": aggregates}


def structural_diff(ref: Variant, other: Variant) -> StructuralDiff:
    a = _features(ref.tree, ref.dialect)
    b = _features(other.tree, other.dialect)
    return StructuralDiff(
        tables_added=sorted(b["tables"] - a["tables"]),
        tables_removed=sorted(a["tables"] - b["tables"]),
        filters_added=sorted(b["filters"] - a["filters"]),
        filters_removed=sorted(a["filters"] - b["filters"]),
        joins_added=sorted(b["joins"] - a["joins"]),
        joins_removed=sorted(a["joins"] - b["joins"]),
        aggregates_added=sorted(b["aggregates"] - a["aggregates"]),
        aggregates_removed=sorted(a["aggregates"] - b["aggregates"]),
        measure_ref=a["measure"],
        measure_other=b["measure"],
    )


def _pick_reference(ms: list[Measured]) -> Measured:
    # A Source-Anchored (dbt) definition is the reference when there is one;
    # otherwise the most-run query.
    return sorted(ms, key=lambda m: (m.variant.tier != TIER_SOURCE_ANCHORED, -m.variant.runs))[0]


def compare_terms(
    variants: list[Variant],
    wh: Warehouse,
    cohort: Cohort,
    ontology: Ontology,
    tolerance: float = DEFAULT_TOLERANCE,
) -> list[TermFinding]:
    by_term: dict[str, list[Variant]] = defaultdict(list)
    for v in variants:
        by_term[v.term].append(v)

    findings = []
    # Most-used terms first, so a tight budget is spent where it matters.
    for term, vs in sorted(by_term.items(), key=lambda kv: -sum(v.runs for v in kv[1])):
        if wh.budget.exhausted:
            wh.budget.skipped += len(vs)
            continue
        ordered_vs = sorted(vs, key=lambda v: (v.tier != TIER_SOURCE_ANCHORED, -v.runs))
        measured: list[Measured] = []
        started = False
        for v in ordered_vs:
            if wh.budget.exhausted:
                wh.budget.skipped += 1
                sql = apply_cohort(v.tree, cohort, dialect=v.dialect).sql(dialect=wh.dialect)
                measured.append(Measured(v, None, sql, error="BudgetExceeded: skipped (query budget exhausted)"))
                continue
            try:
                measured.append(measure_variant(v, wh, cohort))
                started = True
            except BudgetExceeded as e:
                wh.budget.exhausted = True
                wh.budget.skipped += 1
                sql = apply_cohort(v.tree, cohort, dialect=v.dialect).sql(dialect=wh.dialect)
                measured.append(Measured(v, None, sql, error=f"BudgetExceeded: {e}"))
        if not started:
            continue
        ok = [m for m in measured if m.value is not None]
        errors = [m for m in measured if m.value is None]
        f = TermFinding(
            term=term,
            status="ERROR",
            reference=None,
            classes=[],
            errors=errors,
            description=ontology.descriptions.get(term, ""),
            required_dimensions=ontology.required_dimensions.get(term, []),
        )
        if ok:
            ref = _pick_reference(ok)
            f.reference = ref
            ordered = [ref] + sorted((m for m in ok if m is not ref), key=lambda m: -m.variant.runs)
            for m in ordered:
                for cls in f.classes:
                    if rel_gap(cls[0].value, m.value) <= tolerance:
                        cls.append(m)
                        break
                else:
                    f.classes.append([m])
            for m in ordered[1:]:
                d = structural_diff(ref.variant, m.variant)
                c = Comparison(other=m, gap=rel_gap(ref.value, m.value), diff=d, causes=[])
                # The reference may differ from this variant in many ways; the nearest
                # neighbour often isolates the one filter that matters.
                near = min(
                    ((o, structural_diff(o.variant, m.variant)) for o in ordered if o is not m),
                    key=lambda od: len(od[1].fragments),
                )
                if near[0] is not ref and len(near[1].fragments) < len(d.fragments):
                    c.closest, c.closest_diff = near
                frags = d.cause_fragments
                if c.closest_diff:  # only filter changes from the neighbour, which isolate one cause
                    frags = frags + c.closest_diff.filters_added + c.closest_diff.filters_removed
                c.causes = ontology.likely_causes(frags)
                f.comparisons.append(c)
            values = [c[0].value for c in f.classes]
            f.spread = rel_gap(max(values), min(values)) if len(values) > 1 else 0.0
            f.status = "SINGLE" if len(ok) == 1 else ("CONFLICT" if len(f.classes) > 1 else "CONSISTENT")
        findings.append(f)
    order = {"CONFLICT": 0, "CONSISTENT": 1, "SINGLE": 2, "ERROR": 3}
    findings.sort(key=lambda f: (order[f.status], -f.spread))
    return findings
