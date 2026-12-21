"""Deterministic closed cohorts.

Two definitions of the same term are only comparable on the same slice of
data. A cohort pins that slice: for example one closed accounting month and
one line of business, with "today" fixed to the cohort's as-of date. We never
use random sampling (TABLESAMPLE): it breaks multi-table joins and drops the
handful of large losses that move a loss ratio.

Applying a cohort to a query, in every SELECT scope (CTEs and subqueries too):

1. Strip existing WHERE conjuncts that only touch cohort columns, such as a
   hard-coded `lob_code = 'GL'` or an accounting-month literal. That is what
   lets the same query rerun for different months collapse into one variant.
2. Inject the cohort predicate for each configured table in that scope. For
   the null-supplying side of an outer join the predicate goes into ON, so the
   join keeps its meaning.
3. Replace CURRENT_DATE / CURRENT_TIMESTAMP with the as-of date.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import sqlglot
from sqlglot import exp


@dataclass
class TableRule:
    columns: set[str]
    predicate: str  # template; {t} is the table's alias in that scope, other keys come from params


@dataclass
class Cohort:
    name: str
    as_of: str
    params: dict[str, str] = field(default_factory=dict)
    tables: dict[str, TableRule] = field(default_factory=dict)
    predicate_dialect: str = "snowflake"

    def describe(self) -> str:
        p = ", ".join(f"{k}={v}" for k, v in self.params.items())
        return f"{self.name} (as of {self.as_of}; {p})"


def load_cohort(path: str | Path) -> Cohort:
    data = tomllib.loads(Path(path).read_text())
    c = data["cohort"]
    tables = {
        name.lower(): TableRule(columns={x.lower() for x in spec["columns"]}, predicate=spec["predicate"])
        for name, spec in data.get("tables", {}).items()
    }
    return Cohort(
        name=c["name"],
        as_of=str(c["as_of"]),
        params={k: str(v) for k, v in c.get("params", {}).items()},
        tables=tables,
        predicate_dialect=c.get("predicate_dialect", "snowflake"),
    )


def _scope_sources(sel: exp.Select) -> list[tuple[exp.Table, exp.Join | None]]:
    out: list[tuple[exp.Table, exp.Join | None]] = []
    frm = sel.args.get("from_")
    if frm is not None and isinstance(frm.this, exp.Table):
        out.append((frm.this, None))
    for j in sel.args.get("joins") or []:
        if isinstance(j.this, exp.Table):
            out.append((j.this, j))
    return out


def _conjuncts(cond: exp.Expression | None) -> list[exp.Expression]:
    if cond is None:
        return []
    if isinstance(cond, exp.And):
        return list(cond.flatten())
    return [cond]


def _is_cohort_conjunct(cond: exp.Expression, sources: list[tuple[exp.Table, exp.Join | None]], cohort: Cohort) -> bool:
    if cond.find(exp.Select):
        return False
    cols = list(cond.find_all(exp.Column))
    if not cols:
        return False
    by_alias = {t.alias_or_name.lower(): t for t, _ in sources}
    for col in cols:
        name = col.name.lower()
        if col.table:
            t = by_alias.get(col.table.lower())
            rule = cohort.tables.get(t.name.lower()) if t is not None else None
            if rule is None or name not in rule.columns:
                return False
        else:
            if not any(
                (r := cohort.tables.get(t.name.lower())) is not None and name in r.columns for t, _ in sources
            ):
                return False
    return True


def _predicate(rule: TableRule, alias: str, cohort: Cohort, dialect: str) -> exp.Expression:
    text = rule.predicate.format(t=alias, **cohort.params)
    return sqlglot.parse_one(text, read=cohort.predicate_dialect or dialect)


def strip_cohort(tree: exp.Expression, cohort: Cohort) -> exp.Expression:
    """Remove cohort-column conjuncts only. Used to build the canonical variant key."""
    return _rewrite(tree, cohort, inject=False, dialect=cohort.predicate_dialect)


def apply_cohort(tree: exp.Expression, cohort: Cohort, dialect: str = "snowflake") -> exp.Expression:
    return _rewrite(tree, cohort, inject=True, dialect=dialect)


def _rewrite(tree: exp.Expression, cohort: Cohort, inject: bool, dialect: str) -> exp.Expression:
    tree = tree.copy()
    for sel in list(tree.find_all(exp.Select)):
        sources = _scope_sources(sel)
        if not sources:
            continue
        where = sel.args.get("where")
        kept = [c for c in _conjuncts(where.this if where else None) if not _is_cohort_conjunct(c, sources, cohort)]
        # Outer-join ON clauses: strip cohort conjuncts there too.
        for t, j in sources:
            if j is not None and j.args.get("on") is not None:
                on_kept = [c for c in _conjuncts(j.args["on"]) if not _is_cohort_conjunct(c, sources, cohort)] or [
                    exp.true()
                ]
                j.set("on", exp.and_(*on_kept) if len(on_kept) > 1 else on_kept[0])
        if inject:
            for t, j in sources:
                rule = cohort.tables.get(t.name.lower())
                if rule is None:
                    continue
                pred = _predicate(rule, t.alias_or_name, cohort, dialect)
                side = (j.args.get("side") or "").upper() if j is not None else ""
                outer_nullable = j is not None and side in ("LEFT", "FULL")
                if outer_nullable:
                    j.set("on", exp.and_(j.args.get("on") or exp.true(), pred))
                else:
                    kept.append(pred)
        if kept:
            sel.set("where", exp.Where(this=exp.and_(*kept) if len(kept) > 1 else kept[0]))
        else:
            sel.set("where", None)

    if inject:
        as_of = exp.cast(exp.Literal.string(cohort.as_of), exp.DataType.build("DATE"))

        def _pin(node: exp.Expression) -> exp.Expression:
            if isinstance(node, exp.CurrentDate):
                return as_of.copy()
            if isinstance(node, exp.CurrentTimestamp):
                return exp.cast(exp.Literal.string(cohort.as_of), exp.DataType.build("TIMESTAMP"))
            return node

        tree = tree.transform(_pin)
    return tree
