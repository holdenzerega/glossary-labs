"""Turn queries into measure variants.

A *measure variant* is one way of computing one term: a single-column query,
stripped of GROUP BY, ORDER BY, LIMIT and cohort filters. Two queries that
differ only in grouping, ordering or which month and line they filter on
collapse into the same variant; two that differ in anything else are separate
variants and get measured against each other.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp

from .cohort import Cohort, strip_cohort
from .history import HistoryRecord, fingerprint
from .ontology import Ontology, normalize_name

TIER_SOURCE_ANCHORED = "Source-Anchored"
TIER_OBSERVED = "Observed"  # seen in query history; not a governed definition

_DATE_STR_RE = re.compile(
    r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[T ]\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
    r"|^\d{1,2}/\d{1,2}/\d{4}$"
)
_DBT_PREFIXES = ("fct_", "dim_", "stg_", "int_", "mart_")
_DATE_PART_EXPS = (exp.Year, exp.Month, exp.Day, exp.Quarter, exp.Week, exp.Extract, exp.DateTrunc)


def _base_table(name: str) -> str:
    n = name.lower()
    for p in _DBT_PREFIXES:
        if n.startswith(p):
            return n[len(p) :]
    return n


def _is_date_cast_literal(node: exp.Expression) -> bool:
    if not isinstance(node, (exp.Cast, exp.TryCast)):
        return False
    dtype = str(node.to.this).split(".")[-1].upper() if node.to is not None else ""
    if not dtype.startswith(("DATE", "TIMESTAMP")):
        return False
    return bool(list(node.this.find_all(exp.Literal))) and not list(node.this.find_all(exp.Column))


def _is_date_part_predicate(node: exp.Expression) -> bool:
    if not isinstance(node, (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE, exp.Between)):
        return False
    has_part = any(isinstance(sub, _DATE_PART_EXPS) for sub in node.walk())
    has_lit = any(isinstance(sub, exp.Literal) for sub in node.walk())
    return has_part and has_lit


def _date_stripped_shape(tree: exp.Expression, dialect: str) -> str:
    """SQL shape with date literals, date casts and date-part constants parameterized."""

    def _strip(node: exp.Expression) -> exp.Expression:
        if _is_date_cast_literal(node):
            return exp.Placeholder()
        if _is_date_part_predicate(node):
            node = node.copy()
            for lit in list(node.find_all(exp.Literal)):
                lit.replace(exp.Placeholder())
            return node
        if isinstance(node, exp.Literal) and node.is_string and _DATE_STR_RE.match(node.this or ""):
            return exp.Placeholder()
        return node

    return tree.copy().transform(_strip).sql(dialect=dialect, normalize=True)


def _has_unstripped_date_filter(tree: exp.Expression) -> bool:
    """True when a WHERE or JOIN ON clause still pins a hard-coded date after cohort stripping."""
    scopes: list[exp.Expression] = [w.this for w in tree.find_all(exp.Where)]
    scopes.extend(j.args["on"] for j in tree.find_all(exp.Join) if j.args.get("on") is not None)
    for cond in scopes:
        for node in cond.walk():
            if _is_date_cast_literal(node) or _is_date_part_predicate(node):
                return True
            if isinstance(node, exp.Literal) and node.is_string and _DATE_STR_RE.match(node.this or ""):
                return True
    return False


def _formula_signature(tree: exp.Expression, dialect: str) -> tuple[str, frozenset[str], frozenset[str]]:
    """(output measure formula, aggregate expressions, base tables) independent of WHERE slice filters."""
    t = tree.copy()
    ctes = {c.alias_or_name.lower() for c in t.find_all(exp.CTE)}
    tables = frozenset(_base_table(tb.name) for tb in t.find_all(exp.Table) if tb.name.lower() not in ctes)

    def _norm_expr(e: exp.Expression) -> str:
        c = e.copy()
        for col in c.find_all(exp.Column):
            col.set("table", None)
        return _date_stripped_shape(c, dialect)

    measure = _norm_expr(t.expressions[0].unalias())
    aggs = frozenset(_norm_expr(a) for a in t.find_all(exp.AggFunc))
    return measure, aggs, tables


@dataclass
class Variant:
    term: str
    tree: exp.Expression  # canonical measure query, source dialect, cohort-stripped
    dialect: str
    tier: str
    aliases: Counter[str] = field(default_factory=Counter)
    runs: int = 0
    roles: Counter[str] = field(default_factory=Counter)
    users: set[str] = field(default_factory=set)
    query_ids: list[str] = field(default_factory=list)
    dbt_unique_id: str | None = None
    git_sha: str | None = None

    @property
    def key(self) -> str:
        return self.tree.sql(dialect=self.dialect, normalize=True)

    @property
    def sql(self) -> str:
        return self.tree.sql(dialect=self.dialect, pretty=True)

    @property
    def label(self) -> str:
        if self.dbt_unique_id:
            return f"dbt {self.dbt_unique_id}"
        top = ", ".join(r for r, _ in self.roles.most_common(2))
        return f"query history ({top})"

    def merge(self, other: "Variant") -> None:
        self.aliases.update(other.aliases)
        self.runs += other.runs
        self.roles.update(other.roles)
        self.users |= other.users
        self.query_ids.extend(other.query_ids)
        if other.tier == TIER_SOURCE_ANCHORED:
            self.tier = TIER_SOURCE_ANCHORED
            self.dbt_unique_id = self.dbt_unique_id or other.dbt_unique_id
            self.git_sha = self.git_sha or other.git_sha


@dataclass
class Unmapped:
    alias: str
    runs: int


def canonical_alias(tree: exp.Expression, name: str) -> exp.Expression:
    """Name the single output column after the term, so aliases do not split variants."""
    tree = tree.copy()
    proj = tree.expressions[0]
    tree.set("expressions", [exp.alias_(proj.unalias(), name)])
    return tree


def measures_in(tree: exp.Expression, ontology: Ontology) -> list[tuple[str, str | None, exp.Expression]]:
    """(alias, term or None, single-measure query) for each aggregate-or-known output column."""
    if not isinstance(tree, exp.Select):
        return []
    out = []
    for proj in tree.expressions:
        alias = proj.alias_or_name
        if not alias or alias == "*":
            continue
        term = ontology.resolve(alias)
        has_agg = proj.find(exp.AggFunc) is not None
        if term is None and not has_agg:
            continue
        if term is not None and not has_agg and isinstance(proj.unalias(), exp.Column) and not tree.args.get("with_"):
            # A bare column named like a term on a plain table is a stored value, not a computation.
            continue
        m = tree.copy()
        m.set("expressions", [proj.copy()])
        for k in ("group", "order", "limit", "having", "qualify", "distinct"):
            m.set(k, None)
        out.append((alias, term, m))
    return out


NOISE_ALIASES = frozenset({
    "n",
    "c",
    "cnt",
    "count",
    "total",
    "tot",
    "sum",
    "avg",
    "min",
    "max",
    "val",
    "value",
    "num",
    "amt",
    "amount",
    "rate",
    "ratio",
    "pct",
    "percent",
    "x",
    "y",
    "res",
    "result",
    "metric",
    "measure",
})


def variants_from_history(
    records: list[HistoryRecord], ontology: Ontology, cohort: Cohort, dialect: str = "snowflake"
) -> tuple[list[Variant], list[Unmapped]]:
    anchored_raw: dict[tuple[str, str], Variant] = {}
    candidates: dict[str, dict[str, Variant]] = {}
    unmapped: Counter[str] = Counter()
    for r in records:
        try:
            tree = sqlglot.parse_one(r.query_text, read=dialect)
        except sqlglot.errors.ParseError:
            continue
        for alias, term, m in measures_in(tree, ontology):
            norm_alias = normalize_name(alias)
            if not norm_alias:
                continue
            target_term = term or norm_alias
            canon = strip_cohort(canonical_alias(m, target_term), cohort)
            v = Variant(term=target_term, tree=canon, dialect=dialect, tier=TIER_OBSERVED)
            v.aliases[norm_alias] += 1
            v.runs = 1
            v.roles[r.role_name] += 1
            v.users.add(r.user_name)
            v.query_ids.append(r.query_id)
            if term is not None:
                k = (term, v.key)
                if k in anchored_raw:
                    anchored_raw[k].merge(v)
                else:
                    anchored_raw[k] = v
            else:
                by_key = candidates.setdefault(norm_alias, {})
                if v.key in by_key:
                    by_key[v.key].merge(v)
                else:
                    by_key[v.key] = v

    # Even on anchored terms, drop query templates rerun across multiple unstripped
    # non-cohort dates so periodic date reruns never split into competing definitions.
    found: dict[tuple[str, str], Variant] = {}
    by_anchored_date_shape: dict[tuple[str, str], list[tuple[tuple[str, str], Variant]]] = {}
    for k, v in anchored_raw.items():
        dshape = (v.term, _date_stripped_shape(v.tree, dialect))
        by_anchored_date_shape.setdefault(dshape, []).append((k, v))
    for items in by_anchored_date_shape.values():
        if len(items) == 1:
            k, v = items[0]
            found[k] = v

    # For unmapped aliases (pack-free, not in dbt), avoid false conflicts from
    # ad-hoc WHERE slice filters or date reruns: exclude variants with unstripped
    # date filters or parameterized literal slices, and only promote when at least
    # two distinct measure formulas or base-table sets share the business alias.
    for norm_alias, by_key in candidates.items():
        total_runs = sum(v.runs for v in by_key.values())
        if norm_alias in NOISE_ALIASES:
            unmapped[norm_alias] += total_runs
            continue
        by_fp: dict[str, list[Variant]] = {}
        for v in by_key.values():
            if _has_unstripped_date_filter(v.tree):
                continue
            fp = fingerprint(v.key, dialect)
            by_fp.setdefault(fp, []).append(v)
        clean = [vs[0] for vs in by_fp.values() if len(vs) == 1]
        formulas = {_formula_signature(v.tree, dialect) for v in clean}
        if len(formulas) >= 2:
            promoted_runs = 0
            for v in clean:
                k = (norm_alias, v.key)
                if k in found:
                    found[k].merge(v)
                else:
                    found[k] = v
                promoted_runs += v.runs
            leftover = total_runs - promoted_runs
            if leftover > 0:
                unmapped[norm_alias] += leftover
        else:
            unmapped[norm_alias] += total_runs

    return list(found.values()), [Unmapped(a, n) for a, n in unmapped.most_common()]


def merge_variants(*groups: list[Variant]) -> list[Variant]:
    found: dict[tuple[str, str], Variant] = {}
    for g in groups:
        for v in g:
            k = (v.term, v.key)
            if k in found:
                found[k].merge(v)
            else:
                found[k] = v
    return list(found.values())
