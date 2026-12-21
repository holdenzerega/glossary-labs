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
from .history import HistoryRecord
from .ontology import Ontology, normalize_name

TIER_SOURCE_ANCHORED = "Source-Anchored"
TIER_OBSERVED = "Observed"  # seen in query history; not a governed definition

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?")


def _definition_shape(tree: exp.Expression, dialect: str) -> str:
    """SQL shape with ISO date/timestamp literals parameterized, so date reruns count as one definition."""

    def _strip_dates(node: exp.Expression) -> exp.Expression:
        if isinstance(node, exp.Literal) and node.is_string and _ISO_DATE_RE.match(node.this or ""):
            return exp.Placeholder()
        return node

    return tree.copy().transform(_strip_dates).sql(dialect=dialect, normalize=True)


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
    found: dict[tuple[str, str], Variant] = {}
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
                if k in found:
                    found[k].merge(v)
                else:
                    found[k] = v
            else:
                by_key = candidates.setdefault(norm_alias, {})
                if v.key in by_key:
                    by_key[v.key].merge(v)
                else:
                    by_key[v.key] = v

    for norm_alias, by_key in candidates.items():
        shapes = {_definition_shape(v.tree, dialect) for v in by_key.values()}
        if norm_alias not in NOISE_ALIASES and len(shapes) >= 2:
            for key, v in by_key.items():
                k = (norm_alias, key)
                if k in found:
                    found[k].merge(v)
                else:
                    found[k] = v
        else:
            unmapped[norm_alias] += sum(v.runs for v in by_key.values())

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
