"""Turn queries into measure variants.

A *measure variant* is one way of computing one term: a single-column query,
stripped of GROUP BY, ORDER BY, LIMIT and cohort filters. Two queries that
differ only in grouping, ordering or which month and line they filter on
collapse into the same variant; two that differ in anything else are separate
variants and get measured against each other.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp

from .cohort import Cohort, strip_cohort
from .history import HistoryRecord
from .ontology import Ontology, normalize_name

TIER_SOURCE_ANCHORED = "Source-Anchored"
TIER_OBSERVED = "Observed"  # seen in query history; not a governed definition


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


def variants_from_history(
    records: list[HistoryRecord], ontology: Ontology, cohort: Cohort, dialect: str = "snowflake"
) -> tuple[list[Variant], list[Unmapped]]:
    found: dict[tuple[str, str], Variant] = {}
    unmapped: Counter[str] = Counter()
    for r in records:
        try:
            tree = sqlglot.parse_one(r.query_text, read=dialect)
        except sqlglot.errors.ParseError:
            continue
        for alias, term, m in measures_in(tree, ontology):
            if term is None:
                unmapped[normalize_name(alias)] += 1
                continue
            canon = strip_cohort(canonical_alias(m, term), cohort)
            v = Variant(term=term, tree=canon, dialect=dialect, tier=TIER_OBSERVED)
            v.aliases[normalize_name(alias)] += 1
            v.runs = 1
            v.roles[r.role_name] += 1
            v.users.add(r.user_name)
            v.query_ids.append(r.query_id)
            k = (term, v.key)
            if k in found:
                found[k].merge(v)
            else:
                found[k] = v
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
