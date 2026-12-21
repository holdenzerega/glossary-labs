"""Deterministic mining of dbt semantic-layer metrics from manifest.json.

Supports simple and ratio metrics over semantic-model measures, with
`{{ Dimension('entity__column') }}` filters. Output is Source-Anchored: cited
by dbt unique_id and the git SHA of the dbt project.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import sqlglot

from .cohort import Cohort, strip_cohort
from .measures import TIER_SOURCE_ANCHORED, Variant, canonical_alias
from .ontology import Ontology, normalize_name

_AGG = {
    "sum": "SUM({e})",
    "count": "COUNT({e})",
    "count_distinct": "COUNT(DISTINCT {e})",
    "average": "AVG({e})",
    "min": "MIN({e})",
    "max": "MAX({e})",
    "sum_boolean": "SUM(CAST({e} AS INT))",
}

_DIM = re.compile(r"\{\{\s*(?:Dimension|TimeDimension)\(\s*'([^']+)'[^)]*\)\s*\}\}")


def _render_filter(f: Any) -> list[str]:
    if not f:
        return []
    if isinstance(f, str):
        templates = [f]
    else:
        templates = [w["where_sql_template"] for w in f.get("where_filters", [])]
    return [_DIM.sub(lambda m: m.group(1).split("__")[-1], t) for t in templates]


class Manifest:
    def __init__(self, data: dict[str, Any]):
        self.data = data
        self.dialect = data.get("metadata", {}).get("adapter_type", "snowflake")
        self.measures: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        for sm in data.get("semantic_models", {}).values():
            for m in sm.get("measures", []):
                self.measures[m["name"]] = (sm, m)
        self.metrics = {m["name"]: (uid, m) for uid, m in data.get("metrics", {}).items()}

    @classmethod
    def load(cls, path: str | Path) -> "Manifest":
        return cls(json.loads(Path(path).read_text()))

    def _relation(self, sm: dict[str, Any]) -> str:
        rel = sm.get("node_relation") or {}
        if rel.get("relation_name"):
            return rel["relation_name"]
        return ".".join(x for x in (rel.get("schema_name"), rel.get("alias")) if x)

    def _measure_scalar(self, measure_name: str, extra_filters: list[str]) -> str:
        sm, m = self.measures[measure_name]
        agg = _AGG[m["agg"]].format(e=m.get("expr") or m["name"])
        filters = _render_filter(m.get("filter")) + extra_filters
        where = f" WHERE {' AND '.join(f'({x})' for x in filters)}" if filters else ""
        return f"SELECT {agg} FROM {self._relation(sm)}{where}"

    def metric_sql(self, name: str, _depth: int = 0) -> str:
        """A scalar expression (as a SELECT) computing the metric."""
        if _depth > 5:
            raise ValueError(f"metric nesting too deep at {name}")
        _, metric = self.metrics[name]
        mtype = metric.get("type", "simple")
        tp = metric.get("type_params", {})
        own = _render_filter(metric.get("filter"))
        if mtype == "simple":
            mi = tp["measure"]
            mname = mi if isinstance(mi, str) else mi["name"]
            fl = own + ([] if isinstance(mi, str) else _render_filter(mi.get("filter")))
            return self._measure_scalar(mname, fl)
        if mtype == "ratio":
            num, den = tp["numerator"], tp["denominator"]
            nsql = self._input_sql(num, own, _depth)
            dsql = self._input_sql(den, own, _depth)
            return f"SELECT ({nsql}) / NULLIF(({dsql}), 0)"
        raise NotImplementedError(f"dbt metric type {mtype!r} ({name}) is not supported yet")

    def _input_sql(self, mi: Any, inherited: list[str], depth: int) -> str:
        name = mi if isinstance(mi, str) else mi["name"]
        extra = inherited + ([] if isinstance(mi, str) else _render_filter(mi.get("filter")))
        if name in self.metrics:
            base = sqlglot.parse_one(self.metric_sql(name, depth + 1), read=self.dialect)
            if extra:
                for x in extra:
                    base = base.where(x, dialect=self.dialect)
            return base.sql(dialect=self.dialect)
        return self._measure_scalar(name, extra)

    def seed_ontology(self, ontology: Ontology) -> None:
        """Register dbt metric names and labels so query history matches them without a pack."""
        for name, (_, metric) in self.metrics.items():
            label = metric.get("label", "")
            term = ontology.resolve(name) or (ontology.resolve(label) if label else None) or normalize_name(name)
            ontology.register(
                term,
                aliases=[a for a in (name, label) if a],
                description=metric.get("description", ""),
            )

    def variants(self, ontology: Ontology, cohort: Cohort, git_sha: str | None = None) -> list[Variant]:
        self.seed_ontology(ontology)
        out = []
        for name, (uid, metric) in self.metrics.items():
            term = ontology.resolve(name) or ontology.resolve(metric.get("label", "")) or normalize_name(name)
            tree = sqlglot.parse_one(self.metric_sql(name), read=self.dialect)
            tree = canonical_alias(tree, term)
            v = Variant(
                term=term,
                tree=strip_cohort(tree, cohort),
                dialect=self.dialect,
                tier=TIER_SOURCE_ANCHORED,
                dbt_unique_id=uid,
                git_sha=git_sha,
            )
            v.aliases[normalize_name(name)] += 1
            out.append(v)
        return out
