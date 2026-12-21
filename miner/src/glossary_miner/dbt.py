"""Deterministic mining of dbt semantic-layer metrics from manifest.json.

Supports simple and ratio metrics over semantic-model measures, with
`{{ Dimension('entity__column') }}` filters. Output is Source-Anchored: cited
by dbt unique_id and the git SHA of the dbt project.
"""

from __future__ import annotations

import json
import re
from collections import Counter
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
        self._resolved_by_ont: dict[int, dict[str, tuple[str, list[str]]]] = {}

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

    def _resolve_metric_terms(self, base_map: dict[str, str]) -> dict[str, tuple[str, list[str]]]:
        metric_names = {normalize_name(name) for name in self.metrics}
        label_counts = Counter(
            nl
            for _, m in self.metrics.values()
            if (nl := normalize_name(m.get("label", "")))
        )

        provisional: dict[str, str] = {}
        safe_labels: dict[str, str | None] = {}
        for name, (_, metric) in self.metrics.items():
            norm_name = normalize_name(name)
            raw_label = metric.get("label", "")
            norm_label = normalize_name(raw_label) if raw_label else ""
            label_is_safe = bool(
                norm_label
                and (norm_label == norm_name or norm_label not in metric_names)
                and label_counts[norm_label] == 1
            )
            safe_labels[name] = raw_label if label_is_safe else None
            term = base_map.get(norm_name)
            if term is None and label_is_safe:
                term = base_map.get(norm_label)
            provisional[name] = term or norm_name

        # Two distinct dbt metrics in the same manifest must never collapse into one term.
        term_counts = Counter(provisional.values())
        resolved: dict[str, tuple[str, list[str]]] = {}
        for name in self.metrics:
            norm_name = normalize_name(name)
            term = provisional[name] if term_counts[provisional[name]] == 1 else norm_name
            aliases = [name]
            if safe_labels[name]:
                aliases.append(safe_labels[name])
            resolved[name] = (term, aliases)
        return resolved

    def seed_ontology(self, ontology: Ontology) -> None:
        """Register dbt metric names and non-colliding labels so query history matches them without a pack."""
        key = id(ontology)
        if key not in self._resolved_by_ont:
            base_map = dict(ontology.alias_to_term)
            resolved = self._resolve_metric_terms(base_map)
            self._resolved_by_ont[key] = resolved
            for name, (_, metric) in self.metrics.items():
                term, aliases = resolved[name]
                norm_name = normalize_name(name)
                if base_map.get(norm_name) and base_map.get(norm_name) != term:
                    ontology.alias_to_term[norm_name] = term
                ontology.register(term, aliases=aliases, description=metric.get("description", ""))

    def variants(self, ontology: Ontology, cohort: Cohort, git_sha: str | None = None) -> list[Variant]:
        self.seed_ontology(ontology)
        resolved = self._resolved_by_ont[id(ontology)]
        out = []
        for name, (uid, _) in self.metrics.items():
            term, _ = resolved[name]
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
