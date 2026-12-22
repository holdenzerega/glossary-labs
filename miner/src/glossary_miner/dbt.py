"""Deterministic mining of dbt semantic-layer metrics from manifest.json.

Supports simple, ratio and derived metrics over semantic-model measures,
including nested derived/ratio references, `fill_nulls_with`, `median` and
`percentile` aggregations, and `Dimension` / `TimeDimension` / `Entity` filter
templates (with semantic-model `expr` and `metric_time` resolution). Metrics
that cannot be evaluated on a single closed cohort (`cumulative`, `conversion`,
`offset_window` / `offset_to_grain`, or custom Jinja macros), or whose filters
need a join to another semantic model, are recorded in `Manifest.skipped`
instead of aborting the run.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import sqlglot
from sqlglot import exp

from .cohort import Cohort, strip_cohort
from .measures import TIER_SOURCE_ANCHORED, Variant, canonical_alias
from .ontology import Ontology, normalize_name


class UnsupportedMetricError(NotImplementedError):
    """A dbt metric uses a MetricFlow construct that cannot run on one closed cohort."""


@dataclass(frozen=True)
class SkippedMetric:
    name: str
    unique_id: str
    metric_type: str
    reason: str


_AGG = {
    "sum": "SUM({e})",
    "count": "COUNT({e})",
    "count_distinct": "COUNT(DISTINCT {e})",
    "average": "AVG({e})",
    "min": "MIN({e})",
    "max": "MAX({e})",
    "sum_boolean": "SUM(CAST({e} AS INT))",
    "median": "MEDIAN({e})",
}

_SIMPLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TEMPLATE_CALL_RE = re.compile(
    r"\{\{\s*(Dimension|TimeDimension|Entity)\(\s*(['\"])([^'\"]+)\2([^)]*)\)\s*\}\}"
)
_GRAIN_ARG_RE = re.compile(r"^\s*,\s*(?:time_granularity_name\s*=\s*)?(['\"])(\w+)\1\s*,?\s*$")
_GRAINS = {"second", "minute", "hour", "day", "week", "month", "quarter", "year"}


def _raw_filter_templates(f: Any) -> list[str]:
    if not f:
        return []
    if isinstance(f, str):
        return [f]
    if isinstance(f, list):
        out: list[str] = []
        for item in f:
            out.extend(_raw_filter_templates(item))
        return out
    if isinstance(f, dict):
        if "where_sql_template" in f:
            return [f["where_sql_template"]]
        return [w["where_sql_template"] for w in f.get("where_filters", []) if w.get("where_sql_template")]
    return []


def _wrap_expr(sql_expr: str) -> str:
    s = sql_expr.strip()
    return s if _SIMPLE_IDENT_RE.match(s) else f"({s})"


def _truncate(col: str, grain: str, dialect: str) -> str:
    if dialect == "bigquery":
        return f"DATETIME_TRUNC({col}, {'ISOWEEK' if grain == 'week' else grain.upper()})"
    return f"DATE_TRUNC('{grain}', {col})"


def _check_local(ref: str, sm: dict[str, Any], known_entities: set[str]) -> None:
    """Raise unless `ref` (`entity__name`) is a column of `sm` itself.

    MetricFlow reaches a semantic model's own dimensions through its primary,
    unique or natural entities. A foreign entity, or one that only another
    semantic model declares, means a join, which a single-relation scalar
    cannot express.
    """
    prefix, sep, _ = ref.rpartition("__")
    if not sep:
        return
    prefix = prefix.lower()
    ents = {e["name"].lower(): e for e in sm.get("entities") or [] if e.get("name")}
    if prefix in ents:
        local = str(ents[prefix].get("type") or "").lower() != "foreign"
    elif prefix in (str(sm.get("primary_entity") or "").lower(), str(sm.get("name") or "").lower()):
        local = True
    else:
        # Without declared entities there is nothing local to check the prefix against.
        local = not ents and "__" not in prefix and prefix not in known_entities
    if not local:
        raise UnsupportedMetricError(f"filter on {ref!r} needs a join from semantic model {sm.get('name')!r}")


def _resolve_template_ref(
    kind: str,
    ref: str,
    args: str,
    sm: dict[str, Any],
    measure: dict[str, Any],
    dialect: str,
    known_entities: set[str],
) -> str:
    dims = {d["name"].lower(): d for d in sm.get("dimensions") or [] if d.get("name")}
    ents = {e["name"].lower(): e for e in sm.get("entities") or [] if e.get("name")}

    grain = None
    if args.strip():
        m = _GRAIN_ARG_RE.match(args) if kind == "TimeDimension" else None
        if m is None:  # e.g. entity_path=[...], which means a join
            raise UnsupportedMetricError(f"unsupported arguments in {kind}({ref!r}{args})")
        grain = m.group(2).lower()
        if grain not in _GRAINS:
            raise UnsupportedMetricError(f"unsupported time grain {grain!r} on {ref!r}")

    short = ref.split("__")[-1]
    key = short.lower()
    if kind != "Entity" and key == "metric_time":
        agg_td = measure.get("agg_time_dimension") or (sm.get("defaults") or {}).get("agg_time_dimension")
        if not agg_td:
            raise UnsupportedMetricError(
                f"semantic model {sm.get('name')!r} has no agg_time_dimension for metric_time filter"
            )
        element = dims.get(str(agg_td).lower()) or {"name": str(agg_td)}
    else:
        _check_local(ref, sm, known_entities)
        declared = ents if kind == "Entity" else dims
        if declared and key not in declared:
            raise UnsupportedMetricError(
                f"{kind}({ref!r}) is not declared on semantic model {sm.get('name')!r}"
            )
        element = declared.get(key) or {"name": short}

    col = _wrap_expr(str(element.get("expr") or element["name"]))
    return _truncate(col, grain, dialect) if grain else col


def _render_sm_filters(
    templates: list[str],
    sm: dict[str, Any],
    measure: dict[str, Any],
    dialect: str,
    known_entities: set[str],
) -> list[str]:
    out: list[str] = []
    for tmpl in templates:
        rendered = _TEMPLATE_CALL_RE.sub(
            lambda m: _resolve_template_ref(
                m.group(1), m.group(3), m.group(4), sm, measure, dialect, known_entities
            ),
            tmpl,
        )
        if "{" in rendered or "}" in rendered:
            raise UnsupportedMetricError(f"unsupported filter template: {tmpl!r}")
        out.append(rendered)
    return out


def _format_agg(measure: dict[str, Any]) -> str:
    agg_name = str(measure.get("agg") or "").lower()
    expr = measure.get("expr")
    col = str(expr) if expr is not None and str(expr).strip() != "" else str(measure["name"])
    if agg_name in _AGG:
        return _AGG[agg_name].format(e=col)
    if agg_name == "percentile":
        params = measure.get("agg_params") or {}
        p = params.get("percentile")
        if not isinstance(p, (int, float)) or isinstance(p, bool) or not (0.0 <= float(p) <= 1.0):
            raise UnsupportedMetricError(f"invalid percentile parameter {p!r} on measure {measure.get('name')!r}")
        if params.get("use_approximate_percentile"):
            return f"APPROX_PERCENTILE({col}, {float(p)})"
        fn = "PERCENTILE_DISC" if params.get("use_discrete_percentile") else "PERCENTILE_CONT"
        return f"{fn}({float(p)}) WITHIN GROUP (ORDER BY {col})"
    raise UnsupportedMetricError(f"unsupported measure aggregation {agg_name!r} on {measure.get('name')!r}")


def _format_fill_literal(val: Any) -> str:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise UnsupportedMetricError(f"unsupported fill_nulls_with value {val!r}")
    return str(val)


class Manifest:
    def __init__(self, data: dict[str, Any]):
        self.data = data
        self.dialect = data.get("metadata", {}).get("adapter_type", "snowflake")
        self.measures: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        for sm in data.get("semantic_models", {}).values():
            for m in sm.get("measures", []):
                self.measures[m["name"]] = (sm, m)
        self._entity_names = {
            e["name"].lower()
            for sm in data.get("semantic_models", {}).values()
            for e in sm.get("entities") or []
            if e.get("name")
        }
        self.metrics = {m["name"]: (uid, m) for uid, m in data.get("metrics", {}).items()}
        self._compiled_sql: dict[str, str] | None = None
        self.skipped: list[SkippedMetric] = []
        self._resolved_by_ont: dict[int, dict[str, tuple[str, list[str]]]] = {}

    @classmethod
    def load(cls, path: str | Path) -> "Manifest":
        return cls(json.loads(Path(path).read_text()))

    def _relation(self, sm: dict[str, Any]) -> str:
        rel = sm.get("node_relation") or {}
        if rel.get("relation_name"):
            return rel["relation_name"]
        joined = ".".join(x for x in (rel.get("database"), rel.get("schema_name"), rel.get("alias")) if x)
        if not joined:
            raise UnsupportedMetricError(f"semantic model {sm.get('name')!r} has no relation_name")
        return joined

    def _measure_scalar(
        self,
        measure_name: str,
        extra_filter_templates: list[str],
        *,
        fill_nulls_with: Any = None,
    ) -> str:
        if measure_name not in self.measures:
            raise UnsupportedMetricError(f"unknown semantic-model measure {measure_name!r}")
        sm, m = self.measures[measure_name]
        agg = _format_agg(m)
        if fill_nulls_with is None:
            fill_nulls_with = m.get("fill_nulls_with")
        if fill_nulls_with is not None:
            agg = f"COALESCE({agg}, {_format_fill_literal(fill_nulls_with)})"
        raw_templates = _raw_filter_templates(m.get("filter")) + extra_filter_templates
        filters = _render_sm_filters(raw_templates, sm, m, self.dialect, self._entity_names)
        where = f" WHERE {' AND '.join(f'({x})' for x in filters)}" if filters else ""
        return f"SELECT {agg} FROM {self._relation(sm)}{where}"

    def metric_sql(
        self,
        name: str,
        _depth: int = 0,
        *,
        inherited_filters: list[str] | None = None,
        _seen: frozenset[str] = frozenset(),
    ) -> str:
        """A scalar expression (as a SELECT) computing the metric."""
        if name in _seen:
            raise UnsupportedMetricError(f"circular metric dependency at {name!r}")
        if _depth > 8:
            raise UnsupportedMetricError(f"metric nesting too deep at {name}")
        if name not in self.metrics:
            raise UnsupportedMetricError(f"unknown dbt metric {name!r}")
        _, metric = self.metrics[name]
        mtype = metric.get("type", "simple")
        tp = metric.get("type_params") or {}
        own = _raw_filter_templates(metric.get("filter")) + list(inherited_filters or [])
        next_seen = _seen | {name}

        if mtype == "simple":
            mi = tp.get("measure")
            if mi is None:
                raise UnsupportedMetricError(f"simple metric {name!r} has no measure")
            if isinstance(mi, dict) and (mi.get("offset_window") or mi.get("offset_to_grain")):
                raise UnsupportedMetricError(
                    f"time-offset input on {name!r} cannot be evaluated on a single closed cohort"
                )
            mname = mi if isinstance(mi, str) else mi["name"]
            fl = own + ([] if isinstance(mi, str) else _raw_filter_templates(mi.get("filter")))
            fill = None if isinstance(mi, str) else mi.get("fill_nulls_with")
            if fill is None:
                fill = tp.get("fill_nulls_with")
            if fill is None:
                fill = (tp.get("metric_aggregation_params") or {}).get("fill_nulls_with")
            return self._measure_scalar(mname, fl, fill_nulls_with=fill)

        if mtype == "ratio":
            num, den = tp.get("numerator"), tp.get("denominator")
            if num is None or den is None:
                raise UnsupportedMetricError(f"ratio metric {name!r} requires numerator and denominator")
            nsql = self._input_sql(num, own, _depth, next_seen)
            dsql = self._input_sql(den, own, _depth, next_seen)
            return f"SELECT ({nsql}) / NULLIF(({dsql}), 0)"

        if mtype == "derived":
            return self._derived_sql(name, tp, own, _depth, next_seen)

        raise UnsupportedMetricError(
            f"dbt metric type {mtype!r} ({name}) is not supported on a single closed cohort"
        )

    def _derived_sql(
        self,
        name: str,
        tp: dict[str, Any],
        inherited: list[str],
        depth: int,
        seen: frozenset[str],
    ) -> str:
        inputs = tp.get("metrics") or []
        if not inputs:
            raise UnsupportedMetricError(f"derived metric {name!r} lists no input metrics")

        subqueries: dict[str, exp.Subquery] = {}
        aliases_in_order: list[str] = []
        for mi in inputs:
            ref_name = mi if isinstance(mi, str) else mi.get("name")
            if not ref_name:
                raise UnsupportedMetricError(f"derived metric {name!r} has an unnamed input")
            alias = ref_name if isinstance(mi, str) else (mi.get("alias") or ref_name)
            key = alias.lower()
            if key in subqueries:
                raise UnsupportedMetricError(f"derived metric {name!r} has duplicate input alias {alias!r}")
            in_sql = self._input_sql(mi, inherited, depth, seen)
            try:
                in_tree = sqlglot.parse_one(in_sql, read=self.dialect)
            except sqlglot.errors.SqlglotError as e:
                raise UnsupportedMetricError(f"could not parse input {alias!r} of {name!r}: {e}") from e
            subqueries[key] = exp.Subquery(this=in_tree)
            aliases_in_order.append(alias)

        raw_expr = tp.get("expr")
        if raw_expr is None or not str(raw_expr).strip():
            if len(aliases_in_order) == 1:
                raw_expr = aliases_in_order[0]
            else:
                raise UnsupportedMetricError(f"derived metric {name!r} is missing type_params.expr")
        expr_str = str(raw_expr)
        if "{" in expr_str or "}" in expr_str:
            raise UnsupportedMetricError(f"derived metric {name!r} has unrendered template in expr: {expr_str!r}")
        try:
            expr_tree = sqlglot.parse_one(expr_str, read=self.dialect)
        except sqlglot.errors.SqlglotError as e:
            raise UnsupportedMetricError(f"could not parse expr of derived metric {name!r}: {e}") from e
        if isinstance(expr_tree, (exp.Select, exp.SetOperation)):
            raise UnsupportedMetricError(f"derived metric {name!r} expr must be a scalar expression, not a query")

        def _substitute(node: exp.Expression) -> exp.Expression:
            if isinstance(node, exp.Subquery):
                return node
            if isinstance(node, exp.Column):
                if node.table:
                    raise UnsupportedMetricError(
                        f"derived metric {name!r} expr cannot reference qualified column "
                        f"{node.sql(dialect=self.dialect)!r}"
                    )
                col_key = node.name.lower()
                if col_key not in subqueries:
                    raise UnsupportedMetricError(
                        f"derived metric {name!r} expr references unknown input {node.name!r}"
                    )
                return subqueries[col_key].copy()
            for k, v in list(node.args.items()):
                if isinstance(v, exp.Expression):
                    node.set(k, _substitute(v))
                elif isinstance(v, list):
                    node.set(k, [_substitute(x) if isinstance(x, exp.Expression) else x for x in v])
            return node

        def _guard_div(node: exp.Expression) -> exp.Expression:
            if isinstance(node, exp.Subquery):
                return node
            for k, v in list(node.args.items()):
                if isinstance(v, exp.Expression):
                    node.set(k, _guard_div(v))
                elif isinstance(v, list):
                    node.set(k, [_guard_div(x) if isinstance(x, exp.Expression) else x for x in v])
            if isinstance(node, exp.Div) and not isinstance(node.expression, exp.Nullif):
                denom = node.expression.copy()
                while isinstance(denom, exp.Paren):
                    denom = denom.this.copy()
                node.set("expression", exp.Nullif(this=denom, expression=exp.Literal.number(0)))
            return node

        compiled_expr = _guard_div(_substitute(expr_tree.copy()))
        return exp.select(compiled_expr).sql(dialect=self.dialect)

    def _input_sql(self, mi: Any, inherited: list[str], depth: int, seen: frozenset[str]) -> str:
        if isinstance(mi, dict) and (mi.get("offset_window") or mi.get("offset_to_grain")):
            raise UnsupportedMetricError(
                f"time-offset metric input {mi.get('name')!r} cannot be evaluated on a single closed cohort"
            )
        name = mi if isinstance(mi, str) else mi["name"]
        extra = inherited + ([] if isinstance(mi, str) else _raw_filter_templates(mi.get("filter")))
        fill = None if isinstance(mi, str) else mi.get("fill_nulls_with")
        if name in self.metrics:
            sql = self.metric_sql(name, depth + 1, inherited_filters=extra, _seen=seen)
            if fill is not None:
                fill_lit = _format_fill_literal(fill)
                return f"SELECT COALESCE(({sql}), {fill_lit})"
            return sql
        return self._measure_scalar(name, extra, fill_nulls_with=fill)

    def _ensure_compiled(self) -> dict[str, str]:
        if self._compiled_sql is not None:
            return self._compiled_sql
        compiled: dict[str, str] = {}
        skipped: list[SkippedMetric] = []
        for name, (uid, metric) in self.metrics.items():
            mtype = str(metric.get("type", "simple"))
            try:
                sql = self.metric_sql(name)
                sqlglot.parse_one(sql, read=self.dialect)
                compiled[name] = sql
            except (UnsupportedMetricError, sqlglot.errors.SqlglotError) as e:
                skipped.append(SkippedMetric(name=name, unique_id=uid, metric_type=mtype, reason=str(e)))
        self._compiled_sql = compiled
        self.skipped = skipped
        return compiled

    def _resolve_metric_terms(
        self, base_map: dict[str, str], compilable_names: set[str]
    ) -> dict[str, tuple[str, list[str]]]:
        # Reserve ALL metric names in the manifest so a compilable metric's label
        # never steals another metric's name even if that other metric was skipped.
        metric_names = {normalize_name(name) for name in self.metrics}
        label_counts = Counter(
            nl
            for _, m in self.metrics.values()
            if (nl := normalize_name(m.get("label", "")))
        )

        provisional: dict[str, str] = {}
        safe_labels: dict[str, str | None] = {}
        for name in compilable_names:
            _, metric = self.metrics[name]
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
        for name in compilable_names:
            norm_name = normalize_name(name)
            term = provisional[name] if term_counts[provisional[name]] == 1 else norm_name
            aliases = [name]
            if safe_labels[name]:
                aliases.append(safe_labels[name])
            resolved[name] = (term, aliases)
        return resolved

    def seed_ontology(self, ontology: Ontology) -> None:
        """Register compilable dbt metric names and non-colliding labels into `ontology`."""
        compiled = self._ensure_compiled()
        key = id(ontology)
        if key not in self._resolved_by_ont:
            base_map = dict(ontology.alias_to_term)
            resolved = self._resolve_metric_terms(base_map, set(compiled))
            self._resolved_by_ont[key] = resolved
            for name in compiled:
                _, metric = self.metrics[name]
                term, aliases = resolved[name]
                norm_name = normalize_name(name)
                if base_map.get(norm_name) and base_map.get(norm_name) != term:
                    ontology.alias_to_term[norm_name] = term
                ontology.register(term, aliases=aliases, description=metric.get("description", ""))

    def variants(self, ontology: Ontology, cohort: Cohort, git_sha: str | None = None) -> list[Variant]:
        compiled = self._ensure_compiled()
        self.seed_ontology(ontology)
        resolved = self._resolved_by_ont[id(ontology)]
        out = []
        for name, sql in compiled.items():
            uid, _ = self.metrics[name]
            term, _ = resolved[name]
            tree = sqlglot.parse_one(sql, read=self.dialect)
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
