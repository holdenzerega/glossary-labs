"""Tests for dbt semantic-layer mining: simple, ratio, derived and real-manifest edge cases."""

from __future__ import annotations

import json
from pathlib import Path

import duckdb
import pytest
import sqlglot

from glossary_miner.cli import main as cli_main
from glossary_miner.cli import mine
from glossary_miner.cohort import load_cohort
from glossary_miner.dbt import Manifest, UnsupportedMetricError
from glossary_miner.measures import TIER_SOURCE_ANCHORED
from glossary_miner.ontology import load_ontology


def test_compiles_simple_and_ratio_metrics(manifest_path):
    m = Manifest.load(manifest_path)
    simple = m.metric_sql("written_premium")
    assert "SUM(written_premium)" in simple and "is_void = FALSE" in simple
    ratio = m.metric_sql("loss_ratio")
    assert "NULLIF" in ratio and "fct_claim_transactions" in ratio and "fct_earned_premium" in ratio
    assert "{{" not in ratio


def test_variants_are_source_anchored_with_sha(manifest_path, ca_cohort_path):
    vs = Manifest.load(manifest_path).variants(
        load_ontology(pack="pc"), load_cohort(ca_cohort_path), git_sha="abc123"
    )
    assert {v.term for v in vs} == {
        "active_policy_count",
        "written_premium",
        "earned_premium",
        "incurred_loss",
        "loss_ratio",
    }
    assert all(v.tier == TIER_SOURCE_ANCHORED and v.git_sha == "abc123" for v in vs)


def _build_derived_fixture(root: Path) -> tuple[Path, Path]:
    db_path = root / "payments.duckdb"
    con = duckdb.connect(str(db_path))
    con.execute(
        """
        CREATE TABLE payment_transactions (
            txn_id VARCHAR,
            settled_date DATE,
            status VARCHAR,
            tier VARCHAR,
            is_test BOOLEAN,
            amount DOUBLE,
            refund_amount DOUBLE
        );
        INSERT INTO payment_transactions VALUES
            ('t1', DATE '2026-10-05', 'SETTLED', 'ENTERPRISE', FALSE, 1000.0, 100.0),
            ('t2', DATE '2026-10-12', 'SETTLED', 'SMB',        FALSE,  500.0,  50.0),
            ('t3', DATE '2026-10-18', 'FAILED',  'ENTERPRISE', FALSE,  800.0,   0.0),
            ('t4', DATE '2026-10-20', 'SETTLED', 'ENTERPRISE', TRUE,   400.0,   0.0);

        CREATE TABLE chargebacks (
            cb_id VARCHAR,
            disputed_date DATE,
            tier VARCHAR,
            cb_amount DOUBLE
        );
        -- Zero ENTERPRISE chargebacks in Oct 2026, one SMB chargeback of 30.0:
        -- exercises fill_nulls_with=0 when filtered to ENTERPRISE!
        INSERT INTO chargebacks VALUES
            ('c1', DATE '2026-10-19', 'SMB', 30.0);
        """
    )
    con.close()

    cohort_path = root / "cohort.toml"
    cohort_path.write_text(
        """
        [cohort]
        name = "PAY-2026-10"
        as_of = "2026-11-01"
        params = { start = "2026-10-01", end = "2026-11-01" }

        [tables.payment_transactions]
        columns = ["settled_date"]
        predicate = "{t}.settled_date >= CAST('{start}' AS DATE) AND {t}.settled_date < CAST('{end}' AS DATE)"

        [tables.chargebacks]
        columns = ["disputed_date"]
        predicate = "{t}.disputed_date >= CAST('{start}' AS DATE) AND {t}.disputed_date < CAST('{end}' AS DATE)"
        """
    )
    return db_path, cohort_path


def test_derived_metrics_nested_filters_fill_nulls_and_conflict_detection(tmp_path):
    db_path, cohort_path = _build_derived_fixture(tmp_path)
    manifest_data = {
        "metadata": {"adapter_type": "snowflake"},
        "semantic_models": {
            "semantic_model.fintech.payments": {
                "name": "payments",
                "defaults": {"agg_time_dimension": "settled_at"},
                "node_relation": {"relation_name": "payment_transactions"},
                "entities": [{"name": "payment", "type": "primary", "expr": "txn_id"}],
                "dimensions": [
                    {"name": "settled_at", "type": "time", "expr": "settled_date"},
                    {"name": "env", "type": "categorical", "expr": "CASE WHEN is_test THEN 'TEST' ELSE 'LIVE' END"},
                    {"name": "tier", "type": "categorical"},
                    {"name": "status", "type": "categorical"},
                ],
                "measures": [
                    {"name": "gross_amt", "agg": "sum", "expr": "amount"},
                    {"name": "refund_amt", "agg": "sum", "expr": "refund_amount", "fill_nulls_with": 0},
                    {"name": "median_amt", "agg": "median", "expr": "amount"},
                    {
                        "name": "p50_amt",
                        "agg": "percentile",
                        "expr": "amount",
                        "agg_params": {"percentile": 0.5, "use_discrete_percentile": False},
                    },
                ],
            },
            "semantic_model.fintech.chargebacks": {
                "name": "chargebacks",
                "node_relation": {"relation_name": "chargebacks"},
                "dimensions": [{"name": "tier", "type": "categorical"}],
                "measures": [
                    {"name": "cb_amt", "agg": "sum", "expr": "cb_amount"},
                ],
            },
        },
        "metrics": {
            "metric.fintech.gross_volume": {
                "name": "gross_volume",
                "type": "simple",
                "filter": {
                    "where_filters": [
                        # Exercises double quotes, Entity() expr lookup, and Dimension() expr lookup
                        {
                            "where_sql_template": (
                                '{{ Dimension("payments__status") }} = \'SETTLED\' '
                                "AND {{ Dimension('payments__env') }} = 'LIVE' "
                                "AND {{ Entity('payment') }} IS NOT NULL"
                            )
                        }
                    ]
                },
                "type_params": {"measure": "gross_amt"},
            },
            "metric.fintech.refunds": {
                "name": "refunds",
                "type": "simple",
                "filter": "{{ Dimension('payments__status') }} = 'SETTLED' AND {{ Dimension('payments__env') }} = 'LIVE'",
                "type_params": {"measure": {"name": "refund_amt", "fill_nulls_with": 0}},
            },
            "metric.fintech.chargeback_volume": {
                "name": "chargeback_volume",
                "type": "simple",
                "type_params": {"measure": {"name": "cb_amt", "fill_nulls_with": 0}},
            },
            # Derived arithmetic over 3 simple metrics across 2 tables: 1500 - 150 - 30 = 1320
            "metric.fintech.net_settled_volume": {
                "name": "net_settled_volume",
                "label": "Net Settled Volume",
                "type": "derived",
                "type_params": {
                    "expr": "gross - ref - cb",
                    "metrics": [
                        {"name": "gross_volume", "alias": "gross"},
                        {"name": "refunds", "alias": "ref"},
                        {"name": "chargeback_volume", "alias": "cb"},
                    ],
                },
            },
            # Same base derived metric referenced twice with different aliases + inherited filter!
            # Enterprise net = 1000 - 100 - 0 (COALESCE fill_nulls_with=0!) = 900; total net = 1320 -> 900 / 1320
            "metric.fintech.enterprise_net_share": {
                "name": "enterprise_net_share",
                "type": "derived",
                "type_params": {
                    "expr": "ent_net / total_net",
                    "metrics": [
                        {
                            "name": "net_settled_volume",
                            "alias": "ent_net",
                            "filter": {"where_filters": [{"where_sql_template": "{{ Dimension('tier') }} = 'ENTERPRISE'"}]},
                        },
                        {"name": "net_settled_volume", "alias": "total_net"},
                    ],
                },
            },
            # Single-input derived alias metric with expr omitted + metric_time TimeDimension filter
            "metric.fintech.recent_median_payment": {
                "name": "recent_median_payment",
                "type": "derived",
                "filter": "{{ TimeDimension('metric_time', 'day') }} >= '2026-10-01'",
                "type_params": {
                    "expr": None,
                    "metrics": [{"name": "median_payment"}],
                },
            },
            "metric.fintech.median_payment": {
                "name": "median_payment",
                "type": "simple",
                "filter": "{{ Dimension('payments__status') }} = 'SETTLED' AND {{ Dimension('payments__env') }} = 'LIVE'",
                "type_params": {"measure": "median_amt"},
            },
            "metric.fintech.p50_payment": {
                "name": "p50_payment",
                "type": "simple",
                "filter": "{{ Dimension('payments__status') }} = 'SETTLED' AND {{ Dimension('payments__env') }} = 'LIVE'",
                "type_params": {"measure": "p50_amt"},
            },
        },
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_data))

    history_path = tmp_path / "history.jsonl"
    # Analyst forgets chargebacks when computing net_settled_volume -> 1350 vs dbt's 1320 (2.2% conflict)
    history_path.write_text(
        json.dumps(
            {
                "QUERY_ID": "q-1",
                "QUERY_TEXT": (
                    "SELECT SUM(amount - refund_amount) AS net_settled_volume "
                    "FROM payment_transactions WHERE status = 'SETTLED' AND NOT is_test"
                ),
                "USER_NAME": "FIN_ANALYST",
                "ROLE_NAME": "FINANCE",
                "START_TIME": "2026-10-20T10:00:00",
            }
        )
        + "\n"
    )

    findings, _, meta, _ = mine(
        warehouse=f"duckdb:{db_path}",
        history=str(history_path),
        manifest=str(manifest_path),
        cohort_path=str(cohort_path),
        git_sha="cafe123456",
    )
    assert meta["dbt_skipped"] == []
    by_term = {f.term: f for f in findings}

    assert by_term["net_settled_volume"].status == "CONFLICT"
    assert by_term["net_settled_volume"].reference.value == pytest.approx(1320.0)
    assert by_term["net_settled_volume"].comparisons[0].other.value == pytest.approx(1350.0)

    assert by_term["enterprise_net_share"].status == "SINGLE"
    assert by_term["enterprise_net_share"].reference.value == pytest.approx(900.0 / 1320.0)

    assert by_term["recent_median_payment"].reference.value == pytest.approx(750.0)
    assert by_term["p50_payment"].reference.value == pytest.approx(750.0)


def test_unsupported_dbt_metrics_are_skipped_without_aborting_run(tmp_path):
    db_path, cohort_path = _build_derived_fixture(tmp_path)
    manifest_data = {
        "metadata": {"adapter_type": "snowflake"},
        "semantic_models": {
            "semantic_model.fintech.payments": {
                "name": "payments",
                "node_relation": {"relation_name": "payment_transactions"},
                "measures": [{"name": "gross_amt", "agg": "sum", "expr": "amount"}],
            }
        },
        "metrics": {
            "metric.fintech.gross_volume": {
                "name": "gross_volume",
                "type": "simple",
                "type_params": {"measure": "gross_amt"},
            },
            "metric.fintech.mtd_volume": {
                "name": "mtd_volume",
                "type": "cumulative",
                "type_params": {"measure": "gross_amt", "cumulative_type_params": {"grain_to_date": "month"}},
            },
            "metric.fintech.checkout_conversion": {
                "name": "checkout_conversion",
                "type": "conversion",
                "type_params": {},
            },
            "metric.fintech.mom_growth": {
                "name": "mom_growth",
                "type": "derived",
                "type_params": {
                    "expr": "(curr - prev) / prev",
                    "metrics": [
                        {"name": "gross_volume", "alias": "curr"},
                        {
                            "name": "gross_volume",
                            "alias": "prev",
                            "offset_window": {"count": 1, "granularity": "month"},
                        },
                    ],
                },
            },
            "metric.fintech.jinja_macro_metric": {
                "name": "jinja_macro_metric",
                "type": "simple",
                "filter": "status = '{{ var(\"settled_status\") }}'",
                "type_params": {"measure": "gross_amt"},
            },
            "metric.fintech.cycle_a": {
                "name": "cycle_a",
                "type": "derived",
                "type_params": {"expr": "cycle_b + 1", "metrics": ["cycle_b"]},
            },
            "metric.fintech.cycle_b": {
                "name": "cycle_b",
                "type": "derived",
                "type_params": {"expr": "cycle_a + 1", "metrics": ["cycle_a"]},
            },
            "metric.fintech.unknown_ref": {
                "name": "unknown_ref",
                "type": "derived",
                "type_params": {"expr": "gross_volume + missing_input", "metrics": ["gross_volume"]},
            },
        },
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_data))

    m = Manifest.load(manifest_path)
    with pytest.raises(UnsupportedMetricError):
        m.metric_sql("mtd_volume")
    with pytest.raises(UnsupportedMetricError):
        m.metric_sql("mom_growth")

    out_dir = tmp_path / "out"
    rc = cli_main(
        [
            "mine",
            "--warehouse",
            f"duckdb:{db_path}",
            "--manifest",
            str(manifest_path),
            "--cohort",
            str(cohort_path),
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    report = json.loads((out_dir / "conflict_report_pay_2026_10.json").read_text())
    md = (out_dir / "conflict_report_pay_2026_10.md").read_text()

    assert [t["term"] for t in report["terms"]] == ["gross_volume"]
    skipped_names = {s["name"] for s in report["meta"]["dbt_skipped"]}
    assert skipped_names == {
        "mtd_volume",
        "checkout_conversion",
        "mom_growth",
        "jinja_macro_metric",
        "cycle_a",
        "cycle_b",
        "unknown_ref",
    }
    assert "## Skipped dbt metrics" in md
    assert "`metric.fintech.mtd_volume` (cumulative)" in md
    assert "`metric.fintech.mom_growth` (derived)" in md


def _orders_manifest(*metrics: dict, adapter: str = "snowflake") -> dict:
    return {
        "metadata": {"adapter_type": adapter},
        "semantic_models": {
            "semantic_model.shop.orders": {
                "name": "orders",
                "defaults": {"agg_time_dimension": "ordered_at"},
                "node_relation": {"relation_name": "orders"},
                "entities": [
                    {"name": "order", "type": "primary", "expr": "order_id"},
                    {"name": "customer", "type": "foreign", "expr": "customer_id"},
                ],
                "dimensions": [
                    {"name": "ordered_at", "type": "time"},
                    {"name": "shipped", "type": "time", "expr": "shipped_at"},
                    {"name": "status", "type": "categorical"},
                ],
                "measures": [{"name": "amt", "agg": "sum", "expr": "amount"}],
            },
            "semantic_model.shop.customers": {
                "name": "customers",
                "node_relation": {"relation_name": "customers"},
                "entities": [{"name": "customer", "type": "primary", "expr": "customer_id"}],
                "dimensions": [{"name": "status", "type": "categorical"}],
                "measures": [],
            },
        },
        "metrics": {f"metric.shop.{m['name']}": m for m in metrics},
    }


def _simple(name: str, filter_: str | None = None) -> dict:
    return {"name": name, "type": "simple", "filter": filter_, "type_params": {"measure": "amt"}}


@pytest.mark.parametrize(
    "ref",
    [
        "Dimension('customer__status')",  # `orders` has its own `status`, which must not be used
        "Dimension('customer__region')",
        "Dimension('order__customer__status')",
        "Dimension('order__status', entity_path=['customer'])",
        "Entity('customer__account')",
    ],
)
def test_filters_that_need_a_join_are_rejected(ref):
    m = Manifest(_orders_manifest(_simple("x", "{{ " + ref + " }} = 'open'")))
    with pytest.raises(UnsupportedMetricError):
        m.metric_sql("x")


@pytest.mark.parametrize(
    "ref, column",
    [
        ("Dimension('order__status')", "status"),
        ("Dimension('status')", "status"),
        ("Entity('customer')", "customer_id"),
        ("Entity('order__customer')", "customer_id"),
        ("TimeDimension('order__shipped')", "shipped_at"),
    ],
)
def test_local_filter_references_resolve_to_columns(ref, column):
    m = Manifest(_orders_manifest(_simple("x", "{{ " + ref + " }} IS NOT NULL")))
    assert m.metric_sql("x") == f"SELECT SUM(amount) FROM orders WHERE ({column} IS NOT NULL)"


@pytest.mark.parametrize(
    "ref, op, expected",
    [
        ("TimeDimension('order__shipped', 'month')", "= '2026-10-01'", 300.0),
        ("TimeDimension('order__shipped', time_granularity_name='MONTH')", "= '2026-10-01'", 300.0),
        ("TimeDimension('metric_time', 'month')", "= '2026-10-01'", 300.0),
        # Shipped at 15:00 on the last day: only a day-truncated comparison keeps it.
        ("TimeDimension('order__shipped', 'day')", "<= '2026-10-20'", 300.0),
    ],
)
@pytest.mark.parametrize("adapter", ["snowflake", "bigquery"])
def test_time_dimension_grain_truncates(ref, op, expected, adapter):
    con = duckdb.connect()
    con.execute(
        """
        CREATE TABLE orders (order_id INT, ordered_at DATE, shipped_at TIMESTAMP, amount DOUBLE);
        INSERT INTO orders VALUES
            (1, DATE '2026-10-05', TIMESTAMP '2026-10-20 15:00:00', 100),
            (2, DATE '2026-10-06', TIMESTAMP '2026-10-01 00:00:00', 200),
            (3, DATE '2026-11-06', TIMESTAMP '2026-11-09 00:00:00', 5000);
        """
    )
    m = Manifest(_orders_manifest(_simple("x", "{{ " + ref + " }} " + op), adapter=adapter))
    sql = sqlglot.transpile(m.metric_sql("x"), read=adapter, write="duckdb")[0]
    assert con.execute(sql).fetchone()[0] == expected


def test_unknown_time_grain_is_rejected():
    m = Manifest(_orders_manifest(_simple("x", "{{ TimeDimension('metric_time', 'fiscal_week') }} = '2026-10-01'")))
    with pytest.raises(UnsupportedMetricError, match="fiscal_week"):
        m.metric_sql("x")


def test_deep_nesting_and_untokenizable_sql_are_skipped_without_aborting():
    chain = [
        {"name": f"l{i}", "type": "derived", "type_params": {"expr": prev, "metrics": [prev]}}
        for i in range(12)
        for prev in [f"l{i - 1}" if i else "good"]
    ]
    bad_expr = {"name": "bad_expr", "type": "derived", "type_params": {"expr": "good || 'abc", "metrics": ["good"]}}
    bad_filter = _simple("bad_filter", "{{ Dimension('order__status') }} = 'open")
    m = Manifest(_orders_manifest(_simple("good"), *chain, bad_expr, bad_filter))

    m.seed_ontology(load_ontology())

    skipped = {s.name: s.reason for s in m.skipped}
    assert {"bad_expr", "bad_filter", "l11"} <= set(skipped)
    assert "nesting too deep" in skipped["l11"]
    assert not {"good", "l0"} & set(skipped)
