"""Horizontal zero-pack mining and optional industry starter packs."""

from __future__ import annotations

import json
from pathlib import Path

import duckdb
import pytest

from glossary_miner.cli import main as cli_main
from glossary_miner.cli import mine
from glossary_miner.ontology import available_packs, load_ontology


def _build_fintech_fixture(root: Path) -> tuple[Path, Path, Path]:
    db_path = root / "payments.duckdb"
    con = duckdb.connect(str(db_path))
    con.execute(
        """
        CREATE TABLE payment_transactions (
            txn_id VARCHAR,
            settled_date DATE,
            status VARCHAR,
            is_test BOOLEAN,
            amount DOUBLE,
            refund_amount DOUBLE,
            chargeback_amount DOUBLE
        );
        INSERT INTO payment_transactions VALUES
            ('t1', DATE '2026-10-05', 'SETTLED',    FALSE, 1000.0,  50.0,  20.0),
            ('t2', DATE '2026-10-12', 'SETTLED',    FALSE, 2000.0,   0.0, 100.0),
            ('t3', DATE '2026-10-18', 'AUTHORIZED', FALSE,  500.0,   0.0,   0.0),
            ('t4', DATE '2026-10-20', 'SETTLED',    TRUE,   400.0,   0.0,   0.0),
            ('t5', DATE '2026-09-15', 'SETTLED',    FALSE, 9000.0,   0.0,   0.0);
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
        """
    )

    manifest_path = root / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "metadata": {"adapter_type": "snowflake"},
                "semantic_models": {
                    "semantic_model.fintech.payments": {
                        "name": "payments",
                        "node_relation": {"relation_name": "payment_transactions"},
                        "measures": [
                            {
                                "name": "net_settled_amt",
                                "agg": "sum",
                                "expr": "amount - refund_amount - chargeback_amount",
                            }
                        ],
                    }
                },
                "metrics": {
                    "metric.fintech.net_settled_volume": {
                        "name": "net_settled_volume",
                        "label": "Net Settled Volume",
                        "description": "Settled live payment volume net of refunds and chargebacks.",
                        "type": "simple",
                        "type_params": {
                            "measure": {
                                "name": "net_settled_amt",
                                "filter": {
                                    "where_filters": [
                                        {
                                            "where_sql_template": (
                                                "{{ Dimension('payments__status') }} = 'SETTLED' "
                                                "AND {{ Dimension('payments__is_test') }} = FALSE"
                                            )
                                        }
                                    ]
                                },
                            }
                        },
                    }
                },
            }
        )
    )
    return db_path, cohort_path, manifest_path


def _write_history(path: Path, queries: list[tuple[str, str, int]]) -> Path:
    rows = []
    n = 0
    for role, sql, runs in queries:
        for _ in range(runs):
            n += 1
            rows.append(
                json.dumps(
                    {
                        "QUERY_ID": f"q-{n}",
                        "QUERY_TEXT": sql,
                        "USER_NAME": f"USER_{role}",
                        "ROLE_NAME": role,
                        "START_TIME": f"2026-10-15T12:{n % 60:02d}:00",
                    }
                )
            )
    path.write_text("\n".join(rows) + "\n")
    return path


def test_available_packs_and_validation():
    packs = available_packs()
    assert {"fintech", "pc", "saas"} <= set(packs)
    with pytest.raises(ValueError, match="unknown ontology pack"):
        load_ontology(pack="nonexistent_vertical")


def test_starter_packs_and_custom_layering(tmp_path):
    fintech = load_ontology(pack="fintech")
    assert fintech.resolve("TPV") == "gross_payment_volume"
    assert fintech.resolve("nsv") == "net_settled_volume"
    assert fintech.resolve("approval_rate") == "auth_rate"
    assert fintech.resolve("PIF") is None  # no insurance leakage

    saas = load_ontology(pack="saas")
    assert saas.resolve("CARR") == "arr"
    assert saas.resolve("ndr") == "net_revenue_retention"
    assert saas.resolve("paying_customers") == "active_customer_count"
    assert "trial or free-tier inclusion" in saas.likely_causes(["plan_tier <> 'FREE_TRIAL'"])

    override = tmp_path / "custom.toml"
    override.write_text(
        """
        [terms.net_settled_volume]
        aliases = ["merchant_payout_volume"]
        description = "Custom org definition."
        """
    )
    layered = load_ontology(override, pack="fintech")
    assert layered.resolve("nsv") == "net_settled_volume"
    assert layered.resolve("merchant_payout_volume") == "net_settled_volume"
    assert layered.descriptions["net_settled_volume"] == "Custom org definition."


def test_zero_pack_dbt_seeds_terms_and_catches_conflict(tmp_path):
    db_path, cohort_path, manifest_path = _build_fintech_fixture(tmp_path)
    history_path = _write_history(
        tmp_path / "history.jsonl",
        [
            # Growth forgets chargebacks and forgets is_test = FALSE -> 3350 vs dbt's 2830
            (
                "GROWTH_ANALYST",
                "SELECT SUM(amount - refund_amount) AS net_settled_volume "
                "FROM payment_transactions WHERE status = 'SETTLED' "
                "AND settled_date >= '2026-10-01' AND settled_date < '2026-11-01'",
                40,
            ),
        ],
    )
    findings, _, meta, unmapped = mine(
        warehouse=f"duckdb:{db_path}",
        history=str(history_path),
        manifest=str(manifest_path),
        cohort_path=str(cohort_path),
        git_sha="deadbeef12",
    )
    assert meta["pack"] is None
    assert len(findings) == 1
    f = findings[0]
    assert f.term == "net_settled_volume"
    assert f.status == "CONFLICT"
    assert f.reference.variant.tier == "Source-Anchored"
    assert f.reference.value == pytest.approx(2830.0)
    assert f.comparisons[0].other.value == pytest.approx(3350.0)
    assert f.description == "Settled live payment volume net of refunds and chargebacks."
    assert unmapped == []


def test_zero_pack_zero_dbt_clusters_conflicting_aliases_and_ignores_noise(tmp_path):
    db_path, cohort_path, _ = _build_fintech_fixture(tmp_path)
    history_path = _write_history(
        tmp_path / "history.jsonl",
        [
            (
                "FINANCE",
                "SELECT SUM(amount - refund_amount - chargeback_amount) AS net_settled_volume "
                "FROM payment_transactions WHERE status = 'SETTLED' AND NOT is_test",
                30,
            ),
            (
                "PRODUCT",
                "SELECT SUM(amount - refund_amount) AS net_settled_volume "
                "FROM payment_transactions WHERE status = 'SETTLED'",
                20,
            ),
            # Single-shape unknown alias stays unmapped (nothing to conflict with)
            (
                "PRODUCT",
                "SELECT COUNT(DISTINCT txn_id) AS settled_txn_count "
                "FROM payment_transactions WHERE status = 'SETTLED'",
                15,
            ),
            # Generic noise alias `n` across two different filters must NOT falsely cluster
            ("OPS", "SELECT COUNT(*) AS n FROM payment_transactions WHERE status = 'SETTLED'", 10),
            ("OPS", "SELECT COUNT(*) AS n FROM payment_transactions WHERE NOT is_test", 8),
        ],
    )
    findings, _, _, unmapped = mine(
        warehouse=f"duckdb:{db_path}",
        history=str(history_path),
        manifest=None,
        cohort_path=str(cohort_path),
    )
    assert [f.term for f in findings] == ["net_settled_volume"]
    assert findings[0].status == "CONFLICT"
    causes = findings[0].comparisons[0].causes
    assert "refund, reversal or chargeback handling" in causes
    assert "test, internal or sandbox filtering" in causes
    assert {u.alias: u.runs for u in unmapped} == {"n": 18, "settled_txn_count": 15}


def test_fintech_pack_cli_bridges_shorthand_synonyms(tmp_path):
    db_path, cohort_path, manifest_path = _build_fintech_fixture(tmp_path)
    history_path = _write_history(
        tmp_path / "history.jsonl",
        [
            # Uses shorthand `nsv` instead of `net_settled_volume`, bridged by `--pack fintech`
            (
                "PRODUCT",
                "SELECT SUM(amount - refund_amount) AS nsv "
                "FROM payment_transactions WHERE status = 'SETTLED' AND NOT is_test",
                25,
            ),
            # `tpv` vs `gpv` both resolve to `gross_payment_volume`
            (
                "FINANCE",
                "SELECT SUM(amount) AS gpv FROM payment_transactions WHERE status = 'SETTLED' AND NOT is_test",
                20,
            ),
            (
                "GROWTH",
                "SELECT SUM(amount) AS tpv FROM payment_transactions",
                15,
            ),
        ],
    )
    out_dir = tmp_path / "out"
    rc = cli_main(
        [
            "mine",
            "--warehouse",
            f"duckdb:{db_path}",
            "--history",
            str(history_path),
            "--manifest",
            str(manifest_path),
            "--cohort",
            str(cohort_path),
            "--pack",
            "fintech",
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    report = json.loads((out_dir / "conflict_report_pay_2026_10.json").read_text())
    assert report["meta"]["pack"] == "fintech"
    by_term = {t["term"]: t for t in report["terms"]}
    assert by_term["net_settled_volume"]["status"] == "CONFLICT"
    assert "deductions: refunds_and_chargebacks | refunds_only" in by_term["net_settled_volume"]["required_dimensions"]
    assert by_term["gross_payment_volume"]["status"] == "CONFLICT"


def test_date_text_and_bool_aggregates_do_not_crash(tmp_path):
    db_path, cohort_path, _ = _build_fintech_fixture(tmp_path)
    history_path = _write_history(
        tmp_path / "history.jsonl",
        [
            ("FINANCE", "SELECT MAX(settled_date) AS activity_date FROM payment_transactions", 15),
            ("OPS", "SELECT MIN(settled_date) AS activity_date FROM payment_transactions", 10),
            ("FINANCE", "SELECT MAX(status) AS boundary_status FROM payment_transactions", 12),
            ("OPS", "SELECT MIN(status) AS boundary_status FROM payment_transactions", 8),
            ("FINANCE", "SELECT BOOL_AND(is_test) AS test_flag FROM payment_transactions", 6),
            ("OPS", "SELECT BOOL_OR(is_test) AS test_flag FROM payment_transactions", 5),
        ],
    )
    out_dir = tmp_path / "out"
    rc = cli_main(
        [
            "mine",
            "--warehouse",
            f"duckdb:{db_path}",
            "--history",
            str(history_path),
            "--cohort",
            str(cohort_path),
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    md = (out_dir / "conflict_report_pay_2026_10.md").read_text()
    report = json.loads((out_dir / "conflict_report_pay_2026_10.json").read_text())
    assert "non-numeric result" in md
    by_term = {t["term"]: t for t in report["terms"]}
    for name in ("activity_date", "boundary_status", "test_flag"):
        assert by_term[name]["status"] == "ERROR"
        assert all("non-numeric result" in (e["error"] or "") for e in by_term[name]["errors"])


def test_budget_overrun_writes_partial_report(built, manifest_path, ca_cohort_path, tmp_path):
    out_dir = tmp_path / "out"
    rc = cli_main(
        [
            "mine",
            "--warehouse",
            f"duckdb:{built / 'warehouse.duckdb'}",
            "--history",
            str(built / "query_history.jsonl"),
            "--manifest",
            str(manifest_path),
            "--cohort",
            str(ca_cohort_path),
            "--pack",
            "pc",
            "--max-queries",
            "3",
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    md = (out_dir / "conflict_report_ca_2026_10.md").read_text()
    report = json.loads((out_dir / "conflict_report_ca_2026_10.json").read_text())
    assert report["meta"]["queries_run"] == 3
    assert report["meta"]["budget_exhausted"] is True
    assert report["meta"]["variants_skipped"] == 13
    assert "Query budget exhausted (3 of 3 queries run); 13 lower-frequency variant(s) were not measured." in md
    # Highest-run term (`active_policy_count`) was measured first and still caught its conflict.
    assert [t["term"] for t in report["terms"]] == ["active_policy_count"]
    assert report["terms"][0]["status"] == "CONFLICT"


def test_filter_only_counts_and_date_reruns_do_not_false_conflict(tmp_path):
    db_path, cohort_path, _ = _build_fintech_fixture(tmp_path)
    con = duckdb.connect(str(db_path))
    con.execute("ALTER TABLE payment_transactions ADD COLUMN created_date DATE")
    con.execute("UPDATE payment_transactions SET created_date = settled_date")
    con.close()

    history_path = _write_history(
        tmp_path / "history.jsonl",
        [
            # Same COUNT(*) with different WHERE filters -> ad-hoc slices, not competing definitions
            ("OPS", "SELECT COUNT(*) AS txn_count FROM payment_transactions WHERE status = 'SETTLED'", 20),
            ("FINANCE", "SELECT COUNT(*) AS txn_count FROM payment_transactions WHERE NOT is_test", 15),
            ("PRODUCT", "SELECT COUNT(*) AS txn_count FROM payment_transactions", 10),
            # Same query shape parameterized on string literal
            ("OPS", "SELECT COUNT(*) AS slice_count FROM payment_transactions WHERE txn_id = 't1'", 8),
            ("OPS", "SELECT COUNT(*) AS slice_count FROM payment_transactions WHERE txn_id = 't2'", 8),
            # Reruns differing only by non-cohort dates (DATE '...', string date, YEAR(...))
            (
                "FINANCE",
                "SELECT SUM(amount) AS custom_vol FROM payment_transactions WHERE created_date >= '2026-09-01'",
                12,
            ),
            (
                "FINANCE",
                "SELECT SUM(amount) AS custom_vol FROM payment_transactions WHERE created_date >= '2026-10-01'",
                12,
            ),
            (
                "FINANCE",
                "SELECT SUM(amount - refund_amount) AS custom_vol FROM payment_transactions "
                "WHERE created_date >= DATE '2026-10-01'",
                10,
            ),
            (
                "FINANCE",
                "SELECT SUM(amount) AS annual_vol FROM payment_transactions WHERE YEAR(created_date) = 2025",
                5,
            ),
            (
                "FINANCE",
                "SELECT SUM(amount) AS annual_vol FROM payment_transactions WHERE YEAR(created_date) = 2026",
                5,
            ),
        ],
    )
    findings, _, _, unmapped = mine(
        warehouse=f"duckdb:{db_path}",
        history=str(history_path),
        manifest=None,
        cohort_path=str(cohort_path),
    )
    assert findings == []
    assert {u.alias: u.runs for u in unmapped} == {
        "txn_count": 45,
        "custom_vol": 34,
        "slice_count": 16,
        "annual_vol": 10,
    }

    # Even when `annual_vol` is explicitly anchored via --ontology, non-cohort date reruns don't false-conflict.
    ont_path = tmp_path / "ont.toml"
    ont_path.write_text("[terms.annual_vol]\naliases = ['annual_vol']\n")
    anchored_findings, *_ = mine(
        warehouse=f"duckdb:{db_path}",
        history=str(history_path),
        manifest=None,
        cohort_path=str(cohort_path),
        ontology_path=str(ont_path),
    )
    assert [(f.term, f.status) for f in anchored_findings] == [("annual_vol", "SINGLE")]
    assert anchored_findings[0].reference.variant.runs == 10


# `d` is not a cohort column, so its dates stay in the mined SQL.
_BY_WEEK = "FROM (SELECT *, settled_date AS d FROM payment_transactions) t WHERE status = 'SETTLED' AND d >= '{}'"


def test_date_reruns_do_not_hide_a_conflict_with_dbt(tmp_path):
    db_path, cohort_path, manifest_path = _build_fintech_fixture(tmp_path)
    history_path = _write_history(
        tmp_path / "history.jsonl",
        [
            ("GROWTH", "SELECT SUM(amount) AS net_settled_volume " + _BY_WEEK.format(week), 20)
            for week in ("2026-10-01", "2026-10-08")
        ],
    )
    findings, *_ = mine(
        warehouse=f"duckdb:{db_path}",
        history=str(history_path),
        manifest=str(manifest_path),
        cohort_path=str(cohort_path),
    )
    assert [(f.term, f.status) for f in findings] == [("net_settled_volume", "CONFLICT")]
    assert [c.other.variant.runs for c in findings[0].comparisons] == [40]


@pytest.mark.parametrize("ops_expr, status", [("SUM(amount - refund_amount)", "CONFLICT"), ("SUM(amount + 0)", "CONSISTENT")])
def test_definitions_rerun_weekly_are_compared_on_the_same_week(tmp_path, ops_expr, status):
    db_path, cohort_path, _ = _build_fintech_fixture(tmp_path)
    history_path = _write_history(
        tmp_path / "history.jsonl",
        [
            # Each team's busiest or latest week differs; 2026-10-01 is the one they share.
            ("FINANCE", "SELECT SUM(amount) AS nsv " + _BY_WEEK.format("2026-10-01"), 2),
            ("FINANCE", "SELECT SUM(amount) AS nsv " + _BY_WEEK.format("2026-10-08"), 9),
            ("OPS", f"SELECT {ops_expr} AS nsv " + _BY_WEEK.format("2026-10-01"), 2),
            ("OPS", f"SELECT {ops_expr} AS nsv " + _BY_WEEK.format("2026-10-15"), 9),
        ],
    )
    findings, _, meta, _ = mine(
        warehouse=f"duckdb:{db_path}",
        history=str(history_path),
        manifest=None,
        cohort_path=str(cohort_path),
        pack="fintech",
    )
    assert meta["variants"] == 2
    assert [(f.term, f.status) for f in findings] == [("net_settled_volume", status)]


def test_dbt_metric_labels_do_not_merge_distinct_metrics(tmp_path):
    db_path, cohort_path, _ = _build_fintech_fixture(tmp_path)
    manifest_path = tmp_path / "colliding_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "metadata": {"adapter_type": "snowflake"},
                "semantic_models": {
                    "semantic_model.fintech.payments": {
                        "name": "payments",
                        "node_relation": {"relation_name": "payment_transactions"},
                        "measures": [
                            {"name": "gross_amt", "agg": "sum", "expr": "amount"},
                            {
                                "name": "net_amt",
                                "agg": "sum",
                                "expr": "amount - refund_amount - chargeback_amount",
                            },
                            {"name": "no_cb_amt", "agg": "sum", "expr": "amount - refund_amount"},
                        ],
                    }
                },
                "metrics": {
                    # Label matches another metric's name (`net_settled_volume`)!
                    "metric.fintech.gross_payment_volume": {
                        "name": "gross_payment_volume",
                        "label": "Net Settled Volume",
                        "type": "simple",
                        "type_params": {"measure": "gross_amt"},
                    },
                    "metric.fintech.net_settled_volume": {
                        "name": "net_settled_volume",
                        "label": "Net Settled Volume",
                        "type": "simple",
                        "type_params": {"measure": "net_amt"},
                    },
                    # Also test two distinct dbt metrics that a starter pack maps to one alias family (`gpv` + `tpv`)
                    "metric.fintech.total_payment_volume": {
                        "name": "total_payment_volume",
                        "label": "Gross Payment Volume",
                        "type": "simple",
                        "type_params": {"measure": "no_cb_amt"},
                    },
                },
            }
        )
    )

    for pack in (None, "fintech"):
        findings, *_ = mine(
            warehouse=f"duckdb:{db_path}",
            history=None,
            manifest=str(manifest_path),
            cohort_path=str(cohort_path),
            pack=pack,
        )
        assert {f.term for f in findings} == {
            "gross_payment_volume",
            "net_settled_volume",
            "total_payment_volume",
        }
        assert all(f.status == "SINGLE" for f in findings)

