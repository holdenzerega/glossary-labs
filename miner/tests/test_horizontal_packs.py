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
