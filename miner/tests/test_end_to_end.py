"""The planted conflicts in the fixture are found, sized and explained."""

import hashlib

import pytest

from glossary_miner import fixture
from glossary_miner.cli import mine
from glossary_miner.report import to_json, to_markdown


@pytest.fixture(scope="module")
def result(built, manifest_path, ca_cohort_path):
    return mine(
        warehouse=f"duckdb:{built / 'warehouse.duckdb'}",
        history=str(built / "query_history.jsonl"),
        manifest=str(manifest_path),
        cohort_path=str(ca_cohort_path),
        git_sha="4f9c2e1a7b3d",
        pack="pc",
    )


def _term(findings, name):
    return next(f for f in findings if f.term == name)


def _by_role(f, role):
    return next(c for c in f.comparisons if role in c.other.variant.roles)


def test_statuses(result):
    findings, *_ = result
    status = {f.term: f.status for f in findings}
    assert status == {
        "active_policy_count": "CONFLICT",
        "written_premium": "CONFLICT",
        "incurred_loss": "CONFLICT",
        "loss_ratio": "CONFLICT",
        "earned_premium": "CONSISTENT",
        "paid_loss": "SINGLE",
    }


def test_dbt_is_reference(result):
    findings, *_ = result
    for f in findings:
        if f.term != "paid_loss":
            assert f.reference.variant.tier == "Source-Anchored", f.term


def test_active_policies_underwriting_vs_claims(result):
    f = _term(result[0], "active_policy_count")
    uw = _by_role(f, "UNDERWRITING_ANALYST")
    claims = _by_role(f, "CLAIMS_ANALYST")
    fin = _by_role(f, "FINANCE_REPORTING")
    assert uw.gap <= 0.005  # date logic agrees with the dbt status-based metric
    assert 0.02 < claims.gap < 0.08  # status = 'ACTIVE' drops pending cancellations
    assert "status = 'ACTIVE'" in claims.diff.filters_added
    # Finance forgot to exclude VOID; its nearest neighbour isolates exactly that.
    assert fin.closest_diff.filters_removed == ["status <> 'VOID'"]
    assert "void handling" in fin.causes


def test_equivalent_sql_agrees(result):
    f = _term(result[0], "written_premium")
    act = _by_role(f, "ACTUARIAL")
    assert act.gap <= 0.005 and not act.diff.empty  # IFF(is_void, 0, x) == filter NOT is_void
    fin = _by_role(f, "FINANCE_REPORTING")
    assert fin.gap > 0.02 and fin.causes == ["void handling"]


def test_loss_ratio_causes(result):
    f = _term(result[0], "loss_ratio")
    assert "reinsurance basis (gross vs net of ceded)" in _by_role(f, "FINANCE_REPORTING").causes
    assert "premium basis (written vs earned)" in _by_role(f, "UNDERWRITING_ANALYST").causes


def test_report_renders(result):
    findings, cohort, meta, unmapped = result
    md = to_markdown(findings, cohort, meta, unmapped)
    assert "disagree by up to" in md and "Source-Anchored" in md
    assert "`claim_count`" in md  # unmapped aggregate surfaced as a Draft candidate
    to_json(findings, cohort, meta)
    assert meta["queries_run"] <= meta["query_budget"]


def test_fixture_is_deterministic(tmp_path):
    fixture.write_history(tmp_path / "a.jsonl")
    fixture.write_history(tmp_path / "b.jsonl")
    a = hashlib.sha256((tmp_path / "a.jsonl").read_bytes()).hexdigest()
    b = hashlib.sha256((tmp_path / "b.jsonl").read_bytes()).hexdigest()
    assert a == b
    assert fixture.generate() == fixture.generate()


def test_committed_history_matches_generator():
    from conftest import FIXTURES

    committed = (FIXTURES / "query_history.jsonl").read_text()
    import json

    assert committed == "".join(json.dumps(r) + "\n" for r in fixture.generate_history())
