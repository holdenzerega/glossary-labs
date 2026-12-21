import sqlglot

from glossary_miner.cohort import apply_cohort, load_cohort, strip_cohort


def _sql(tree):
    return tree.sql(dialect="duckdb")


def test_strip_removes_only_cohort_conjuncts(ca_cohort_path):
    c = load_cohort(ca_cohort_path)
    t = sqlglot.parse_one(
        "SELECT COUNT(*) AS n FROM policies p WHERE p.lob_code = 'GL' AND p.status = 'ACTIVE'", read="snowflake"
    )
    out = _sql(strip_cohort(t, c))
    assert "lob_code" not in out
    assert "status = 'ACTIVE'" in out


def test_reruns_for_different_months_collapse(ca_cohort_path):
    c = load_cohort(ca_cohort_path)
    q = (
        "SELECT SUM(pt.written_premium) AS wp FROM premium_transactions pt JOIN policies p ON p.policy_id = pt.policy_id "
        "WHERE pt.accounting_date >= '{a}' AND pt.accounting_date < '{b}' AND p.lob_code = '{l}'"
    )
    a = strip_cohort(sqlglot.parse_one(q.format(a="2026-05-01", b="2026-06-01", l="HO"), read="snowflake"), c)
    b = strip_cohort(sqlglot.parse_one(q.format(a="2026-09-01", b="2026-10-01", l="CA"), read="snowflake"), c)
    assert _sql(a) == _sql(b)


def test_apply_injects_per_scope_and_pins_today(ca_cohort_path):
    c = load_cohort(ca_cohort_path)
    t = sqlglot.parse_one(
        """
        WITH l AS (SELECT SUM(ct.amount) s FROM claim_transactions ct WHERE ct.txn_date >= '2026-01-01')
        SELECT COUNT(*) AS n FROM policies WHERE effective_date <= CURRENT_DATE()
        """,
        read="snowflake",
    )
    out = _sql(apply_cohort(t, c))
    assert "'2026-01-01'" not in out
    assert "ct.txn_date >= CAST('2026-10-01' AS DATE)" in out
    assert "policies.lob_code = 'CA'" in out
    assert "CURRENT_DATE" not in out
    assert "CAST('2026-11-01' AS DATE)" in out


def test_outer_join_predicate_goes_into_on(ca_cohort_path):
    c = load_cohort(ca_cohort_path)
    t = sqlglot.parse_one(
        "SELECT COUNT(*) AS n FROM policies p LEFT JOIN premium_transactions pt ON pt.policy_id = p.policy_id",
        read="snowflake",
    )
    out = apply_cohort(t, c)
    join = out.args["joins"][0]
    assert "accounting_date" in join.args["on"].sql()
    assert "accounting_date" not in out.args["where"].sql()
