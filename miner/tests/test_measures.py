import sqlglot

from glossary_miner.cohort import load_cohort
from glossary_miner.history import HistoryRecord, fingerprint
from glossary_miner.measures import measures_in, variants_from_history
from glossary_miner.ontology import load_ontology


def test_default_ontology_is_pack_free():
    ont = load_ontology()
    assert ont.alias_to_term == {}
    assert ont.resolve("PIF") is None


def test_aliases_resolve_to_terms():
    ont = load_ontology(pack="pc")
    assert ont.resolve("PIF") == "active_policy_count"
    assert ont.resolve("gwp") == "written_premium"
    assert ont.resolve("LR") == "loss_ratio"
    assert ont.resolve("claim_count") is None


def test_measures_drop_dimensions_and_grouping():
    ont = load_ontology(pack="pc")
    t = sqlglot.parse_one(
        "SELECT lob_code, SUM(written_premium) AS gwp, COUNT(*) AS n FROM pt GROUP BY 1 ORDER BY 2 LIMIT 5",
        read="snowflake",
    )
    ms = measures_in(t, ont)
    assert [(a, term) for a, term, _ in ms] == [("gwp", "written_premium"), ("n", None)]
    sql = ms[0][2].sql()
    assert "GROUP BY" not in sql and "ORDER BY" not in sql and "LIMIT" not in sql and "lob_code" not in sql


def test_fingerprint_ignores_literals():
    a = fingerprint("SELECT * FROM t WHERE d >= '2026-01-01' AND l = 'CA'", "snowflake")
    b = fingerprint("select * from t where d >= '2026-09-01' and l = 'HO'", "snowflake")
    assert a == b


def test_same_computation_different_alias_is_one_variant(ca_cohort_path):
    ont = load_ontology(pack="pc")
    c = load_cohort(ca_cohort_path)
    recs = [
        HistoryRecord("1", "SELECT COUNT(*) AS pif FROM policies WHERE status='ACTIVE' AND lob_code='CA'", "u1", "A", ""),
        HistoryRecord("2", "SELECT COUNT(*) AS active_policies FROM policies WHERE status='ACTIVE' AND lob_code='GL'", "u2", "B", ""),
        HistoryRecord("3", "SELECT COUNT(*) AS pif FROM policies WHERE status<>'VOID'", "u3", "A", ""),
    ]
    vs, unmapped = variants_from_history(recs, ont, c)
    assert len(vs) == 2
    big = max(vs, key=lambda v: v.runs)
    assert big.runs == 2 and set(big.roles) == {"A", "B"}
