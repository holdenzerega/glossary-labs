from glossary_miner.cohort import load_cohort
from glossary_miner.dbt import Manifest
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
        "active_policy_count", "written_premium", "earned_premium", "incurred_loss", "loss_ratio"
    }
    assert all(v.tier == TIER_SOURCE_ANCHORED and v.git_sha == "abc123" for v in vs)
