from pathlib import Path

import pytest

from glossary_miner import fixture

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures" / "pc_warehouse"


@pytest.fixture(scope="session")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("pc")
    fixture.build_warehouse(out / "warehouse.duckdb")
    fixture.write_history(out / "query_history.jsonl")
    return out


@pytest.fixture(scope="session")
def ca_cohort_path():
    return FIXTURES / "cohorts" / "ca_2026_10.toml"


@pytest.fixture(scope="session")
def manifest_path():
    return FIXTURES / "dbt" / "manifest.json"
