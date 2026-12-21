import json

import pytest

from glossary_miner.sqlsafe import UnsafeSQLError
from glossary_miner.warehouse import (
    BudgetExceeded,
    CostCaps,
    DuckDBWarehouse,
    QueryTimeout,
    ScanCapExceeded,
    SnowflakeWarehouse,
)


def test_duckdb_is_read_only_and_budgeted(built):
    wh = DuckDBWarehouse(str(built / "warehouse.duckdb"), CostCaps(max_queries=2))
    assert wh.run("SELECT COUNT(*) FROM policies").rows[0][0] == 14_000
    with pytest.raises(UnsafeSQLError):
        wh.run("DELETE FROM policies")
    wh.run("SELECT 1")
    with pytest.raises(BudgetExceeded):
        wh.run("SELECT 1")


def test_duckdb_timeout(built):
    wh = DuckDBWarehouse(str(built / "warehouse.duckdb"), CostCaps(timeout_s=0.3))
    with pytest.raises(QueryTimeout):
        wh.run("SELECT COUNT(*) FROM range(100000000) a, range(100000) b WHERE a.range % 7 = b.range % 11")


class _FakeCursor:
    def __init__(self, log, bytes_assigned):
        self.log, self.bytes_assigned, self._last = log, bytes_assigned, None

    def execute(self, sql):
        self.log.append(sql)
        self._last = sql

    def fetchone(self):
        return (json.dumps({"GlobalStats": {"bytesAssigned": self.bytes_assigned}}),)

    def fetchall(self):
        return [(42,)]


class _FakeConn:
    def __init__(self, bytes_assigned):
        self.log, self.bytes_assigned = [], bytes_assigned

    def cursor(self):
        return _FakeCursor(self.log, self.bytes_assigned)


def test_snowflake_session_setup_and_scan_cap():
    conn = _FakeConn(bytes_assigned=5_000_000_000)
    wh = SnowflakeWarehouse(conn, CostCaps(timeout_s=60, max_scanned_bytes=10**9), role="GLOSSARY_MINER", warehouse="MINER_XS")
    assert 'USE ROLE "GLOSSARY_MINER"' in conn.log
    assert "ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = 60" in conn.log
    with pytest.raises(ScanCapExceeded):
        wh.run("SELECT SUM(written_premium) FROM premium_transactions")
    assert not any(s.startswith("SELECT SUM") for s in conn.log)  # never executed


def test_snowflake_runs_under_cap():
    conn = _FakeConn(bytes_assigned=1_000)
    wh = SnowflakeWarehouse(conn, CostCaps(max_scanned_bytes=10**9))
    assert wh.run("SELECT 42").rows == [(42,)]
    with pytest.raises(ValueError):
        SnowflakeWarehouse(conn, role='X"; DROP')
