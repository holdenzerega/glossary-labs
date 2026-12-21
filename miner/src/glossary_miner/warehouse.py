"""Warehouse adapters with cost caps.

Every query the miner runs on a customer's warehouse goes through a
`Warehouse.run`, which enforces, in order:

1. the read-only guard (`sqlsafe.assert_read_only`),
2. the run budget (a hard ceiling on how many queries one mining run may issue),
3. a scanned-bytes cap, checked before execution where the engine can estimate it,
4. a timeout, enforced by the engine where possible and by us otherwise.

DuckDB backs the local P&C fixture. Snowflake is the production target; it is
written against the documented session parameters and EXPLAIN output but has
not yet been run against a live account.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from .sqlsafe import assert_read_only


class BudgetExceeded(RuntimeError):
    pass


class QueryTimeout(RuntimeError):
    pass


class ScanCapExceeded(RuntimeError):
    pass


@dataclass
class CostCaps:
    timeout_s: float = 60.0
    max_scanned_bytes: int | None = None  # set by the customer; None = no cap
    max_queries: int = 500  # per mining run


@dataclass
class QueryResult:
    rows: list[tuple[Any, ...]]
    elapsed_ms: float
    scanned_bytes: int | None = None


@dataclass
class Budget:
    caps: CostCaps
    used: int = 0
    exhausted: bool = False
    skipped: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)

    def charge(self) -> None:
        if self.used >= self.caps.max_queries:
            self.exhausted = True
            raise BudgetExceeded(f"run budget of {self.caps.max_queries} queries exhausted")
        self.used += 1


class Warehouse(Protocol):
    dialect: str
    budget: Budget

    def run(self, sql: str) -> QueryResult: ...


class DuckDBWarehouse:
    """Local warehouse for the fixture. Opened read-only."""

    dialect = "duckdb"

    def __init__(self, path: str, caps: CostCaps | None = None):
        import duckdb

        self._conn = duckdb.connect(path, read_only=True)
        self.budget = Budget(caps or CostCaps())

    def run(self, sql: str) -> QueryResult:
        assert_read_only(sql, self.dialect)
        self.budget.charge()
        # DuckDB has no statement timeout, so we interrupt from a timer thread.
        timed_out = threading.Event()

        def _interrupt() -> None:
            timed_out.set()
            self._conn.interrupt()

        timer = threading.Timer(self.budget.caps.timeout_s, _interrupt)
        start = time.perf_counter()
        timer.start()
        try:
            rows = self._conn.execute(sql).fetchall()
        except Exception as e:
            if timed_out.is_set():
                raise QueryTimeout(f"query exceeded {self.budget.caps.timeout_s}s") from e
            raise
        finally:
            timer.cancel()
        elapsed = (time.perf_counter() - start) * 1000
        self.budget.log.append({"sql": sql, "elapsed_ms": round(elapsed, 1)})
        return QueryResult(rows=rows, elapsed_ms=elapsed)

    def close(self) -> None:
        self._conn.close()


class SnowflakeWarehouse:
    """Snowflake adapter.

    Session setup pins a dedicated low-priority role and warehouse, sets
    STATEMENT_TIMEOUT_IN_SECONDS (enforced server-side) and tags every query so
    the customer can audit and bill us. Before each query we run
    `EXPLAIN USING JSON` and refuse it if GlobalStats.bytesAssigned exceeds the
    customer's cap.
    """

    dialect = "snowflake"

    def __init__(
        self,
        conn: Any,
        caps: CostCaps | None = None,
        role: str | None = None,
        warehouse: str | None = None,
        query_tag: str = "glossary-miner",
    ):
        self._conn = conn
        self.budget = Budget(caps or CostCaps())
        cur = conn.cursor()
        if role:
            cur.execute(f'USE ROLE "{_ident(role)}"')
        if warehouse:
            cur.execute(f'USE WAREHOUSE "{_ident(warehouse)}"')
        cur.execute(
            f"ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = {int(self.budget.caps.timeout_s)}"
        )
        cur.execute(f"ALTER SESSION SET QUERY_TAG = '{_literal(query_tag)}'")

    @classmethod
    def connect(cls, caps: CostCaps | None = None, **kwargs: Any) -> "SnowflakeWarehouse":
        import snowflake.connector  # optional dependency: pip install glossary-miner[snowflake]

        role = kwargs.pop("role", None)
        wh = kwargs.pop("warehouse", None)
        return cls(snowflake.connector.connect(**kwargs), caps=caps, role=role, warehouse=wh)

    def estimate_scanned_bytes(self, sql: str) -> int | None:
        cur = self._conn.cursor()
        cur.execute(f"EXPLAIN USING JSON {sql}")
        row = cur.fetchone()
        if not row:
            return None
        plan = json.loads(row[0])
        return plan.get("GlobalStats", {}).get("bytesAssigned")

    def run(self, sql: str) -> QueryResult:
        assert_read_only(sql, self.dialect)
        self.budget.charge()
        scanned = None
        cap = self.budget.caps.max_scanned_bytes
        if cap is not None:
            scanned = self.estimate_scanned_bytes(sql)
            if scanned is not None and scanned > cap:
                raise ScanCapExceeded(f"query would scan {scanned} bytes; cap is {cap}")
        cur = self._conn.cursor()
        start = time.perf_counter()
        try:
            cur.execute(sql)
            rows = cur.fetchall()
        except Exception as e:
            # Snowflake error 000630: statement reached its timeout.
            if "000630" in str(e) or "timeout" in str(e).lower():
                raise QueryTimeout(str(e)) from e
            raise
        elapsed = (time.perf_counter() - start) * 1000
        self.budget.log.append({"sql": sql, "elapsed_ms": round(elapsed, 1), "scanned_bytes": scanned})
        return QueryResult(rows=rows, elapsed_ms=elapsed, scanned_bytes=scanned)


def _ident(s: str) -> str:
    if not s.replace("_", "").replace("$", "").isalnum():
        raise ValueError(f"unsafe identifier: {s!r}")
    return s


def _literal(s: str) -> str:
    return s.replace("\\", "\\\\").replace("'", "''")


def open_warehouse(uri: str, caps: CostCaps | None = None) -> Warehouse:
    """`duckdb:<path>` for the fixture; Snowflake is opened in code via SnowflakeWarehouse.connect."""
    if uri.startswith("duckdb:"):
        return DuckDBWarehouse(uri.removeprefix("duckdb:"), caps)
    raise ValueError(f"unsupported warehouse uri {uri!r}; use duckdb:<path>")
