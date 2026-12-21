"""Query history: load it, fingerprint it, keep the most-run queries.

The record shape mirrors SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY, so the fixture
file and a real export load the same way.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import sqlglot
from sqlglot import exp

# Run with the miner's low-priority role. ACCOUNT_USAGE lags up to 45 minutes,
# which is fine for a batch miner.
SNOWFLAKE_HISTORY_SQL = """
SELECT query_id, query_text, user_name, role_name, start_time
FROM snowflake.account_usage.query_history
WHERE execution_status = 'SUCCESS'
  AND query_type = 'SELECT'
  AND start_time >= DATEADD(day, -{days}, CURRENT_TIMESTAMP())
"""


@dataclass(frozen=True)
class HistoryRecord:
    query_id: str
    query_text: str
    user_name: str
    role_name: str
    start_time: str


def load_jsonl(path: str | Path) -> list[HistoryRecord]:
    out = []
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        r = {k.lower(): v for k, v in json.loads(line).items()}
        out.append(
            HistoryRecord(
                query_id=r["query_id"],
                query_text=r["query_text"],
                user_name=r.get("user_name", ""),
                role_name=r.get("role_name", ""),
                start_time=str(r.get("start_time", "")),
            )
        )
    return out


def fingerprint(sql: str, dialect: str) -> str:
    """Query shape with literals replaced, so reruns with new dates count as one query."""
    try:
        tree = sqlglot.parse_one(sql, read=dialect)
    except sqlglot.errors.ParseError:
        return " ".join(sql.split()).lower()

    def _strip(node: exp.Expression) -> exp.Expression:
        if isinstance(node, exp.Literal):
            return exp.Placeholder()
        return node

    return tree.transform(_strip).sql(dialect=dialect, normalize=True)


def top_queries(
    records: list[HistoryRecord], dialect: str, n: int = 1000
) -> tuple[list[HistoryRecord], Counter[str]]:
    """Keep every record whose fingerprint is among the `n` most frequent."""
    fps = {r.query_id: fingerprint(r.query_text, dialect) for r in records}
    counts = Counter(fps.values())
    keep = {fp for fp, _ in counts.most_common(n)}
    return [r for r in records if fps[r.query_id] in keep], counts
