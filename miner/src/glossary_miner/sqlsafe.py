"""Read-only guard for SQL we run on a customer's warehouse.

Every statement the miner executes passes through `assert_read_only` first.
The warehouse role is also read-only; this is the second lock, not the first.
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp


class UnsafeSQLError(ValueError):
    pass


_FORBIDDEN = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.Command,
    exp.Copy,
    exp.Set,
    exp.Use,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
)

_ROOTS = (exp.Select, exp.SetOperation, exp.Subquery)


def assert_read_only(sql: str, dialect: str) -> exp.Expression:
    """Parse `sql` and return its tree, or raise if it is not one plain query."""
    try:
        statements = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    except sqlglot.errors.ParseError as e:
        raise UnsafeSQLError(f"could not parse: {e}") from e
    if len(statements) != 1:
        raise UnsafeSQLError(f"expected exactly one statement, got {len(statements)}")
    tree = statements[0]
    if not isinstance(tree, _ROOTS):
        raise UnsafeSQLError(f"only SELECT queries may run, got {type(tree).__name__}")
    for node in tree.walk():
        if isinstance(node, _FORBIDDEN):
            raise UnsafeSQLError(f"forbidden construct inside query: {type(node).__name__}")
    return tree
