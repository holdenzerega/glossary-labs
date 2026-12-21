import pytest

from glossary_miner.sqlsafe import UnsafeSQLError, assert_read_only


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        "WITH a AS (SELECT 1 x) SELECT x FROM a",
        "SELECT 1 UNION ALL SELECT 2",
    ],
)
def test_allows_queries(sql):
    assert_read_only(sql, "snowflake")


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM policies",
        "INSERT INTO t SELECT 1",
        "UPDATE policies SET status = 'VOID'",
        "DROP TABLE policies",
        "CREATE TABLE x AS SELECT 1",
        "SELECT 1; DROP TABLE policies",
        "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE",
        "USE ROLE ACCOUNTADMIN",
        "ALTER SESSION SET QUERY_TAG = 'x'",
        "GRANT ROLE x TO USER y",
    ],
)
def test_rejects_everything_else(sql):
    with pytest.raises(UnsafeSQLError):
        assert_read_only(sql, "snowflake")
