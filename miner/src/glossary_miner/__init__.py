"""Snowflake/dbt definition-conflict miner.

Pipeline: query history + dbt manifest -> measure variants (sqlglot) ->
cluster by term -> run each variant on a deterministic closed cohort under
cost caps -> conflict report with SQL diffs and the size of each gap.
"""

__version__ = "0.1.0"
