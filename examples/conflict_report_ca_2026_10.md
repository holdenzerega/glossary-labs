# Definition conflict report

Cohort: **CA-2026-10 (as of 2026-11-01; lob=CA, start=2026-10-01, end=2026-11-01)**. Tolerance: 0.5%. Queries run: 16 of a budget of 500, timeout 60s each.

Mined 1320 query-history records (13 distinct shapes) and 5 dbt metrics into 16 variants of 6 terms. **4 terms conflict.**

| Term | Status | Variants | Spread | Reference value |
|---|---|---|---|---|
| incurred_loss | CONFLICT | 3 | 49.5% | 745,224 |
| loss_ratio | CONFLICT | 3 | 28.7% | 0.2171 |
| written_premium | CONFLICT | 3 | 7.4% | 3,061,073 |
| active_policy_count | CONFLICT | 4 | 6.6% | 2,240 |
| earned_premium | CONSISTENT | 2 | - | 3,432,284 |
| paid_loss | SINGLE | 1 | - | 387,044 |

## incurred_loss: conflict

_Paid loss plus change in case reserves in the period._

Definitions of **incurred_loss** disagree by up to **49.5%** on this cohort: 387,044 (CLAIMS_ANALYST (150)) vs 766,120 (ACTUARIAL (80)).

Reference: dbt `metric.pc_analytics.incurred_loss` @ `4f9c2e1a7b`, tier **Source-Anchored**, value **745,224**.

| Variant | Tier | Used by | Runs | Value | Gap vs reference | Likely cause |
|---|---|---|---|---|---|---|
| reference | Source-Anchored | dbt `metric.pc_analytics.incurred_loss` @ `4f9c2e1a7b` | - | 745,224 | - | - |
| v1 | Observed | CLAIMS_ANALYST (150) | 150 | 387,044 | 48.1% | loss basis (paid vs incurred); ALAE included or not |
| v2 | Observed | ACTUARIAL (80) | 80 | 766,120 | 2.7% | loss basis (paid vs incurred); ALAE included or not |

- **v1** (differs by 48.1%). Against the reference it:
  - adds filter `txn_type = 'PAID_LOSS'`
  - drops filter `txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE')`
  - also reads `claims`
  - also reads `policies`
  - adds join on `claims.claim_id = claim_transactions.claim_id`
  - adds join on `policies.policy_id = claims.policy_id`
  - Closest variant is v2 (766,120). Against that one, v1:
    - adds filter `txn_type = 'PAID_LOSS'`
    - drops filter `txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE', 'PAID_ALAE')`
- **v2** (differs by 2.7%). Against the reference it:
  - adds filter `txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE', 'PAID_ALAE')`
  - drops filter `txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE')`
  - also reads `claims`
  - also reads `policies`
  - adds join on `claims.claim_id = claim_transactions.claim_id`
  - adds join on `policies.policy_id = claims.policy_id`
  - Closest variant is v1 (387,044). Against that one, v2:
    - adds filter `txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE', 'PAID_ALAE')`
    - drops filter `txn_type = 'PAID_LOSS'`

If these are both correct for their teams, the fix is a required dimension on the term, not a winner: `alae: excluded | included`.

<details><summary>SQL as mined (source dialect, cohort filters removed)</summary>

**reference**

```sql
SELECT
  SUM(amount) AS incurred_loss
FROM analytics.fct_claim_transactions
WHERE
  (
    txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') AND is_void = FALSE
  )
```

**v1**

```sql
SELECT
  SUM(ct.amount) AS incurred_loss
FROM claim_transactions AS ct
JOIN claims AS c
  ON c.claim_id = ct.claim_id
JOIN policies AS p
  ON p.policy_id = c.policy_id
WHERE
  ct.txn_type = 'PAID_LOSS' AND NOT ct.is_void
```

**v2**

```sql
SELECT
  SUM(ct.amount) AS incurred_loss
FROM claim_transactions AS ct
JOIN claims AS c
  ON c.claim_id = ct.claim_id
JOIN policies AS p
  ON p.policy_id = c.policy_id
WHERE
  ct.txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE', 'PAID_ALAE') AND NOT ct.is_void
```

</details>

## loss_ratio: conflict

_Incurred loss divided by earned premium._

Definitions of **loss_ratio** disagree by up to **28.7%** on this cohort: 0.1737 (FINANCE_REPORTING (90)) vs 0.2435 (UNDERWRITING_ANALYST (70)).

Reference: dbt `metric.pc_analytics.loss_ratio` @ `4f9c2e1a7b`, tier **Source-Anchored**, value **0.2171**.

| Variant | Tier | Used by | Runs | Value | Gap vs reference | Likely cause |
|---|---|---|---|---|---|---|
| reference | Source-Anchored | dbt `metric.pc_analytics.loss_ratio` @ `4f9c2e1a7b` | - | 0.2171 | - | - |
| v1 | Observed | FINANCE_REPORTING (90) | 90 | 0.1737 | 20.0% | reinsurance basis (gross vs net of ceded) |
| v2 | Observed | UNDERWRITING_ANALYST (70) | 70 | 0.2435 | 10.8% | loss basis (paid vs incurred); premium basis (written vs earned) |

- **v1** (differs by 20.0%). Against the reference it:
  - also reads `claims`
  - also reads `policies`
  - adds join on `claims.claim_id = claim_transactions.claim_id`
  - adds join on `policies.policy_id = claims.policy_id`
  - adds join on `policies.policy_id = earned_premium.policy_id`
  - adds join on `prem.lob_code = loss.lob_code`
  - aggregates `SUM(amount - ceded_amount)`
  - does not aggregate `SUM(amount)`
- **v2** (differs by 10.8%). Against the reference it:
  - drops filter `txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE')`
  - also reads `claims`
  - also reads `policies`
  - also reads `premium_transactions`
  - does not read `earned_premium`
  - adds join on `claims.claim_id = claim_transactions.claim_id`
  - adds join on `policies.policy_id = claims.policy_id`
  - adds join on `policies.policy_id = premium_transactions.policy_id`
  - aggregates `SUM(CASE WHEN txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') THEN amount ELSE 0 END)`
  - aggregates `SUM(written_premium)`
  - does not aggregate `SUM(amount)`
  - does not aggregate `SUM(earned_premium)`
  - Closest variant is v1 (0.1737). Against that one, v2:
    - drops filter `txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE')`
    - also reads `premium_transactions`
    - does not read `earned_premium`
    - adds join on `policies.policy_id = premium_transactions.policy_id`
    - drops join on `policies.policy_id = earned_premium.policy_id`
    - drops join on `prem.lob_code = loss.lob_code`
    - aggregates `SUM(CASE WHEN txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') THEN amount ELSE 0 END)`
    - aggregates `SUM(written_premium)`
    - does not aggregate `SUM(amount - ceded_amount)`
    - does not aggregate `SUM(earned_premium)`

If these are both correct for their teams, the fix is a required dimension on the term, not a winner: `reinsurance: gross | net`, `basis: calendar_year | accident_year`.

<details><summary>SQL as mined (source dialect, cohort filters removed)</summary>

**reference**

```sql
SELECT
  (
    SELECT
      SUM(amount)
    FROM analytics.fct_claim_transactions
    WHERE
      (
        txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') AND is_void = FALSE
      )
  ) / NULLIF((
    SELECT
      SUM(earned_premium)
    FROM analytics.fct_earned_premium
  ), 0) AS loss_ratio
```

**v1**

```sql
WITH loss AS (
  SELECT
    p.lob_code,
    SUM(ct.amount - ct.ceded_amount) AS net_incurred
  FROM claim_transactions AS ct
  JOIN claims AS c
    ON c.claim_id = ct.claim_id
  JOIN policies AS p
    ON p.policy_id = c.policy_id
  WHERE
    ct.txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') AND ct.is_void = FALSE
  GROUP BY
    1
), prem AS (
  SELECT
    p.lob_code,
    SUM(ep.earned_premium) AS earned
  FROM earned_premium AS ep
  JOIN policies AS p
    ON p.policy_id = ep.policy_id
  GROUP BY
    1
)
SELECT
  loss.net_incurred / prem.earned AS loss_ratio
FROM loss
JOIN prem
  ON prem.lob_code = loss.lob_code
```

**v2**

```sql
SELECT
  SUM(
    CASE WHEN ct.txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') THEN ct.amount ELSE 0 END
  ) / NULLIF(
    (
      SELECT
        SUM(pt.written_premium)
      FROM premium_transactions AS pt
      JOIN policies AS p2
        ON p2.policy_id = pt.policy_id
      WHERE
        NOT pt.is_void
    ),
    0
  ) AS loss_ratio
FROM claim_transactions AS ct
JOIN claims AS c
  ON c.claim_id = ct.claim_id
JOIN policies AS p
  ON p.policy_id = c.policy_id
WHERE
  NOT ct.is_void
```

</details>

## written_premium: conflict

_Premium booked on policy transactions in the period._

Definitions of **written_premium** disagree by up to **7.4%** on this cohort: 3,061,073 (dbt `metric.pc_analytics.written_premium` @ `4f9c2e1a7b`) vs 3,304,443 (FINANCE_REPORTING (120)).

Reference: dbt `metric.pc_analytics.written_premium` @ `4f9c2e1a7b`, tier **Source-Anchored**, value **3,061,073**.

| Variant | Tier | Used by | Runs | Value | Gap vs reference | Likely cause |
|---|---|---|---|---|---|---|
| reference | Source-Anchored | dbt `metric.pc_analytics.written_premium` @ `4f9c2e1a7b` | - | 3,061,073 | - | - |
| v1 | Observed | FINANCE_REPORTING (120) | 120 | 3,304,443 | 7.4% | void handling |
| v2 | Observed | ACTUARIAL (60) | 60 | 3,061,073 | agrees | - |

- **v1** (differs by 7.4%). Against the reference it:
  - drops filter `NOT is_void`
  - also reads `policies`
  - adds join on `policies.policy_id = premium_transactions.policy_id`
- **v2** (agrees, despite different SQL). Against the reference it:
  - drops filter `NOT is_void`
  - also reads `policies`
  - adds join on `premium_transactions.policy_id = policies.policy_id`
  - aggregates `SUM(IFF(is_void, 0, written_premium))`
  - does not aggregate `SUM(written_premium)`
  - outputs `SUM(IFF(is_void, 0, written_premium))` where the other outputs `SUM(written_premium)`

<details><summary>SQL as mined (source dialect, cohort filters removed)</summary>

**reference**

```sql
SELECT
  SUM(written_premium) AS written_premium
FROM analytics.fct_premium_transactions
WHERE
  (
    is_void = FALSE
  )
```

**v1**

```sql
SELECT
  SUM(pt.written_premium) AS written_premium
FROM premium_transactions AS pt
JOIN policies AS p
  ON p.policy_id = pt.policy_id
```

**v2**

```sql
SELECT
  SUM(IFF(pt.is_void, 0, pt.written_premium)) AS written_premium
FROM premium_transactions AS pt
INNER JOIN policies AS pol
  ON pt.policy_id = pol.policy_id
```

</details>

## active_policy_count: conflict

_Number of policies in force as of a date._

Definitions of **active_policy_count** disagree by up to **6.6%** on this cohort: 2,146 (CLAIMS_ANALYST (210)) vs 2,298 (FINANCE_REPORTING (45)).

Reference: dbt `metric.pc_analytics.active_policies` @ `4f9c2e1a7b`, tier **Source-Anchored**, value **2,240**.

| Variant | Tier | Used by | Runs | Value | Gap vs reference | Likely cause |
|---|---|---|---|---|---|---|
| reference | Source-Anchored | dbt `metric.pc_analytics.active_policies` @ `4f9c2e1a7b` | - | 2,240 | - | - |
| v1 | Observed | UNDERWRITING_ANALYST (340) | 340 | 2,240 | agrees | - |
| v2 | Observed | CLAIMS_ANALYST (210) | 210 | 2,146 | 4.2% | in-force logic (status flag vs effective/expiration/cancellation dates) |
| v3 | Observed | FINANCE_REPORTING (45) | 45 | 2,298 | 2.5% | void handling; in-force logic (status flag vs effective/expiration/cancellation dates) |

- **v1** (agrees, despite different SQL). Against the reference it:
  - adds filter `cancellation_date IS NULL OR cancellation_date > CURRENT_DATE`
  - adds filter `effective_date <= CURRENT_DATE`
  - adds filter `expiration_date > CURRENT_DATE`
  - adds filter `status <> 'VOID'`
  - drops filter `status IN ('ACTIVE', 'PENDING_CANCEL')`
- **v2** (differs by 4.2%). Against the reference it:
  - adds filter `status = 'ACTIVE'`
  - drops filter `status IN ('ACTIVE', 'PENDING_CANCEL')`
  - aggregates `COUNT(*)`
  - does not aggregate `COUNT(DISTINCT policy_id)`
  - outputs `COUNT(*)` where the other outputs `COUNT(DISTINCT policy_id)`
- **v3** (differs by 2.5%). Against the reference it:
  - adds filter `cancellation_date IS NULL OR cancellation_date > CURRENT_DATE`
  - adds filter `effective_date <= CURRENT_DATE`
  - adds filter `expiration_date > CURRENT_DATE`
  - drops filter `status IN ('ACTIVE', 'PENDING_CANCEL')`
  - aggregates `COUNT(policy_id)`
  - does not aggregate `COUNT(DISTINCT policy_id)`
  - outputs `COUNT(policy_id)` where the other outputs `COUNT(DISTINCT policy_id)`
  - Closest variant is v1 (2,240). Against that one, v3:
    - drops filter `status <> 'VOID'`
    - aggregates `COUNT(policy_id)`
    - does not aggregate `COUNT(DISTINCT policy_id)`
    - outputs `COUNT(policy_id)` where the other outputs `COUNT(DISTINCT policy_id)`

<details><summary>SQL as mined (source dialect, cohort filters removed)</summary>

**reference**

```sql
SELECT
  COUNT(DISTINCT policy_id) AS active_policy_count
FROM analytics.fct_policies
WHERE
  (
    status IN ('ACTIVE', 'PENDING_CANCEL')
  )
```

**v1**

```sql
SELECT
  COUNT(DISTINCT p.policy_id) AS active_policy_count
FROM policies AS p
WHERE
  p.effective_date <= CURRENT_DATE
  AND p.expiration_date > CURRENT_DATE
  AND (
    p.cancellation_date IS NULL OR p.cancellation_date > CURRENT_DATE
  )
  AND p.status <> 'VOID'
```

**v2**

```sql
SELECT
  COUNT(*) AS active_policy_count
FROM policies
WHERE
  status = 'ACTIVE'
```

**v3**

```sql
SELECT
  COUNT(policy_id) AS active_policy_count
FROM policies
WHERE
  effective_date <= CURRENT_DATE
  AND expiration_date > CURRENT_DATE
  AND (
    cancellation_date IS NULL OR cancellation_date > CURRENT_DATE
  )
```

</details>

## earned_premium: consistent

_Premium earned pro rata over the policy term in the period._

Reference: dbt `metric.pc_analytics.earned_premium` @ `4f9c2e1a7b`, tier **Source-Anchored**, value **3,432,284**.

| Variant | Tier | Used by | Runs | Value | Gap vs reference | Likely cause |
|---|---|---|---|---|---|---|
| reference | Source-Anchored | dbt `metric.pc_analytics.earned_premium` @ `4f9c2e1a7b` | - | 3,432,284 | - | - |
| v1 | Observed | ACTUARIAL (55) | 55 | 3,432,284 | agrees | - |

- **v1** (agrees, despite different SQL). Against the reference it:
  - also reads `policies`
  - adds join on `policies.policy_id = earned_premium.policy_id`

<details><summary>SQL as mined (source dialect, cohort filters removed)</summary>

**reference**

```sql
SELECT
  SUM(earned_premium) AS earned_premium
FROM analytics.fct_earned_premium
```

**v1**

```sql
SELECT
  SUM(ep.earned_premium) AS earned_premium
FROM earned_premium AS ep
JOIN policies AS p
  ON p.policy_id = ep.policy_id
```

</details>

## paid_loss: single

_Loss payments in the period._

Reference: CLAIMS_ANALYST (40), tier **Observed**, value **387,044**.

| Variant | Tier | Used by | Runs | Value | Gap vs reference | Likely cause |
|---|---|---|---|---|---|---|
| reference | Observed | CLAIMS_ANALYST (40) | 40 | 387,044 | - | - |

<details><summary>SQL as mined (source dialect, cohort filters removed)</summary>

**reference**

```sql
SELECT
  SUM(ct.amount) AS paid_loss
FROM claim_transactions AS ct
JOIN claims AS c
  ON c.claim_id = ct.claim_id
JOIN policies AS p
  ON p.policy_id = c.policy_id
WHERE
  ct.txn_type = 'PAID_LOSS' AND ct.is_void = FALSE
```

</details>

## Aggregates not mapped to a term

These output columns aggregate data but match no term in the ontology. They are candidates for new Draft terms.

- `claim_count` (35 runs)
- `avg_severity` (35 runs)
- `n` (25 runs)
