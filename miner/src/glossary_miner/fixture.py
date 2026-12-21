"""Deterministic P&C fixture warehouse and query history.

Builds a DuckDB file shaped like a carrier's Snowflake account (raw policy,
premium and claim tables plus dbt-style `analytics.fct_*` views), and a
query-history export with the definition conflicts we expect to find at a
real carrier planted in it:

- active policies: status flag vs in-force dates, VOID policies counted or not
- written premium: voided bookings included or not
- incurred loss: paid only, paid + case reserves, or + ALAE
- loss ratio: gross vs net of ceded, earned vs written premium denominator

The data snapshot is 2026-11-01, so October 2026 is the latest closed month.
A hurricane (HU-2026-ADA, 2026-10-09) hits Florida homeowners, which is why
the miner compares on closed cohorts and never on random samples.
Same seed, same bytes: every number in the example report is reproducible.
"""

from __future__ import annotations

import csv
import json
import math
import random
import tempfile
from datetime import date, datetime, timedelta
from pathlib import Path

SNAPSHOT = date(2026, 11, 1)
SEED = 20261101
CAT_EVENT = "HU-2026-ADA"
CAT_DATE = date(2026, 10, 9)

# lob: (name, policies, mean premium, claim freq per year, mean severity, quota share ceded, states)
LOBS = {
    "CA": ("Commercial Auto", 3500, 18_000, 0.30, 14_000, 0.20, ["TX", "FL", "GA", "OH"]),
    "GL": ("General Liability", 2500, 9_000, 0.08, 26_000, 0.00, ["TX", "FL", "NY", "IL"]),
    "WC": ("Workers Compensation", 2000, 22_000, 0.30, 9_000, 0.00, ["CA", "TX", "NY"]),
    "HO": ("Homeowners", 6000, 2_400, 0.06, 8_000, 0.30, ["FL", "TX", "LA"]),
}

SCHEMA = {
    "lines_of_business": "lob_code VARCHAR, lob_name VARCHAR, quota_share_pct DOUBLE",
    "policies": (
        "policy_id VARCHAR, lob_code VARCHAR, state VARCHAR, status VARCHAR, "
        "effective_date DATE, expiration_date DATE, cancellation_date DATE"
    ),
    "premium_transactions": (
        "txn_id VARCHAR, policy_id VARCHAR, txn_type VARCHAR, accounting_date DATE, "
        "written_premium DECIMAL(14,2), is_void BOOLEAN"
    ),
    "earned_premium": "policy_id VARCHAR, accounting_month DATE, earned_premium DECIMAL(14,2)",
    "claims": (
        "claim_id VARCHAR, policy_id VARCHAR, accident_date DATE, report_date DATE, "
        "cat_event_code VARCHAR, claim_status VARCHAR"
    ),
    "claim_transactions": (
        "txn_id VARCHAR, claim_id VARCHAR, txn_type VARCHAR, txn_date DATE, "
        "amount DECIMAL(14,2), ceded_amount DECIMAL(14,2), is_void BOOLEAN"
    ),
}

VIEWS = {
    "analytics.fct_policies": "SELECT * FROM policies",
    "analytics.fct_premium_transactions": (
        "SELECT pt.*, p.lob_code, p.state FROM premium_transactions pt JOIN policies p USING (policy_id)"
    ),
    "analytics.fct_earned_premium": (
        "SELECT ep.*, p.lob_code, p.state FROM earned_premium ep JOIN policies p USING (policy_id)"
    ),
    "analytics.fct_claim_transactions": (
        "SELECT ct.*, c.policy_id, c.accident_date, c.cat_event_code, p.lob_code, p.state "
        "FROM claim_transactions ct JOIN claims c USING (claim_id) JOIN policies p ON p.policy_id = c.policy_id"
    ),
}


def _poisson(rng: random.Random, lam: float) -> int:
    k, p, l = 0, 1.0, math.exp(-lam)
    while True:
        p *= rng.random()
        if p <= l:
            return k
        k += 1


def _lognormal(rng: random.Random, mean: float, sigma: float) -> float:
    return rng.lognormvariate(math.log(mean) - sigma**2 / 2, sigma)


def _month_starts(a: date, b: date):
    m = date(a.year, a.month, 1)
    while m < b:
        nxt = date(m.year + (m.month == 12), m.month % 12 + 1, 1)
        yield m, nxt
        m = nxt


def generate(seed: int = SEED) -> dict[str, list[tuple]]:
    rng = random.Random(seed)
    rows: dict[str, list[tuple]] = {k: [] for k in SCHEMA}
    pt_n = ct_n = cl_n = 0
    start = date(2025, 6, 1)
    span = (date(2026, 10, 31) - start).days

    for lob, (name, n_pol, mean_prem, freq, sev, qs, states) in LOBS.items():
        rows["lines_of_business"].append((lob, name, qs))
        for i in range(n_pol):
            pid = f"{lob}-{i + 1:06d}"
            state = rng.choice(states)
            eff = start + timedelta(days=rng.randint(0, span))
            exp_ = eff + timedelta(days=365)
            canc = None
            r = rng.random()
            if r < 0.02:
                status = "VOID"
            elif r < 0.10 and (latest := min(exp_, SNAPSHOT)) > eff + timedelta(days=30):
                canc = eff + timedelta(days=rng.randint(30, (latest - eff).days))
                status = "CANCELLED"
                if canc >= SNAPSHOT:
                    canc, status = None, "ACTIVE" if exp_ > SNAPSHOT else "EXPIRED"
            else:
                status = "ACTIVE" if exp_ > SNAPSHOT else "EXPIRED"
            if status == "ACTIVE" and rng.random() < 0.045:
                status = "PENDING_CANCEL"  # notice sent; still in force until the cancellation date
                canc = SNAPSHOT + timedelta(days=rng.randint(1, 30))
            rows["policies"].append((pid, lob, state, status, eff, exp_, canc))

            premium = round(_lognormal(rng, mean_prem, 0.5), 2)
            is_void = status == "VOID"

            def book(txn_type: str, d: date, amt: float, void: bool = False) -> None:
                nonlocal pt_n
                if d <= SNAPSHOT - timedelta(days=1):
                    pt_n += 1
                    rows["premium_transactions"].append((f"PT{pt_n:08d}", pid, txn_type, d, round(amt, 2), void))

            book("NEW", eff, premium, is_void)
            if not is_void and rng.random() < 0.015:
                book("NEW", eff + timedelta(days=rng.randint(0, 5)), premium, True)  # duplicate, voided
            end = min(exp_, SNAPSHOT)
            if not is_void and rng.random() < 0.25 and (end - eff).days > 10:
                book("ENDORSEMENT", eff + timedelta(days=rng.randint(5, (end - eff).days - 1)),
                     premium * rng.uniform(-0.1, 0.2))
            if canc is not None and canc < SNAPSHOT:
                book("CANCEL", canc, -premium * (exp_ - canc).days / 365)

            if is_void:
                continue
            earn_end = min(exp_, canc or exp_, SNAPSHOT)
            for m0, m1 in _month_starts(eff, earn_end):
                days = (min(m1, earn_end) - max(m0, eff)).days
                if days > 0:
                    rows["earned_premium"].append((pid, m0, round(premium * days / 365, 2)))

            exposure = (earn_end - eff).days
            if exposure <= 0:
                continue
            n_claims = _poisson(rng, freq * exposure / 365)
            cat = (
                lob == "HO" and state == "FL" and eff <= CAT_DATE < earn_end and rng.random() < 0.08
            )
            accidents = [(eff + timedelta(days=rng.randint(0, exposure - 1)), None) for _ in range(n_claims)]
            if cat:
                accidents.append((CAT_DATE, CAT_EVENT))
            for acc, cat_code in accidents:
                report = acc + timedelta(days=int(rng.expovariate(1 / 20)))
                if report >= SNAPSHOT:
                    continue
                cl_n += 1
                cid = f"CL{cl_n:07d}"
                ultimate = _lognormal(rng, 60_000 if cat_code else sev, 1.0)
                ceded_pct = 0.70 if cat_code else qs
                txns: list[tuple[str, date, float]] = [("RESERVE_CHANGE", report, ultimate * rng.uniform(0.8, 1.2))]
                d, paid = report, 0.0
                for _ in range(rng.randint(0, 4)):
                    d = d + timedelta(days=rng.randint(7, 90))
                    if d >= SNAPSHOT:
                        break
                    pay = min(ultimate - paid, ultimate * rng.uniform(0.15, 0.6))
                    if pay <= 0:
                        break
                    paid += pay
                    txns += [("PAID_LOSS", d, pay), ("RESERVE_CHANGE", d, -pay)]
                    if rng.random() < 0.5:
                        txns.append(("PAID_ALAE", d, pay * 0.08))
                closed = paid >= ultimate * 0.999
                rows["claims"].append((cid, pid, acc, report, cat_code, "CLOSED" if closed else "OPEN"))
                for t, td, amt in txns:
                    ct_n += 1
                    rows["claim_transactions"].append(
                        (f"CT{ct_n:08d}", cid, t, td, round(amt, 2), round(amt * ceded_pct, 2), False)
                    )
                    if rng.random() < 0.005:  # keyed twice, voided
                        ct_n += 1
                        rows["claim_transactions"].append(
                            (f"CT{ct_n:08d}", cid, t, td, round(amt, 2), round(amt * ceded_pct, 2), True)
                        )
    return rows


def build_warehouse(path: str | Path, seed: int = SEED) -> dict[str, int]:
    import duckdb

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    rows = generate(seed)
    conn = duckdb.connect(str(path))
    counts = {}
    with tempfile.TemporaryDirectory() as tmp:
        for table, cols in SCHEMA.items():
            f = Path(tmp) / f"{table}.csv"
            with f.open("w", newline="") as fh:
                w = csv.writer(fh)
                for r in rows[table]:
                    w.writerow(["" if x is None else x for x in r])
            types = {c.split()[0]: " ".join(c.split()[1:]) for c in cols.split(", ")}
            spec = ", ".join(f"'{k}': '{v}'" for k, v in types.items())
            conn.execute(
                f"CREATE TABLE {table} AS SELECT * FROM read_csv('{f}', header=false, "
                f"columns={{{spec}}}, nullstr='')"
            )
            counts[table] = len(rows[table])
    conn.execute("CREATE SCHEMA analytics")
    for name, sql in VIEWS.items():
        conn.execute(f"CREATE VIEW {name} AS {sql}")
    conn.close()
    return counts


# ---------------------------------------------------------------------------
# Query history. Snowflake dialect, as analysts actually wrote it.

_TEMPLATES = [
    # --- active policies ---
    ("UNDERWRITING_ANALYST", ["uw_jlee", "uw_mpatel", "uw_okafor"], 340, """
SELECT p.lob_code, COUNT(DISTINCT p.policy_id) AS active_policies
FROM policies p
WHERE p.effective_date <= CURRENT_DATE()
  AND p.expiration_date > CURRENT_DATE()
  AND (p.cancellation_date IS NULL OR p.cancellation_date > CURRENT_DATE())
  AND p.status <> 'VOID'
  AND p.lob_code = '{lob}'
GROUP BY 1"""),
    ("CLAIMS_ANALYST", ["cl_rivera", "cl_chen"], 210, """
SELECT COUNT(*) AS policies_in_force
FROM policies
WHERE status = 'ACTIVE' AND lob_code = '{lob}'"""),
    ("FINANCE_REPORTING", ["fin_gold"], 45, """
SELECT lob_code, COUNT(policy_id) AS pif
FROM policies
WHERE effective_date <= CURRENT_DATE
  AND expiration_date > CURRENT_DATE
  AND (cancellation_date IS NULL OR cancellation_date > CURRENT_DATE)
  AND lob_code IN ('{lob}')
GROUP BY lob_code"""),
    # --- written premium ---
    ("FINANCE_REPORTING", ["fin_gold", "fin_novak"], 120, """
SELECT p.lob_code, DATE_TRUNC('month', pt.accounting_date) AS acct_month,
       SUM(pt.written_premium) AS written_premium
FROM premium_transactions pt
JOIN policies p ON p.policy_id = pt.policy_id
WHERE pt.accounting_date >= '{start}' AND pt.accounting_date < '{end}'
  AND p.lob_code = '{lob}'
GROUP BY 1, 2
ORDER BY 2"""),
    ("ACTUARIAL", ["act_singh"], 60, """
SELECT SUM(IFF(pt.is_void, 0, pt.written_premium)) AS gwp
FROM premium_transactions AS pt
INNER JOIN policies AS pol ON pt.policy_id = pol.policy_id
WHERE pol.lob_code = '{lob}'
  AND pt.accounting_date BETWEEN '{start}' AND '{last}'"""),
    # --- earned premium (agrees) ---
    ("ACTUARIAL", ["act_singh", "act_moreau"], 55, """
SELECT SUM(ep.earned_premium) AS earned_premium
FROM earned_premium ep
JOIN policies p ON p.policy_id = ep.policy_id
WHERE ep.accounting_month = '{start}' AND p.lob_code = '{lob}'"""),
    # --- incurred loss ---
    ("CLAIMS_ANALYST", ["cl_rivera", "cl_chen", "cl_adebayo"], 150, """
SELECT SUM(ct.amount) AS incurred_loss
FROM claim_transactions ct
JOIN claims c ON c.claim_id = ct.claim_id
JOIN policies p ON p.policy_id = c.policy_id
WHERE ct.txn_type = 'PAID_LOSS'
  AND NOT ct.is_void
  AND ct.txn_date >= '{start}' AND ct.txn_date < '{end}'
  AND p.lob_code = '{lob}'"""),
    ("ACTUARIAL", ["act_moreau"], 80, """
SELECT SUM(ct.amount) AS incurred_loss
FROM claim_transactions ct
JOIN claims c ON c.claim_id = ct.claim_id
JOIN policies p ON p.policy_id = c.policy_id
WHERE ct.txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE', 'PAID_ALAE')
  AND NOT ct.is_void
  AND ct.txn_date >= '{start}' AND ct.txn_date < '{end}'
  AND p.lob_code = '{lob}'"""),
    # --- paid loss (single) ---
    ("CLAIMS_ANALYST", ["cl_chen"], 40, """
SELECT SUM(ct.amount) AS paid_loss
FROM claim_transactions ct
JOIN claims c ON c.claim_id = ct.claim_id
JOIN policies p ON p.policy_id = c.policy_id
WHERE ct.txn_type = 'PAID_LOSS' AND ct.is_void = FALSE
  AND ct.txn_date >= '{start}' AND ct.txn_date < '{end}' AND p.lob_code = '{lob}'"""),
    # --- loss ratio ---
    ("FINANCE_REPORTING", ["fin_novak"], 90, """
WITH loss AS (
  SELECT p.lob_code, SUM(ct.amount - ct.ceded_amount) AS net_incurred
  FROM claim_transactions ct
  JOIN claims c ON c.claim_id = ct.claim_id
  JOIN policies p ON p.policy_id = c.policy_id
  WHERE ct.txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') AND ct.is_void = FALSE
    AND ct.txn_date >= '{start}' AND ct.txn_date < '{end}'
    AND p.lob_code = '{lob}'
  GROUP BY 1
), prem AS (
  SELECT p.lob_code, SUM(ep.earned_premium) AS earned
  FROM earned_premium ep
  JOIN policies p ON p.policy_id = ep.policy_id
  WHERE ep.accounting_month = '{start}' AND p.lob_code = '{lob}'
  GROUP BY 1
)
SELECT loss.lob_code, loss.net_incurred / prem.earned AS loss_ratio
FROM loss JOIN prem ON prem.lob_code = loss.lob_code"""),
    ("UNDERWRITING_ANALYST", ["uw_jlee"], 70, """
SELECT p.lob_code,
       SUM(CASE WHEN ct.txn_type IN ('PAID_LOSS', 'RESERVE_CHANGE') THEN ct.amount ELSE 0 END)
       / NULLIF((
           SELECT SUM(pt.written_premium)
           FROM premium_transactions pt
           JOIN policies p2 ON p2.policy_id = pt.policy_id
           WHERE NOT pt.is_void AND p2.lob_code = '{lob}'
             AND pt.accounting_date >= '{start}' AND pt.accounting_date < '{end}'
       ), 0) AS lr
FROM claim_transactions ct
JOIN claims c ON c.claim_id = ct.claim_id
JOIN policies p ON p.policy_id = c.policy_id
WHERE NOT ct.is_void
  AND ct.txn_date >= '{start}' AND ct.txn_date < '{end}'
  AND p.lob_code = '{lob}'
GROUP BY 1"""),
    # --- noise: aggregates the ontology does not know ---
    ("CLAIMS_ANALYST", ["cl_adebayo"], 35, """
SELECT p.state, COUNT(*) AS claim_count, AVG(ct.amount) AS avg_severity
FROM claims c
JOIN claim_transactions ct ON ct.claim_id = c.claim_id
JOIN policies p ON p.policy_id = c.policy_id
WHERE ct.txn_type = 'PAID_LOSS' AND c.report_date >= '{start}'
GROUP BY 1"""),
    ("UNDERWRITING_ANALYST", ["uw_okafor"], 25, """
SELECT lob_code, state, COUNT(*) AS n FROM policies GROUP BY 1, 2 ORDER BY 3 DESC"""),
]

_MONTHS = [(date(2026, m, 1), date(2026, m + 1, 1)) for m in range(5, 11)]
_LOB_WEIGHTS = [("CA", 4), ("GL", 2), ("WC", 2), ("HO", 3)]


def generate_history(seed: int = SEED) -> list[dict[str, str]]:
    rng = random.Random(seed + 1)
    lobs = [l for l, w in _LOB_WEIGHTS for _ in range(w)]
    out = []
    t0 = datetime(2026, 9, 1, 8, 0, 0)
    n = 0
    for role, users, runs, tmpl in _TEMPLATES:
        for _ in range(runs):
            n += 1
            start, end = rng.choice(_MONTHS)
            text = tmpl.strip().format(
                lob=rng.choice(lobs), start=start, end=end, last=end - timedelta(days=1)
            )
            out.append({
                "QUERY_ID": f"01b{n:09x}-0000-a1b2-0000-{n:012d}",
                "QUERY_TEXT": text,
                "USER_NAME": rng.choice(users).upper(),
                "ROLE_NAME": role,
                "START_TIME": (t0 + timedelta(minutes=rng.randint(0, 60 * 24 * 60))).isoformat(),
            })
    out.sort(key=lambda r: r["START_TIME"])
    return out


def write_history(path: str | Path, seed: int = SEED) -> int:
    recs = generate_history(seed)
    Path(path).write_text("".join(json.dumps(r) + "\n" for r in recs))
    return len(recs)
