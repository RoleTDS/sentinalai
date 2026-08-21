import os
import ssl
import pyexasol
from dotenv import load_dotenv

load_dotenv()

connection = pyexasol.connect(
    dsn=os.getenv("EXASOL_DSN"),
    user=os.getenv("EXASOL_USER"),
    password=os.getenv("EXASOL_PASSWORD"),
    encryption=True,
    websocket_sslopt={"cert_reqs": ssl.CERT_NONE}
)

print("Connected to Exasol!\n")

query = """
SELECT
    EMPLOYEE_ID,
    MAX(DEPARTMENT) AS DEPARTMENT,

    COUNT(*) AS TOTAL_EVENTS,

    SUM(
        CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END
    ) AS VIOLATIONS,

    SUM(
        CASE WHEN CONFIDENTIAL_DATA THEN 1 ELSE 0 END
    ) AS CONFIDENTIAL_EVENTS,

    SUM(
        CASE WHEN CONTAINS_PII THEN 1 ELSE 0 END
    ) AS PII_EVENTS,

    ROUND(AVG(RISK_SCORE), 2) AS AVG_EVENT_RISK,

    MAX(RISK_SCORE) AS MAX_EVENT_RISK

FROM SENTINELAI.AI_USAGE

GROUP BY EMPLOYEE_ID
"""

rows = connection.execute(query).fetchall()

print(f"Analyzing {len(rows)} employees...\n")

results = []

for row in rows:

    (
        employee,
        department,
        events,
        violations,
        confidential,
        pii,
        avg_event_risk,
        max_event_risk
    ) = row

    # -----------------------------
    # BEHAVIOR RISK
    # -----------------------------

    behavior_risk = (
        events * 1.0
        + violations * 5.0
        + confidential * 7.0
        + pii * 5.0
        + float(avg_event_risk) * 0.5
    )

    # Keep score between 0 and 100
    behavior_risk = min(behavior_risk, 100)

    # -----------------------------
    # EVENT RISK
    # -----------------------------

    event_risk = float(max_event_risk)

    # -----------------------------
    # OVERALL RISK
    # -----------------------------

    overall_risk = (
        event_risk * 0.4
        + behavior_risk * 0.6
    )

    overall_risk = round(overall_risk, 2)

    # -----------------------------
    # RISK LEVEL
    # -----------------------------

    if overall_risk >= 80:
        risk_level = "CRITICAL"
    elif overall_risk >= 60:
        risk_level = "HIGH"
    elif overall_risk >= 30:
        risk_level = "MODERATE"
    else:
        risk_level = "LOW"

    results.append({
        "employee": employee,
        "department": department,
        "events": events,
        "violations": violations,
        "confidential": confidential,
        "pii": pii,
        "event_risk": event_risk,
        "behavior_risk": round(behavior_risk, 2),
        "overall_risk": overall_risk,
        "risk_level": risk_level
    })


# Sort highest risk first
results.sort(
    key=lambda x: x["overall_risk"],
    reverse=True
)


# -----------------------------
# DISPLAY TOP 20
# -----------------------------

print("=" * 70)
print("SENTINELAI RISK ASSESSMENT")
print("=" * 70)

for result in results[:20]:

    print("\n" + "-" * 70)

    print(
        f"{result['employee']} | "
        f"{result['department']} | "
        f"{result['risk_level']}"
    )

    print(
        f"Overall Risk:      {result['overall_risk']}/100"
    )

    print(
        f"Event Risk:        {result['event_risk']}/100"
    )

    print(
        f"Behavior Risk:     {result['behavior_risk']}/100"
    )

    print(
        f"AI Events:         {result['events']}"
    )

    print(
        f"Policy Violations: {result['violations']}"
    )

    print(
        f"Confidential:      {result['confidential']}"
    )

    print(
        f"PII Events:        {result['pii']}"
    )


connection.close()

print("\nAnalysis complete.")