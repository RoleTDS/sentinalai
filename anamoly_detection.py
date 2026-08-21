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

query = """
SELECT
    EMPLOYEE_ID,
    MAX(DEPARTMENT) AS DEPARTMENT,
    COUNT(*) AS TOTAL_EVENTS,
    SUM(CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END) AS VIOLATIONS,
    SUM(CASE WHEN CONFIDENTIAL_DATA THEN 1 ELSE 0 END) AS CONFIDENTIAL_EVENTS,
    SUM(CASE WHEN CONTAINS_PII THEN 1 ELSE 0 END) AS PII_EVENTS,
    ROUND(AVG(RISK_SCORE), 2) AS AVG_RISK,
    MAX(RISK_SCORE) AS MAX_RISK,

    (
        COUNT(*) * 1.0
        + SUM(CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END) * 5.0
        + SUM(CASE WHEN CONFIDENTIAL_DATA THEN 1 ELSE 0 END) * 7.0
        + SUM(CASE WHEN CONTAINS_PII THEN 1 ELSE 0 END) * 5.0
        + AVG(RISK_SCORE) * 0.5
    ) AS BEHAVIOR_RISK

FROM SENTINELAI.AI_USAGE

GROUP BY EMPLOYEE_ID

HAVING
    COUNT(*) >= 3
    AND (
        SUM(CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END) >= 2
        OR AVG(RISK_SCORE) >= 50
    )

ORDER BY BEHAVIOR_RISK DESC

LIMIT 20
"""

rows = connection.execute(query).fetchall()

print(f"Found {len(rows)} suspicious employees.\n")

for row in rows:
    (
        employee,
        department,
        events,
        violations,
        confidential,
        pii,
        avg_risk,
        max_risk,
        behavior_risk
    ) = row

    print("=" * 65)
    print(f"Employee:           {employee}")
    print(f"Department:         {department}")
    print(f"AI Events:          {events}")
    print(f"Policy Violations:  {violations}")
    print(f"Confidential Uses:  {confidential}")
    print(f"PII Uses:           {pii}")
    print(f"Average Risk:       {avg_risk}")
    print(f"Maximum Risk:       {max_risk}")
    print(f"Behavior Risk:      {round(float(behavior_risk), 2)}")

connection.close()