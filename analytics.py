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

print("\n=== OVERALL RISK ===")

result = connection.execute("""
    SELECT
        COUNT(*) AS TOTAL_EVENTS,
        SUM(CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END) AS VIOLATIONS,
        ROUND(AVG(RISK_SCORE), 2) AS AVG_RISK,
        MAX(RISK_SCORE) AS MAX_RISK
    FROM SENTINELAI.AI_USAGE
""").fetchall()

print(result)


print("\n=== RISK BY DEPARTMENT ===")

result = connection.execute("""
    SELECT
        DEPARTMENT,
        COUNT(*) AS EVENTS,
        SUM(CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END) AS VIOLATIONS,
        ROUND(AVG(RISK_SCORE), 2) AS AVG_RISK
    FROM SENTINELAI.AI_USAGE
    GROUP BY DEPARTMENT
    ORDER BY AVG_RISK DESC
""").fetchall()

for row in result:
    print(row)


print("\n=== MOST RISKY DATA TYPES ===")

result = connection.execute("""
    SELECT
        DATA_TYPE,
        COUNT(*) AS EVENTS,
        ROUND(AVG(RISK_SCORE), 2) AS AVG_RISK,
        SUM(CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END) AS VIOLATIONS
    FROM SENTINELAI.AI_USAGE
    GROUP BY DATA_TYPE
    ORDER BY AVG_RISK DESC
""").fetchall()

for row in result:
    print(row)


print("\n=== TOP 10 HIGH-RISK EVENTS ===")

result = connection.execute("""
    SELECT
        EVENT_ID,
        EMPLOYEE_ID,
        DEPARTMENT,
        AI_TOOL,
        DATA_TYPE,
        RISK_SCORE
    FROM SENTINELAI.AI_USAGE
    ORDER BY RISK_SCORE DESC
    LIMIT 10
""").fetchall()

for row in result:
    print(row)

connection.close()