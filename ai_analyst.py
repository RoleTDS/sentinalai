import os
import ssl
import pyexasol
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()

# -----------------------------
# Exasol connection
# -----------------------------

connection = pyexasol.connect(
    dsn=os.getenv("EXASOL_DSN"),
    user=os.getenv("EXASOL_USER"),
    password=os.getenv("EXASOL_PASSWORD"),
    encryption=True,
    websocket_sslopt={"cert_reqs": ssl.CERT_NONE}
)

# -----------------------------
# OpenAI connection
# -----------------------------

client = OpenAI(
    api_key=os.getenv("GEMINI_API_KEY"),
    base_url="https://generativelanguage.googleapis.com/v1beta/openai/"
)

# -----------------------------
# Get highest-risk employee
# -----------------------------

query = """
SELECT
    EMPLOYEE_ID,
    MAX(DEPARTMENT) AS DEPARTMENT,
    COUNT(*) AS TOTAL_EVENTS,
    SUM(CASE WHEN POLICY_VIOLATION THEN 1 ELSE 0 END) AS VIOLATIONS,
    SUM(CASE WHEN CONFIDENTIAL_DATA THEN 1 ELSE 0 END) AS CONFIDENTIAL_EVENTS,
    SUM(CASE WHEN CONTAINS_PII THEN 1 ELSE 0 END) AS PII_EVENTS,
    ROUND(AVG(RISK_SCORE), 2) AS AVG_EVENT_RISK,
    MAX(RISK_SCORE) AS MAX_EVENT_RISK
FROM SENTINELAI.AI_USAGE
GROUP BY EMPLOYEE_ID
ORDER BY MAX(RISK_SCORE) DESC
LIMIT 1
"""

row = connection.execute(query).fetchone()

connection.close()

(
    employee,
    department,
    events,
    violations,
    confidential,
    pii,
    avg_risk,
    max_risk
) = row

# -----------------------------
# Send structured evidence to AI
# -----------------------------

prompt = f"""
You are SentinelAI, an enterprise AI-security analyst.

Analyze the following employee AI-usage activity.

Employee: {employee}
Department: {department}
Total AI events: {events}
Policy violations: {violations}
Confidential-data events: {confidential}
PII events: {pii}
Average event risk: {avg_risk}
Maximum event risk: {max_risk}

Provide a concise security assessment with exactly these sections:

RISK LEVEL:
WHY IT MATTERS:
RECOMMENDED ACTION:

The recommended action must be appropriate for a security analyst.
Do not automatically recommend terminating or suspending an employee.
Prefer investigation, review, monitoring, access restriction, or policy
retraining when appropriate.

Do not invent facts that are not present in the data.

"""

response = client.chat.completions.create(
    model="gemini-3.6-flash",
    messages=[
        {
            "role": "user",
            "content": prompt
        }
    ]
)

print("\n" + "=" * 60)
print("SENTINELAI — AI SECURITY ANALYST")
print("=" * 60)
print(f"\nEmployee: {employee}")
print(f"Department: {department}")
print(f"Risk Score: {max_risk}/100\n")
print(response.choices[0].message.content)