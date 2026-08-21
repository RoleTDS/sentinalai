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
    EVENT_ID,
    EVENT_TIMESTAMP,
    EMPLOYEE_ID,
    DEPARTMENT,
    AI_TOOL,
    DATA_TYPE,
    CONTAINS_PII,
    CONFIDENTIAL_DATA,
    POLICY_VIOLATION,
    RISK_SCORE
FROM SENTINELAI.AI_USAGE
WHERE RISK_SCORE >= 70
ORDER BY RISK_SCORE DESC
LIMIT 20
"""

rows = connection.execute(query).fetchall()

print(f"Found {len(rows)} high-risk events.\n")

for row in rows:
    (
        event_id,
        timestamp,
        employee,
        department,
        ai_tool,
        data_type,
        contains_pii,
        confidential,
        violation,
        risk
    ) = row

    print("=" * 60)
    print(f"Event:       {event_id}")
    print(f"Employee:    {employee}")
    print(f"Department:  {department}")
    print(f"AI Tool:     {ai_tool}")
    print(f"Data Type:   {data_type}")
    print(f"PII:         {contains_pii}")
    print(f"Confidential:{confidential}")
    print(f"Violation:   {violation}")
    print(f"Risk Score:  {risk}")

connection.close()