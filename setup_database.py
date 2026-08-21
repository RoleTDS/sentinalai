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
    websocket_sslopt={
        "cert_reqs": ssl.CERT_NONE
    }
)

print("Connected to Exasol!")

connection.execute("""
    CREATE SCHEMA IF NOT EXISTS SENTINELAI
""")

connection.execute("""
    CREATE TABLE IF NOT EXISTS SENTINELAI.AI_USAGE (
        EVENT_ID DECIMAL(10,0),
        EVENT_TIMESTAMP TIMESTAMP,
        EMPLOYEE_ID VARCHAR(20),
        DEPARTMENT VARCHAR(50),
        AI_TOOL VARCHAR(50),
        DATA_TYPE VARCHAR(50),
        CONTAINS_PII BOOLEAN,
        CONFIDENTIAL_DATA BOOLEAN,
        POLICY_VIOLATION BOOLEAN,
        RISK_SCORE DECIMAL(5,2)
    )
""")

print("SentinelAI database table created!")

connection.close()