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

result = connection.execute("""
    SELECT TABLE_SCHEMA, TABLE_NAME
    FROM EXA_ALL_TABLES
    WHERE TABLE_SCHEMA = 'SENTINELAI'
""").fetchall()

print("Tables found:")
for table in result:
    print(table)

connection.close()