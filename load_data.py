import os
import ssl
import csv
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

print("Connected to Exasol!")

connection.execute("TRUNCATE TABLE SENTINELAI.AI_USAGE")

with open("ai_usage_data.csv", "r", encoding="utf-8") as file:
    reader = csv.reader(file)
    next(reader)

    rows = list(reader)

batch_size = 500

for start in range(0, len(rows), batch_size):
    batch = rows[start:start + batch_size]

    values = []

    for row in batch:
        event_id = int(row[0])
        timestamp = row[1]
        employee = row[2]
        department = row[3]
        ai_tool = row[4]
        data_type = row[5]
        pii = row[6].upper()
        confidential = row[7].upper()
        violation = row[8].upper()
        risk = float(row[9])

        values.append(
            f"({event_id}, "
            f"'{timestamp}', "
            f"'{employee}', "
            f"'{department}', "
            f"'{ai_tool}', "
            f"'{data_type}', "
            f"{pii}, "
            f"{confidential}, "
            f"{violation}, "
            f"{risk})"
        )

    query = """
        INSERT INTO SENTINELAI.AI_USAGE
        VALUES
    """ + ",\n".join(values)

    connection.execute(query)

    print(f"Loaded {min(start + batch_size, len(rows))} / {len(rows)}")

connection.close()

print("Finished loading data!")