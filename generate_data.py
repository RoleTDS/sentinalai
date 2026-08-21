import random
from datetime import datetime, timedelta

random.seed(42)

departments = ["Finance", "HR", "Sales", "Marketing", "Engineering", "Legal"]
ai_tools = ["ChatGPT", "Gemini", "Claude", "Copilot"]
data_types = ["Public", "Internal", "PII", "Confidential"]

# Create a pool of employees
employees = [f"E{i:03d}" for i in range(100, 800)]

# A few employees will deliberately have suspicious behavior
high_risk_employees = {
    "E201", "E315", "E427", "E518", "E642"
}

rows = []

start_date = datetime.now() - timedelta(days=30)

for i in range(1, 10001):

    # 75% normal activity, 25% concentrated among employees
    if random.random() < 0.25:
        employee = random.choice(list(high_risk_employees))
    else:
        employee = random.choice(employees)

    department = random.choice(departments)
    ai_tool = random.choice(ai_tools)

    # High-risk employees are much more likely to use sensitive data
    if employee in high_risk_employees:
        data_type = random.choices(
            data_types,
            weights=[10, 15, 30, 45]
        )[0]
    else:
        data_type = random.choices(
            data_types,
            weights=[50, 35, 10, 5]
        )[0]

    contains_pii = data_type == "PII"
    confidential_data = data_type == "Confidential"

    # Policy violation probability
    if employee in high_risk_employees:
        violation_probability = {
            "Public": 0.05,
            "Internal": 0.30,
            "PII": 0.75,
            "Confidential": 0.90
        }[data_type]
    else:
        violation_probability = {
            "Public": 0.01,
            "Internal": 0.08,
            "PII": 0.35,
            "Confidential": 0.60
        }[data_type]

    policy_violation = random.random() < violation_probability

    # Generate risk score
    risk_score = random.randint(5, 25)

    if contains_pii:
        risk_score += random.randint(25, 40)

    if confidential_data:
        risk_score += random.randint(35, 50)

    if policy_violation:
        risk_score += random.randint(10, 25)

    # Extra risk for known suspicious employees
    if employee in high_risk_employees:
        risk_score += random.randint(5, 20)

    risk_score = min(risk_score, 100)

    # Mostly normal timestamps, with some after-hours activity
    timestamp = start_date + timedelta(
        seconds=random.randint(0, 30 * 24 * 60 * 60)
    )

    rows.append((
        i,
        timestamp,
        employee,
        department,
        ai_tool,
        data_type,
        contains_pii,
        confidential_data,
        policy_violation,
        risk_score
    ))

# Save CSV
with open("ai_usage_data.csv", "w", encoding="utf-8") as file:

    file.write(
        "EVENT_ID,EVENT_TIMESTAMP,EMPLOYEE_ID,DEPARTMENT,AI_TOOL,"
        "DATA_TYPE,CONTAINS_PII,CONFIDENTIAL_DATA,POLICY_VIOLATION,RISK_SCORE\n"
    )

    for row in rows:
        file.write(",".join([
            str(row[0]),
            row[1].strftime("%Y-%m-%d %H:%M:%S"),
            row[2],
            row[3],
            row[4],
            row[5],
            str(row[6]),
            str(row[7]),
            str(row[8]),
            str(row[9])
        ]) + "\n")

print(f"Generated {len(rows)} records.")
print("High-risk employees:", ", ".join(sorted(high_risk_employees)))
print("Saved to ai_usage_data.csv")