# SentinelAI 🛡️
### Enterprise AI Usage Security & Risk Monitoring

SentinelAI provides enterprise security and SOC teams with real-time visibility, anomaly detection, and risk scoring for generative AI tool usage (ChatGPT, Claude, Gemini, Copilot). Powered by **Exasol** for high-performance data warehousing and **Google Gemini** as an automated AI Security Analyst, SentinelAI flags data leaks, policy violations, and risky behavioural patterns before they become compliance liabilities.

---

## 📌 Problem & Overview

As organisations adopt Generative AI, employees interact with AI tools daily. This introduces critical security and compliance challenges:
* Accidental transmission of **PII** (Personally Identifiable Information).
* Exposure of **internal confidential intellectual property** and trade secrets.
* AI acceptable-use **policy violations**.

SentinelAI ingests enterprise AI usage logs into **Exasol**, evaluates individual event severity and cumulative behavioural anomalies via a deterministic risk engine, and uses **Gemini** to provide human-readable security explanations and actionable mitigation steps.

---

## 🏗️ Architecture & Data Flow
[ AI Usage Logs / Telemetry ]
│
▼
[ Exasol Warehouse ]
│ (High-Performance SQL Queries)
▼
[ SentinelAI Risk Engine ]
├── Event Risk: MAX(Event Score)
└-- Behavioural Risk: Weighted Anomaly Pattern
│
├──────────────────────────────┐
▼                              ▼
[ Streamlit SOC Dashboard ]      [ Gemini AI Analyst ]
- Org Analytics & Metrics        - Contextual Assessment
- Department Risk Breakdown      - Evidence Breakdown
- Employee Risk Profiles         - Recommended Actions

  ---

## ⚙️ Deterministic Risk Engine Formula

SentinelAI avoids black-box scoring by utilising an explainable, deterministic mathematical model:

1. **Behavior Risk ($0\text{--}100$):**
   $$\text{Behavior Risk} = \min(100, \, \text{Events} \times 1.0 + \text{Violations} \times 5.0 + \text{Confidential} \times 7.0 + \text{PII} \times 5.0 + \text{Avg Risk} \times 0.5)$$

2. **Event Risk ($0\text{--}100$):**
   $$\text{Event Risk} = \max(\text{RISK\_SCORE})$$

3. **Overall Risk:**
   $$\text{Overall Risk} = (0.40 \times \text{Event Risk}) + (0.60 \times \text{Behavior Risk})$$

| Overall Risk Score | Classification | Action Level |
| :--- | :--- | :--- |
| **80 – 100** | `CRITICAL` | Immediate intervention & tool access review |
| **60 – 79** | `HIGH` | Targeted policy retraining & enhanced logging |
| **30 – 59** | `MODERATE` | Standard monitoring |
| **0 – 29** | `LOW` | Normal operational baseline |

---

## 🚀 Key Features

* **Enterprise Security Overview:** High-level metrics tracking total events, policy violation rates, high-risk data exposures, and department breakdowns.
* **Employee Behaviour Profiling:** Granular risk scoring distinguishing between one-off high-risk prompts and persistent behavioural violations.
* **Gemini AI Security Analyst:*Synthesiseses structured event telemetry into clear enterprise risk assessments (`RISK LEVEL`, `WHY IT MATTERS`, `RECOMMENDED ACTION`).
* **High-Risk Event Log:** Real-time log inspector filtering individual critical AI interactions.
* **Hybrid Data Architecture:** Connects live to Exasol warehouses with automated graceful fallback to local data for offline demos.

---

## 🛠️ Tech Stack

* **Database & Warehouse:** Exasol, `pyexasol`
* **Data Processing & Analytics:** Python, `pandas`
* **Frontend & SOC UI:** Streamlit
* **AI Security Analyst:** Google Gemini (`gemini-1.5-flash` / `gemini-3.6-flash`) via OpenAI-compatible SDK
* **Environment & Config:** `python-dotenv`

---

## 📂 Project Structure

```text
sentinalai/
│
├── dashboard.py           # Streamlit SOC frontend application
├── sentinel_engine.py     # Master deterministic employee risk engine
├── analytics.py           # Organisation-level risk and department analytics
├── anamoly_detection.py   # Anomaly detection & behavior pattern filters
├── risk_detection.py      # High-risk individual event detector
├── ai_analyst.py          # Gemini AI security assessment engine
├── setup_database.py      # Exasol schema and table initialisation
├── load_data.py           # Batch data ingestion pipeline into Exasol
├── generate_data.py       # Synthetic enterprise AI telemetry generator
├── check_database.py      # Database verification script
├── ai_usage_data.csv      # Security event dataset (10,000 events)
├── requirements.txt       # Project dependencies
└── README.md              # Project documentation
