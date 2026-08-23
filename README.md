# SentinelAI 🛡️
### Enterprise AI Usage Security & Risk Monitoring

**Live Application:** [https://sentinalai-demo.streamlit.app/](https://sentinalai-demo.streamlit.app/)
**Demo Video:** [Link to your YouTube/Drive video here]

SentinelAI provides enterprise security and SOC teams with real-time visibility, anomaly detection, and risk scoring for generative AI tool usage (ChatGPT, Claude, Gemini, Copilot). Powered by **Exasol** for high-performance data warehousing and **Google Gemini** as an automated AI Security Analyst, SentinelAI flags data leaks, policy violations, and risky behavioural patterns before they become compliance liabilities.

Here is the demo video: https://youtu.be/mizQFCxzDhc

---

## 📌 Problem & Overview

As organisations adopt Generative AI, employees interact with AI tools daily. This introduces critical security and compliance challenges:
* Accidental transmission of **PII** (Personally Identifiable Information).
* Exposure of **internal confidential intellectual property** and trade secrets.
* AI acceptable-use **policy violations**.

SentinelAI ingests enterprise AI usage logs into **Exasol**, evaluates individual event severity and cumulative behavioural anomalies via a deterministic risk engine, and uses **Gemini** to provide human-readable security explanations and actionable mitigation steps.

---

## 🏗️ Architecture & Data Flow

```text
[ AI Usage Logs / Telemetry ]
       │
       ▼
[ Exasol Warehouse ]
       │ (High-Performance SQL Queries)
       ▼
[ SentinelAI Risk Engine ]
├── Event Risk: MAX(Event Score)
└── Behavioural Risk: Weighted Anomaly Pattern
       │
       ├──────────────────────────────┐
       ▼                              ▼
[ Streamlit SOC Dashboard ]      [ Gemini AI Analyst ]
- Org Analytics & Metrics        - Contextual Assessment
- Department Risk Breakdown      - Evidence Breakdown
- Employee Risk Profiles         - Recommended Actions
```

---

## ⚙️ Deterministic Risk Engine Formula

SentinelAI avoids black-box scoring by utilising an explainable, deterministic mathematical model:

1. **Behavior Risk (0-100):**
   `Behavior Risk = MIN(100, Events * 1.0 + Violations * 5.0 + Confidential * 7.0 + PII * 5.0 + Avg Risk * 0.5)`

2. **Event Risk (0-100):**
   `Event Risk = MAX(RISK_SCORE)`

3. **Overall Risk:**
   `Overall Risk = (0.40 * Event Risk) + (0.60 * Behavior Risk)`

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
* **Gemini AI Security Analyst:** Synthesises structured event telemetry into clear enterprise risk assessments (`RISK LEVEL`, `WHY IT MATTERS`, `RECOMMENDED ACTION`).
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
```

---

## 🚦 Deployment & Run Guide

### Option 1: Live Cloud Demo (Recommended)
SentinelAI is actively deployed and hosted on Streamlit Community Cloud.
**Live URL:** [https://sentinalai-demo.streamlit.app/](https://sentinalai-demo.streamlit.app/)

### Option 2: Local Deployment
To run the SentinelAI dashboard locally on your own machine:

1. **Clone the repository:**
   ```bash
   git clone https://github.com/RoleTDS/sentinalai.git
   cd sentinalai
   ```
2. **Install the required Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Configure Environment Variables:**
   Create a `.env` file in the root directory and add your credentials:
   ```ini
   EXASOL_DSN=localhost:8563
   EXASOL_USER=sys
   EXASOL_PASSWORD=your_password
   GEMINI_API_KEY=your_gemini_api_key
   ```
4. **Database Setup & Ingestion (Optional for local Exasol testing):**
   ```bash
   python setup_database.py
   python load_data.py
   ```
5. **Launch the Dashboard:**
   ```bash
   streamlit run dashboard.py
   ```
