import os
import ssl
import pyexasol
import pandas as pd
import streamlit as st
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()

st.set_page_config(
    page_title="SentinelAI | AI Security",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================================
# STYLING
# ============================================================

st.markdown("""
<style>
.stApp {
    background: #0b0f14;
    color: #e8edf3;
}

.block-container {
    max-width: 1500px;
    padding-top: 2rem;
    padding-bottom: 4rem;
}

section[data-testid="stSidebar"] {
    background: #0d1219;
    border-right: 1px solid #202833;
}

#MainMenu, footer {
    visibility: hidden;
}

.brand {
    display: flex;
    align-items: center;
    gap: 12px;
}

.brand-mark {
    width: 38px;
    height: 38px;
    border-radius: 8px;
    background: #1d72f3;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 20px;
}

.brand-name {
    font-size: 25px;
    font-weight: 650;
}

.brand-subtitle {
    color: #84909e;
    font-size: 13px;
    margin-left: 50px;
    margin-top: -4px;
}

.status {
    display: flex;
    align-items: center;
    gap: 7px;
    color: #8f9baa;
    font-size: 12px;
    margin-top: 8px;
}

.status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #27c281;
}

.section-title {
    font-size: 18px;
    font-weight: 600;
    margin-top: 25px;
    margin-bottom: 4px;
}

.section-description {
    color: #7f8a98;
    font-size: 13px;
    margin-bottom: 16px;
}

.metric-card {
    background: #111720;
    border: 1px solid #202a36;
    border-radius: 8px;
    padding: 17px 18px;
    min-height: 105px;
}

.metric-label {
    color: #8793a1;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: .5px;
}

.metric-value {
    font-size: 28px;
    font-weight: 650;
    margin-top: 8px;
}

.metric-note {
    color: #6f7b89;
    font-size: 11px;
    margin-top: 4px;
}

.analyst-box {
    background: #101720;
    border: 1px solid #263342;
    border-radius: 8px;
    padding: 22px;
    margin-top: 12px;
}

.risk-critical {
    color: #ff5c5c;
    font-weight: 700;
}

.risk-high {
    color: #ff9f43;
    font-weight: 700;
}

.risk-medium {
    color: #f2c94c;
    font-weight: 700;
}

.risk-low {
    color: #27c281;
    font-weight: 700;
}

.investigation {
    background: #101720;
    border: 1px solid #263342;
    border-radius: 10px;
    padding: 24px;
    margin-top: 20px;
}

.evidence {
    background: #0d131b;
    border: 1px solid #202a36;
    border-radius: 8px;
    padding: 16px;
    margin-top: 10px;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# DATA SOURCE
# ============================================================

@st.cache_resource
def get_exasol():
    try:
        conn = pyexasol.connect(
            dsn=os.getenv("EXASOL_DSN"),
            user=os.getenv("EXASOL_USER"),
            password=os.getenv("EXASOL_PASSWORD"),
            encryption=True,
            websocket_sslopt={"cert_reqs": ssl.CERT_NONE}
        )
        return conn
    except Exception:
        return None


@st.cache_data
def load_csv():

    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "ai_usage_data.csv"
    )

    return pd.read_csv(path)


exasol = get_exasol()

if exasol:
    DATA_MODE = "EXASOL"
else:
    DATA_MODE = "CSV"

    try:
        data = load_csv()
    except Exception as e:
        st.error(f"Unable to load security dataset: {e}")
        st.stop()


# ============================================================
# DATA HELPERS
# ============================================================

def query(sql):
    return exasol.execute(sql).fetchall()


def get_all_data():

    if DATA_MODE == "CSV":
        return data.copy()

    rows = query("""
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
    """)

    return pd.DataFrame(
        rows,
        columns=[
            "EVENT_ID",
            "EVENT_TIMESTAMP",
            "EMPLOYEE_ID",
            "DEPARTMENT",
            "AI_TOOL",
            "DATA_TYPE",
            "CONTAINS_PII",
            "CONFIDENTIAL_DATA",
            "POLICY_VIOLATION",
            "RISK_SCORE"
        ]
    )


df = get_all_data()


# ============================================================
# NORMALIZE DATA TYPES
# ============================================================

df["RISK_SCORE"] = pd.to_numeric(
    df["RISK_SCORE"],
    errors="coerce"
)

df["EVENT_ID"] = pd.to_numeric(
    df["EVENT_ID"],
    errors="coerce"
)

for col in [
    "CONTAINS_PII",
    "CONFIDENTIAL_DATA",
    "POLICY_VIOLATION"
]:

    if df[col].dtype != bool:

        df[col] = (
            df[col]
            .astype(str)
            .str.lower()
            .map({
                "true": True,
                "false": False,
                "1": True,
                "0": False
            })
            .fillna(False)
        )

df = df.dropna(subset=["RISK_SCORE"])


# ============================================================
# RISK ENGINE
# ============================================================

def calculate_behavior_risk(group):

    total_events = len(group)

    violations = int(
        group["POLICY_VIOLATION"].sum()
    )

    confidential = int(
        group["CONFIDENTIAL_DATA"].sum()
    )

    pii = int(
        group["CONTAINS_PII"].sum()
    )

    avg_risk = float(
        group["RISK_SCORE"].mean()
    )

    # EXACT FORMULA FROM anamoly_detection.py
    raw_behavior = (
        total_events * 1.0
        + violations * 5.0
        + confidential * 7.0
        + pii * 5.0
        + avg_risk * 0.5
    )

    # Normalize to the dashboard's 0-100 scale.
    # The anomaly score itself is retained as raw_behavior.
    behavior_risk = min(
        100.0,
        raw_behavior
    )

    return behavior_risk


def calculate_employee_risk(group):

    event_risk = float(
        group["RISK_SCORE"].max()
    )

    behavior_risk = calculate_behavior_risk(group)

    # Overall risk combines actual event severity
    # with the employee's behavioral pattern.
    overall_risk = (
        event_risk * 0.40
        + behavior_risk * 0.60
    )

    return round(
        min(100.0, overall_risk),
        2
    )


def risk_level(score):

    if score >= 80:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def build_employee_profiles():

    profiles = []

    for (employee, department), group in df.groupby(
        ["EMPLOYEE_ID", "DEPARTMENT"]
    ):

        total_events = len(group)

        violations = int(
            group["POLICY_VIOLATION"].sum()
        )

        confidential = int(
            group["CONFIDENTIAL_DATA"].sum()
        )

        pii = int(
            group["CONTAINS_PII"].sum()
        )

        average_risk = float(
            group["RISK_SCORE"].mean()
        )

        maximum_risk = float(
            group["RISK_SCORE"].max()
        )

        high_risk_events = int(
            (group["RISK_SCORE"] >= 70).sum()
        )

        behavior_risk = calculate_behavior_risk(group)

        overall_risk = calculate_employee_risk(group)

        profiles.append({

            "EMPLOYEE_ID": employee,
            "DEPARTMENT": department,

            "AI_Events": total_events,

            "Violations": violations,

            "Confidential": confidential,

            "PII": pii,

            "High_Risk_Events": high_risk_events,

            "Event_Risk": round(
                average_risk,
                2
            ),

            "Behavior_Risk": round(
                behavior_risk,
                2
            ),

            "Overall_Risk": overall_risk,

            "Maximum_Risk": round(
                maximum_risk,
                2
            )
        })

    result = pd.DataFrame(profiles)

    return result.sort_values(
        ["Overall_Risk", "Maximum_Risk"],
        ascending=False
    ).reset_index(drop=True)


employee_profiles = build_employee_profiles()


# ============================================================
# GEMINI
# ============================================================

gemini_key = os.getenv("GEMINI_API_KEY")

if not gemini_key:

    try:

        if "GEMINI_API_KEY" in st.secrets:
            gemini_key = st.secrets["GEMINI_API_KEY"]

    except Exception:
        pass


ai_client = None

if gemini_key:

    ai_client = OpenAI(
        api_key=gemini_key,
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/"
    )


# ============================================================
# HEADER
# ============================================================

st.markdown("""
<div class="brand">
    <div class="brand-mark">🛡</div>
    <div class="brand-name">SentinelAI</div>
</div>

<div class="brand-subtitle">
    Enterprise AI Usage Security & Risk Monitoring
</div>
""", unsafe_allow_html=True)


status_text = (
    "Exasol connected"
    if DATA_MODE == "EXASOL"
    else "Cloud dataset"
)


st.markdown(
    f"""
    <div class="status">
        <span class="status-dot"></span>
        Monitoring active · {status_text}
    </div>
    """,
    unsafe_allow_html=True
)


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown("### SentinelAI")

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Employees",
            "AI Analyst",
            "Event Log"
        ],
        label_visibility="collapsed"
    )

    st.caption(
        f"Data source: {DATA_MODE}"
    )

    st.caption(
        "AI engine: Gemini"
    )


# ============================================================
# GLOBAL STATS
# ============================================================

total_events = len(df)

violations = int(
    df["POLICY_VIOLATION"].sum()
)

avg_risk = float(
    df["RISK_SCORE"].mean()
)

critical_events = int(
    (df["RISK_SCORE"] >= 80).sum()
)

violation_rate = (
    violations / total_events * 100
    if total_events
    else 0
)


# ============================================================
# OVERVIEW
# ============================================================

if page == "Overview":

    st.markdown(
        '<div class="section-title">Security overview</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="section-description">'
        'Organization-wide visibility into AI usage, policy violations, '
        'and sensitive-data exposure.'
        '</div>',
        unsafe_allow_html=True
    )

    c1, c2, c3, c4 = st.columns(4)

    with c1:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">AI events</div>
                <div class="metric-value">
                    {total_events:,}
                </div>
                <div class="metric-note">
                    Recorded interactions
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    with c2:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">
                    Policy violations
                </div>
                <div class="metric-value">
                    {violations:,}
                </div>
                <div class="metric-note">
                    {violation_rate:.1f}% of events
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    with c3:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">
                    Average event risk
                </div>
                <div class="metric-value">
                    {avg_risk:.1f}
                    <span style="font-size:14px;color:#718090">
                        /100
                    </span>
                </div>
                <div class="metric-note">
                    All recorded events
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    with c4:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">
                    Critical events
                </div>
                <div class="metric-value">
                    {critical_events:,}
                </div>
                <div class="metric-note">
                    Risk score ≥ 80
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.write("")

    left, right = st.columns(2)

    with left:

        st.markdown(
            '<div class="section-title">'
            'Risk by department'
            '</div>',
            unsafe_allow_html=True
        )

        dept = (
            df.groupby("DEPARTMENT")["RISK_SCORE"]
            .mean()
            .round(2)
            .sort_values(ascending=False)
        )

        st.bar_chart(
            dept,
            height=280
        )

    with right:

        st.markdown(
            '<div class="section-title">'
            'AI tool activity'
            '</div>',
            unsafe_allow_html=True
        )

        tools = (
            df.groupby("AI_TOOL")
            .size()
            .sort_values(ascending=False)
        )

        st.bar_chart(
            tools,
            height=280
        )

    st.markdown(
        '<div class="section-title">'
        'Sensitive data exposure'
        '</div>',
        unsafe_allow_html=True
    )

    exposure = (
        df.groupby("DATA_TYPE")
        .agg(
            Events=("EVENT_ID", "count"),
            Average_Risk=("RISK_SCORE", "mean"),
            Violations=("POLICY_VIOLATION", "sum")
        )
        .reset_index()
    )

    exposure["Average_Risk"] = (
        exposure["Average_Risk"]
        .round(2)
    )

    st.dataframe(
        exposure,
        width="stretch",
        hide_index=True
    )


# ============================================================
# EMPLOYEES
# ============================================================

elif page == "Employees":

    st.markdown(
        '<div class="section-title">'
        'Employee risk'
        '</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="section-description">'
        'Identify employees whose AI activity combines '
        'high-risk events with suspicious behavioral patterns.'
        '</div>',
        unsafe_allow_html=True
    )

    # --------------------------------------------------------
    # RISK SUMMARY
    # --------------------------------------------------------

    critical_count = int(
        (employee_profiles["Overall_Risk"] >= 90).sum()
    )

    high_count = int(
        (
            (employee_profiles["Overall_Risk"] >= 70)
            &
            (employee_profiles["Overall_Risk"] < 90)
        ).sum()
    )

    suspicious_count = int(
        (
            employee_profiles["Behavior_Risk"] >= 40
        ).sum()
    )

    a, b, c = st.columns(3)

    with a:

        st.metric(
            "Critical employees",
            critical_count
        )

    with b:

        st.metric(
            "High-risk employees",
            high_count
        )

    with c:

        st.metric(
            "Behaviorally suspicious",
            suspicious_count
        )

    st.write("")

    # --------------------------------------------------------
    # EMPLOYEE TABLE
    # --------------------------------------------------------

    table = employee_profiles.copy()

    table["Risk Level"] = table[
        "Overall_Risk"
    ].apply(risk_level)

    table = table[
        [
            "EMPLOYEE_ID",
            "DEPARTMENT",
            "Overall_Risk",
            "Event_Risk",
            "Behavior_Risk",
            "AI_Events",
            "Violations",
            "Confidential",
            "PII",
            "High_Risk_Events",
            "Risk Level"
        ]
    ]

    table = table.rename(
        columns={
            "EMPLOYEE_ID": "Employee",
            "DEPARTMENT": "Department",
            "Overall_Risk": "Overall Risk",
            "Event_Risk": "Event Risk",
            "Behavior_Risk": "Behavior Risk",
            "AI_Events": "AI Events",
            "Violations": "Violations",
            "Confidential": "Confidential",
            "PII": "PII",
            "High_Risk_Events": "High-Risk Events"
        }
    )

    st.dataframe(
        table,
        width="stretch",
        hide_index=True,
        height=420
    )

    # --------------------------------------------------------
    # INVESTIGATION
    # --------------------------------------------------------

    st.markdown(
        '<div class="section-title">'
        'Employee investigation'
        '</div>',
        unsafe_allow_html=True
    )

    employee_list = employee_profiles[
        "EMPLOYEE_ID"
    ].tolist()

    selected_employee = st.selectbox(
        "Select employee",
        employee_list
    )

    profile = employee_profiles[
        employee_profiles["EMPLOYEE_ID"]
        == selected_employee
    ].iloc[0]

    employee_events = df[
        df["EMPLOYEE_ID"]
        == selected_employee
    ].copy()

    level = risk_level(
        profile["Overall_Risk"]
    )

    level_class = (
        "risk-critical"
        if level == "CRITICAL"
        else "risk-high"
        if level == "HIGH"
        else "risk-medium"
        if level == "MEDIUM"
        else "risk-low"
    )

    st.markdown(
        '<div class="investigation">',
        unsafe_allow_html=True
    )

    left, right = st.columns([2, 1])

    with left:

        st.markdown(
            f"""
            <h2 style="margin-bottom:0">
                {selected_employee}
            </h2>

            <div style="color:#84909e;margin-top:4px">
                {profile["DEPARTMENT"]} ·
                <span class="{level_class}">
                    {level}
                </span>
            </div>
            """,
            unsafe_allow_html=True
        )

    with right:

        st.metric(
            "Overall Risk",
            f'{profile["Overall_Risk"]:.1f}/100'
        )

    st.write("")

    c1, c2, c3 = st.columns(3)

    with c1:

        st.metric(
            "Event Risk",
            f'{profile["Event_Risk"]:.1f}/100'
        )

        st.caption(
            "Average severity of recorded AI events"
        )

    with c2:

        st.metric(
            "Behavior Risk",
            f'{profile["Behavior_Risk"]:.1f}/100'
        )

        st.caption(
            "Pattern-based anomaly indicator"
        )

    with c3:

        st.metric(
            "Maximum Event Risk",
            f'{profile["Maximum_Risk"]:.0f}/100'
        )

        st.caption(
            "Highest individual event"
        )

    st.divider()

    # --------------------------------------------------------
    # BEHAVIOR EVIDENCE
    # --------------------------------------------------------

    st.markdown("### Why is this employee flagged?")

    reasons = []

    if profile["High_Risk_Events"] > 0:

        reasons.append(
            f'{int(profile["High_Risk_Events"])} '
            'high-risk AI event(s)'
        )

    if profile["Violations"] > 0:

        reasons.append(
            f'{int(profile["Violations"])} '
            'policy violation(s)'
        )

    if profile["Confidential"] > 0:

        reasons.append(
            f'{int(profile["Confidential"])} '
            'confidential-data event(s)'
        )

    if profile["PII"] > 0:

        reasons.append(
            f'{int(profile["PII"])} '
            'PII event(s)'
        )

    if profile["Behavior_Risk"] >= 40:

        reasons.append(
            'behavior pattern exceeds the '
            'suspicion threshold'
        )

    if not reasons:

        reasons.append(
            'No significant risk indicators detected.'
        )

    for reason in reasons:

        st.markdown(
            f"""
            <div class="evidence">
                • {reason}
            </div>
            """,
            unsafe_allow_html=True
        )

    # --------------------------------------------------------
    # EVENT EVIDENCE
    # --------------------------------------------------------

    st.markdown("### Highest-risk activity")

    event_view = employee_events[
        [
            "EVENT_ID",
            "EVENT_TIMESTAMP",
            "AI_TOOL",
            "DATA_TYPE",
            "CONTAINS_PII",
            "CONFIDENTIAL_DATA",
            "POLICY_VIOLATION",
            "RISK_SCORE"
        ]
    ].sort_values(
        "RISK_SCORE",
        ascending=False
    ).head(10)

    st.dataframe(
        event_view,
        width="stretch",
        hide_index=True
    )

    st.markdown("</div>", unsafe_allow_html=True)


# ============================================================
# AI ANALYST
# ============================================================

elif page == "AI Analyst":

    st.markdown(
        '<div class="section-title">'
        'AI Security Analyst'
        '</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="section-description">'
        'Gemini interprets the detected risk and explains '
        'the evidence behind the employee assessment.'
        '</div>',
        unsafe_allow_html=True
    )

    selected_employee = st.selectbox(
        "Employee under review",
        employee_profiles["EMPLOYEE_ID"].tolist()
    )

    selected = employee_profiles[
        employee_profiles["EMPLOYEE_ID"]
        == selected_employee
    ].iloc[0]

    level = risk_level(
        selected["Overall_Risk"]
    )

    st.markdown(
        '<div class="analyst-box">',
        unsafe_allow_html=True
    )

    a, b, c, d = st.columns(4)

    a.metric(
        "Employee",
        selected["EMPLOYEE_ID"]
    )

    b.metric(
        "Department",
        selected["DEPARTMENT"]
    )

    c.metric(
        "Overall Risk",
        f'{selected["Overall_Risk"]:.1f}/100'
    )

    d.metric(
        "Risk Level",
        level
    )

    st.write("")

    e, f, g, h = st.columns(4)

    e.metric(
        "Event Risk",
        f'{selected["Event_Risk"]:.1f}'
    )

    f.metric(
        "Behavior Risk",
        f'{selected["Behavior_Risk"]:.1f}'
    )

    g.metric(
        "Violations",
        int(selected["Violations"])
    )

    h.metric(
        "Confidential + PII",
        int(
            selected["Confidential"]
            + selected["PII"]
        )
    )

    st.markdown("</div>", unsafe_allow_html=True)

    st.write("")

    if not ai_client:

        st.warning(
            "Gemini API key is not configured."
        )

    elif st.button(
        "Run security analysis",
        type="primary",
        width="stretch"
    ):

        prompt = f"""
You are SentinelAI, an enterprise AI-security analyst.

Analyze this employee's AI usage.

Employee: {selected["EMPLOYEE_ID"]}
Department: {selected["DEPARTMENT"]}

Overall Risk: {selected["Overall_Risk"]}/100
Event Risk: {selected["Event_Risk"]}/100
Behavior Risk: {selected["Behavior_Risk"]}/100
Maximum Event Risk: {selected["Maximum_Risk"]}/100

AI Events: {selected["AI_Events"]}
Policy Violations: {selected["Violations"]}
Confidential Events: {selected["Confidential"]}
PII Events: {selected["PII"]}
High-Risk Events: {selected["High_Risk_Events"]}

Explain the security significance of these numbers.

Return exactly:

RISK LEVEL:

WHY IT MATTERS:

EVIDENCE:

RECOMMENDED ACTION:

Use a professional enterprise security tone.

Base every statement on the supplied evidence.
Do not invent facts.
Do not recommend termination.
Do not automatically recommend suspension.
"""

        with st.spinner(
            "Analyzing employee activity..."
        ):

            try:

                response = ai_client.chat.completions.create(
                    model="gemini-3.6-flash",
                    messages=[
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ]
                )

                st.markdown(
                    '<div class="analyst-box">',
                    unsafe_allow_html=True
                )

                st.markdown(
                    "### Security assessment"
                )

                st.markdown(
                    response
                    .choices[0]
                    .message
                    .content
                )

                st.markdown("</div>", unsafe_allow_html=True)

            except Exception as e:

                st.error(
                    f"AI analysis failed: {str(e)}"
                )


# ============================================================
# EVENT LOG
# ============================================================

elif page == "Event Log":

    st.markdown(
        '<div class="section-title">'
        'AI event log'
        '</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="section-description">'
        'Recorded AI interactions and their associated security risk.'
        '</div>',
        unsafe_allow_html=True
    )

    display_df = df[
        [
            "EVENT_ID",
            "EMPLOYEE_ID",
            "DEPARTMENT",
            "AI_TOOL",
            "DATA_TYPE",
            "CONTAINS_PII",
            "CONFIDENTIAL_DATA",
            "POLICY_VIOLATION",
            "RISK_SCORE"
        ]
    ].sort_values(
        "RISK_SCORE",
        ascending=False
    )

    st.dataframe(
        display_df.head(100),
        width="stretch",
        hide_index=True,
        height=600
    )


# ============================================================
# FOOTER
# ============================================================

st.divider()

st.caption(
    f"SentinelAI · {DATA_MODE} data source · "
    "Gemini AI analysis"
)