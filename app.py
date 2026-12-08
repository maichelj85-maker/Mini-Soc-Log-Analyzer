import streamlit as st
import pandas as pd
from pathlib import Path

# ================= PAGE CONFIG =================

st.set_page_config(
    page_title="Mini SOC | Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ================= CUSTOM CSS =================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background: #080d18;
    color: #e5e7eb;
}

[data-testid="stSidebar"] {
    background: #0d1525;
    border-right: 1px solid #1e293b;
}

[data-testid="stSidebar"] * {
    color: #dbeafe;
}

.main-title {
    font-size: 32px;
    font-weight: 800;
    color: #f8fafc;
    margin-bottom: 3px;
}

.subtitle {
    color: #94a3b8;
    font-size: 14px;
    margin-bottom: 25px;
}

.section-title {
    font-size: 20px;
    font-weight: 700;
    color: #e2e8f0;
    margin-top: 22px;
    margin-bottom: 12px;
}

.metric-card {
    background: linear-gradient(145deg, #111d32, #0d1525);
    border: 1px solid #233550;
    border-radius: 13px;
    padding: 20px;
    min-height: 125px;
}

.metric-label {
    color: #94a3b8;
    font-size: 13px;
    font-weight: 600;
}

.metric-value {
    color: #f8fafc;
    font-size: 30px;
    font-weight: 800;
    margin-top: 10px;
}

.metric-icon {
    font-size: 22px;
}

.alert-card {
    background: #26151c;
    border: 1px solid #7f2638;
    border-left: 4px solid #ef4444;
    padding: 15px;
    border-radius: 10px;
    margin-bottom: 10px;
}

.safe-card {
    background: #10251f;
    border: 1px solid #166344;
    border-left: 4px solid #22c55e;
    padding: 15px;
    border-radius: 10px;
    margin-bottom: 10px;
}

.info-card {
    background: #101e32;
    border: 1px solid #24466b;
    padding: 15px;
    border-radius: 10px;
    margin-bottom: 10px;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #233550;
    border-radius: 10px;
}

.stButton button, .stDownloadButton button {
    border-radius: 8px;
    border: 1px solid #2563eb;
}

footer {
    visibility: hidden;
}
</style>
""", unsafe_allow_html=True)

# ================= LOAD DATA =================

DATA_FILE = Path(__file__).parent / "data" / "login_logs.csv"

if not DATA_FILE.exists():
    st.error("Login logs file was not found. Check data/login_logs.csv")
    st.stop()

df = pd.read_csv(DATA_FILE)

required_columns = [
    "timestamp", "username", "ip_address", "status"
]

if not all(col in df.columns for col in required_columns):
    st.error("CSV file is missing required columns.")
    st.stop()

df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
df["username"] = df["username"].fillna("Unknown").astype(str)
df["ip_address"] = df["ip_address"].fillna("Unknown").astype(str)
df["status"] = df["status"].fillna("Unknown").astype(str).str.strip().str.title()

df = df.dropna(subset=["timestamp"])

# ================= ANALYSIS =================

failed_logs = df[df["status"] == "Failed"]
success_logs = df[df["status"] == "Success"]

ip_analysis = (
    failed_logs.groupby("ip_address")
    .size()
    .reset_index(name="failed_attempts")
)

ip_analysis["severity"] = ip_analysis["failed_attempts"].apply(
    lambda x: "Critical" if x >= 5 else
    "High" if x >= 3 else
    "Low"
)

suspicious_ips = ip_analysis[
    ip_analysis["failed_attempts"] >= 3
]

# ================= SIDEBAR =================

st.sidebar.markdown("## 🛡️ MINI SOC")
st.sidebar.caption("Security Operations Center")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Overview",
        "Threat Analysis",
        "Log Explorer",
        "Reports"
    ]
)

st.sidebar.markdown("---")
st.sidebar.markdown("### 🔎 LOG FILTERS")

status_options = ["All"] + sorted(df["status"].unique().tolist())

selected_status = st.sidebar.selectbox(
    "Login Status",
    status_options
)

ip_options = ["All"] + sorted(df["ip_address"].unique().tolist())

selected_ip = st.sidebar.selectbox(
    "IP Address",
    ip_options
)

filtered_df = df.copy()

if selected_status != "All":
    filtered_df = filtered_df[
        filtered_df["status"] == selected_status
    ]

if selected_ip != "All":
    filtered_df = filtered_df[
        filtered_df["ip_address"] == selected_ip
    ]

st.sidebar.markdown("---")
st.sidebar.caption("Mini SOC Log Analyzer")
st.sidebar.caption("Python • Pandas • Streamlit")

# ================= HEADER =================

st.markdown(
    '<div class="main-title">🛡️ Security Operations Center</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">Real-time security log monitoring and threat detection dashboard</div>',
    unsafe_allow_html=True
)

# ================= OVERVIEW =================

if page == "Overview":

    st.markdown("### 📊 Security Overview")

    total_logs = len(filtered_df)
    total_success = len(
        filtered_df[filtered_df["status"] == "Success"]
    )
    total_failed = len(
        filtered_df[filtered_df["status"] == "Failed"]
    )

    filtered_failed_ips = (
        filtered_df[filtered_df["status"] == "Failed"]
        .groupby("ip_address")
        .size()
    )

    total_suspicious = int(
        (filtered_failed_ips >= 3).sum()
    )

    c1, c2, c3, c4 = st.columns(4)

    metrics = [
        (c1, "TOTAL LOGS", total_logs, "📁"),
        (c2, "SUCCESSFUL", total_success, "🟢"),
        (c3, "FAILED LOGINS", total_failed, "🔴"),
        (c4, "SUSPICIOUS IPs", total_suspicious, "⚠️")
    ]

    for col, label, value, icon in metrics:
        with col:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-icon">{icon}</div>
                <div class="metric-label">{label}</div>
                <div class="metric-value">{value}</div>
            </div>
            """, unsafe_allow_html=True)

    st.markdown('<div class="section-title">📈 Login Activity</div>',
                unsafe_allow_html=True)

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("**Login Status Distribution**")

        if not filtered_df.empty:
            status_counts = (
                filtered_df["status"]
                .value_counts()
                .rename_axis("Status")
                .to_frame("Count")
            )
            st.bar_chart(status_counts)
        else:
            st.info("No data available.")

    with chart_col2:
        st.markdown("**Failed Attempts by IP**")

        if total_failed > 0:
            failed_by_ip = (
                filtered_df[filtered_df["status"] == "Failed"]
                .groupby("ip_address")
                .size()
                .sort_values(ascending=False)
                .head(10)
            )
            st.bar_chart(failed_by_ip)
        else:
            st.info("No failed attempts found.")

    st.markdown('<div class="section-title">🚨 Security Alerts</div>',
                unsafe_allow_html=True)

    if total_suspicious > 0:
        for ip, count in filtered_failed_ips[filtered_failed_ips >= 3].items():
            st.markdown(f"""
            <div class="alert-card">
                <strong>⚠️ Suspicious Activity Detected</strong><br>
                IP Address: {ip}<br>
                Failed Attempts: {count}<br>
                Severity: {"Critical" if count >= 5 else "High"}
            </div>
            """, unsafe_allow_html=True)
    else:
        st.markdown("""
        <div class="safe-card">
            ✅ No suspicious IP addresses detected in the current filters.
        </div>
        """, unsafe_allow_html=True)

    st.markdown('<div class="section-title">🕒 Recent Activity</div>',
                unsafe_allow_html=True)

    st.dataframe(
        filtered_df.sort_values("timestamp", ascending=False).head(10),
        use_container_width=True,
        hide_index=True
    )

# ================= THREAT ANALYSIS =================

elif page == "Threat Analysis":

    st.markdown("### 🚨 Threat Analysis")
    st.caption("Identify suspicious IP addresses and repeated failed login attempts.")

    if ip_analysis.empty:
        st.success("No failed login attempts found.")
    else:
        st.markdown("#### Suspicious IP Addresses")

        st.dataframe(
            ip_analysis.sort_values(
                "failed_attempts", ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

        st.markdown("#### Threat Severity")

        severity_counts = (
            ip_analysis["severity"]
            .value_counts()
            .rename_axis("Severity")
            .to_frame("Count")
        )

        st.bar_chart(severity_counts)

        st.markdown("#### Detection Rule")

        st.info(
            "An IP address is flagged as suspicious when it generates "
            "3 or more failed login attempts."
        )

# ================= LOG EXPLORER =================

elif page == "Log Explorer":

    st.markdown("### 📂 Security Log Explorer")
    st.caption("Search, filter, and inspect login events.")

    search_text = st.text_input(
        "Search username or IP address",
        placeholder="Example: admin or 192.168.1.10"
    )

    logs_to_show = filtered_df.copy()

    if search_text:
        logs_to_show = logs_to_show[
            logs_to_show["username"].str.contains(
                search_text, case=False, na=False
            ) |
            logs_to_show["ip_address"].str.contains(
                search_text, case=False, na=False
            )
        ]

    st.write(f"Showing {len(logs_to_show)} log records")

    st.dataframe(
        logs_to_show.sort_values("timestamp", ascending=False),
        use_container_width=True,
        hide_index=True
    )

    csv_data = logs_to_show.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="⬇️ Download Filtered Logs",
        data=csv_data,
        file_name="filtered_security_logs.csv",
        mime="text/csv"
    )

# ================= REPORTS =================

elif page == "Reports":

    st.markdown("### 📑 Security Reports")
    st.caption("Generate a report from the available security logs.")

    total = len(filtered_df)
    failed = len(filtered_df[filtered_df["status"] == "Failed"])
    success = len(filtered_df[filtered_df["status"] == "Success"])

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Events", total)
    col2.metric("Failed Logins", failed)
    col3.metric("Successful Logins", success)

    st.markdown("#### IP Threat Report")

    report = (
        filtered_df[filtered_df["status"] == "Failed"]
        .groupby("ip_address")
        .size()
        .reset_index(name="failed_attempts")
    )

    report["severity"] = report["failed_attempts"].apply(
        lambda x: "Critical" if x >= 5 else
        "High" if x >= 3 else
        "Low"
    )

    st.dataframe(
        report.sort_values("failed_attempts", ascending=False),
        use_container_width=True,
        hide_index=True
    )

    report_csv = report.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="📥 Download Security Report",
        data=report_csv,
        file_name="security_report.csv",
        mime="text/csv"
    )

# ================= FOOTER =================

st.markdown("---")

st.markdown(
    "<center style='color:#64748b;font-size:12px;'>"
    "MINI SOC LOG ANALYZER | Built with Python, Pandas & Streamlit"
    "</center>",
    unsafe_allow_html=True
)