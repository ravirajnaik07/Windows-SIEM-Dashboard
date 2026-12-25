import streamlit as st
import pandas as pd
import plotly.express as px

from pathlib import Path
from datetime import datetime

from modules.event_collector import collect_events
from modules.log_parser import parse_events
from modules.threat_detection import detect_threats
from modules.security_alerts import create_security_alerts


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SENTINEL SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==========================================
# LOAD CUSTOM CSS
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
CSS_PATH = BASE_DIR / "assets" / "style.css"

if CSS_PATH.exists():
    with open(CSS_PATH, encoding="utf-8") as css_file:
        st.markdown(
            f"<style>{css_file.read()}</style>",
            unsafe_allow_html=True
        )


# ==========================================
# SESSION STATE
# ==========================================

if "events" not in st.session_state:
    st.session_state.events = []

if "alerts" not in st.session_state:
    st.session_state.alerts = []

if "last_collection" not in st.session_state:
    st.session_state.last_collection = "Not collected yet"


# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.markdown("# 🛡️ SENTINEL SOC")
st.sidebar.caption("WINDOWS SECURITY INTELLIGENCE")

st.sidebar.divider()

st.sidebar.subheader("⚙️ Monitoring Controls")

log_name = st.sidebar.selectbox(
    "Select Event Log",
    ["System", "Application"]
)

event_limit = st.sidebar.slider(
    "Maximum Events",
    min_value=1,
    max_value=100,
    value=20
)

collect_button = st.sidebar.button(
    "🔍 Collect & Analyze",
    use_container_width=True
)

st.sidebar.divider()

st.sidebar.markdown("### 📡 System Status")
st.sidebar.success("Dashboard Online")

st.sidebar.caption("SENTINEL SOC v1.0")


# ==========================================
# EVENT COLLECTION
# ==========================================

if collect_button:

    try:
        with st.spinner("Analyzing Windows security events..."):

            raw_events = collect_events(
                log_name=log_name,
                limit=event_limit
            )

            parsed_events = parse_events(raw_events)
            threats = detect_threats(parsed_events)
            generated_alerts = create_security_alerts(threats)

            st.session_state.events = parsed_events
            st.session_state.alerts = generated_alerts

            st.session_state.last_collection = (
                datetime.now().strftime("%d-%m-%Y %H:%M:%S")
            )

        st.success("Security analysis completed successfully!")

    except PermissionError as error:
        st.error(f"Permission Error: {error}")

    except Exception as error:
        st.error(f"Collection Error: {error}")


# ==========================================
# DASHBOARD HEADER
# ==========================================

st.markdown(
    """
    <div style="
        background: linear-gradient(120deg, #111827, #172033);
        padding: 25px;
        border-radius: 14px;
        border: 1px solid #263449;
        margin-bottom: 25px;
    ">
        <h1 style="margin:0; color:#06B6D4;">
            🛡️ SENTINEL SOC
        </h1>
        <p style="color:#94A3B8;font-size:16px;margin-top:8px;">
            Windows Security Intelligence Platform
        </p>
        <p style="color:#22C55E;font-size:13px;margin-bottom:0;">
            ● SECURITY MONITORING PLATFORM
        </p>
    </div>
    """,
    unsafe_allow_html=True
)


# ==========================================
# DASHBOARD METRICS
# ==========================================

events = st.session_state.events
alerts = st.session_state.alerts

total_events = len(events)
total_alerts = len(alerts)

critical_events = sum(
    1 for event in events
    if event.get("severity") == "HIGH"
)

medium_events = sum(
    1 for event in events
    if event.get("severity") == "MEDIUM"
)

low_events = sum(
    1 for event in events
    if event.get("severity") == "LOW"
)

st.subheader("📊 Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", total_events)
col2.metric("Security Alerts", total_alerts)
col3.metric("High Severity", critical_events)
col4.metric("Medium Severity", medium_events)

st.caption(
    f"Last collection: {st.session_state.last_collection}"
)

st.divider()


# ==========================================
# DASHBOARD TABS
# ==========================================

overview_tab, events_tab, alerts_tab = st.tabs(
    [
        "📈 Overview",
        "📋 Event Monitoring",
        "🚨 Security Alerts"
    ]
)


# ==========================================
# OVERVIEW TAB
# ==========================================

with overview_tab:

    st.subheader("Event Severity Distribution")

    if events:

        severity_df = pd.DataFrame({
            "Severity": ["HIGH", "MEDIUM", "LOW"],
            "Count": [
                critical_events,
                medium_events,
                low_events
            ]
        })

        fig = px.pie(
            severity_df,
            names="Severity",
            values="Count",
            hole=0.55,
            title="Windows Event Severity",
            color="Severity",
            color_discrete_map={
                "HIGH": "#EF4444",
                "MEDIUM": "#F59E0B",
                "LOW": "#22C55E"
            }
        )

        fig.update_layout(
            paper_bgcolor="#0B1120",
            plot_bgcolor="#0B1120",
            font_color="#F8FAFC",
            legend_title="Severity"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:
        st.info(
            "No event analytics available. "
            "Collect Windows events to view statistics."
        )

    st.subheader("Security Summary")

    summary_col1, summary_col2 = st.columns(2)

    summary_col1.info(
        f"Total Windows Events: {total_events}"
    )

    summary_col2.warning(
        f"Generated Security Alerts: {total_alerts}"
    )


# ==========================================
# EVENT MONITORING TAB
# ==========================================

with events_tab:

    st.subheader("📋 Windows Event Monitoring")

    if events:

        events_df = pd.DataFrame(events)

        st.dataframe(
            events_df,
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            f"Displaying {len(events_df)} collected events."
        )

    else:
        st.info(
            "No events collected yet. "
            "Use the sidebar to begin monitoring."
        )


# ==========================================
# SECURITY ALERTS TAB
# ==========================================

with alerts_tab:

    st.subheader("🚨 Security Alert Center")

    if alerts:

        alerts_df = pd.DataFrame(alerts)

        st.dataframe(
            alerts_df,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Alert Severity Analysis")

        alert_counts = (
            alerts_df["severity"]
            .value_counts()
            .reset_index()
        )

        alert_counts.columns = ["Severity", "Count"]

        fig = px.bar(
            alert_counts,
            x="Severity",
            y="Count",
            color="Severity",
            title="Security Alerts by Severity",
            color_discrete_map={
                "HIGH": "#EF4444",
                "MEDIUM": "#F59E0B",
                "LOW": "#22C55E"
            }
        )

        fig.update_layout(
            paper_bgcolor="#0B1120",
            plot_bgcolor="#0B1120",
            font_color="#F8FAFC"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:
        st.success(
            "No security alerts generated from the collected events."
        )


# ==========================================
# FOOTER
# ==========================================

st.divider()

st.markdown(
    """
    <div style="
        text-align:center;
        color:#64748B;
        padding:15px;
    ">
        SENTINEL SOC v1.0 |
        Windows Security Intelligence Platform
        <br>
        Built with Python, Streamlit and Plotly
    </div>
    """,
    unsafe_allow_html=True
)
