import pandas as pd
import plotly.express as px


def create_severity_pie_chart(events):

    if not events:
        return None

    df = pd.DataFrame(events)

    if "severity" not in df.columns:
        return None

    severity_counts = (
        df["severity"]
        .value_counts()
        .reset_index()
    )

    severity_counts.columns = ["Severity", "Count"]

    fig = px.pie(
        severity_counts,
        names="Severity",
        values="Count",
        title="Event Severity Distribution",
        hole=0.45,
        color="Severity",
        color_discrete_map={
            "HIGH": "#EF4444",
            "MEDIUM": "#F59E0B",
            "LOW": "#22C55E"
        }
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#172033",
        font_color="#F8FAFC"
    )

    return fig


def create_alert_bar_chart(alerts):

    if not alerts:
        return None

    df = pd.DataFrame(alerts)

    if "severity" not in df.columns:
        return None

    severity_counts = (
        df["severity"]
        .value_counts()
        .reset_index()
    )

    severity_counts.columns = ["Severity", "Count"]

    fig = px.bar(
        severity_counts,
        x="Severity",
        y="Count",
        title="Security Alert Distribution",
        color="Severity",
        color_discrete_map={
            "HIGH": "#EF4444",
            "MEDIUM": "#F59E0B",
            "LOW": "#22C55E"
        }
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#172033",
        font_color="#F8FAFC"
    )

    return fig