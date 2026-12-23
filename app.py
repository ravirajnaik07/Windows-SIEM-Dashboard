import streamlit as st
import pandas as pd
import plotly.express as px

st.set_page_config(
    page_title="Windows SIEM Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Windows SIEM Dashboard")
st.subheader("Security Monitoring and Threat Detection")

st.success("SIEM Dashboard is running successfully!")

col1, col2, col3 = st.columns(3)

col1.metric("Total Events", "0")
col2.metric("Security Alerts", "0")
col3.metric("Critical Events", "0")

st.divider()

st.info("Security event monitoring will be implemented in upcoming phases.")

st.write("Developed as a Cybersecurity Portfolio Project.")