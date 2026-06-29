import streamlit as st

from utils.db import (
    logs_collection
)

total_logs = logs_collection.count_documents({})

st.title("📊 Security Overview")

col1, col2, col3 = st.columns(3)

with col1:
    st.metric(
        "Total Logs",
        total_logs
    )

with col2:
    st.metric(
        "Incidents",
        "13"
    )

with col3:
    st.metric(
        "Anomalies",
        "219"
    )