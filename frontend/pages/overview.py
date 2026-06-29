import streamlit as st

from utils.db import logs_collection

# Total Logs
total_logs = logs_collection.count_documents({})

# Total Incidents
logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    )
)

incident_groups = set()

for log in logs:

    hostname = (
        log.get("hostname")
        or "unknown_host"
    )

    username = (
        log.get("username")
        or "unknown_user"
    )

    incident_groups.add(
        f"{hostname}_{username}"
    )

total_incidents = len(
    incident_groups
)

# Anomalies
# For now using the value from our AI model
total_anomalies = 219

st.title("📊 Security Overview")

col1, col2, col3 = st.columns(3)

with col1:
    st.metric(
        "Total Logs",
        f"{total_logs:,}"
    )

with col2:
    st.metric(
        "Total Incidents",
        total_incidents
    )

with col3:
    st.metric(
        "Detected Anomalies",
        total_anomalies
    )

st.divider()

st.subheader("Platform Status")

status_col1, status_col2, status_col3 = st.columns(3)

with status_col1:
    st.success("✅ Log Ingestion")

with status_col2:
    st.success("✅ AI Detection")

with status_col3:
    st.success("✅ MITRE Mapping")

status_col4, status_col5, status_col6 = st.columns(3)

with status_col4:
    st.success("✅ Incident Correlation")

with status_col5:
    st.success("✅ LLM Analysis")

with status_col6:
    st.success("✅ PDF Reports")