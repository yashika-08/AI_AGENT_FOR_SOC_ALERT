import streamlit as st
import glob
import os
import sys

# Add root folder to sys.path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from frontend.utils.db import logs_collection, alerts_collection, load_logs_with_fallback

# 1. Load logs with fallback
logs, mongodb_available = load_logs_with_fallback()
total_logs = len(logs)

# 2. Correlate logs to incidents
from backend.correlation.correlator import correlate_events
incident_groups = correlate_events(logs)
total_incidents = len(incident_groups)

# 3. Detect Anomalies (from alerts database or session state)
total_anomalies = 0
if mongodb_available:
    try:
        import os
        from dotenv import load_dotenv
        from pymongo import MongoClient
        load_dotenv()
        mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
        client = MongoClient(mongo_uri, serverSelectionTimeoutMS=1000)
        db = client["soc_analyst"]
        alerts_col = db["alerts"]
        total_anomalies = alerts_col.count_documents({})
    except Exception:
        pass

# Add any unique alerts generated in the active session
session_alerts = set()
for key, value in st.session_state.items():
    if isinstance(key, str) and key.startswith("alert_res_") and value:
        session_alerts.add(value.get("alert_id"))

if total_anomalies == 0:
    total_anomalies = len(session_alerts)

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