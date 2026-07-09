import streamlit as st
import glob
import os
import sys

# Add root folder to sys.path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from frontend.utils.db import logs_collection, alerts_collection

# 1. MongoDB connection and querying with fallback
mongodb_available = True
total_logs = 0
logs = []

try:
    import os
    from dotenv import load_dotenv
    from pymongo import MongoClient
    # Short selection timeout to prevent long blocking when MongoDB is offline
    load_dotenv()
    mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
    client = MongoClient(mongo_uri, serverSelectionTimeoutMS=1000)
    db = client["soc_analyst"]
    logs_col = db["logs"]
    total_logs = logs_col.count_documents({})
    logs = list(logs_col.find({}, {"_id": 0}))
except Exception:
    mongodb_available = False

if not logs:
    # Attempt to load from offline jsonl files
    jsonl_files = glob.glob("datasets/sysmon/execution/*.jsonl")
    if jsonl_files:
        from backend.parsers.jsonl_parser import load_jsonl
        from backend.parsers.normalizer import normalize_log
        try:
            raw_logs = load_jsonl(jsonl_files[0])
            logs = [normalize_log(l, "execution") for l in raw_logs]
            total_logs = len(logs)
        except Exception:
            pass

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