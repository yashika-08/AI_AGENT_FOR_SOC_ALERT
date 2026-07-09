import os
import sys
import glob
import streamlit as st
import pandas as pd
from pathlib import Path

# Add root folder to sys.path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from frontend.utils.db import alerts_collection, logs_collection
from backend.reports.pdf_generator import generate_pdf
from backend.agent.graph import app

st.title("📄 AI Investigation & PDF Reports")

# 1. Database Connection and Verification
mongodb_available = True
db_alerts = []
try:
    import os
    from dotenv import load_dotenv
    from pymongo import MongoClient
    # Use a short timeout to prevent blocking when MongoDB is offline
    load_dotenv()
    mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
    client = MongoClient(mongo_uri, serverSelectionTimeoutMS=1000)
    db = client["soc_analyst"]
    alerts_col = db["alerts"]
    db_alerts = list(alerts_col.find({}))
except Exception:
    mongodb_available = False

# 2. Gather session state alerts
session_alerts = []
for key, value in st.session_state.items():
    if isinstance(key, str) and key.startswith("alert_res_") and value:
        session_alerts.append(value)

# 3. Merge alerts by alert_id to avoid duplicates and ensure freshness
all_alerts = {}
for a in db_alerts:
    if "alert_id" in a:
        all_alerts[a["alert_id"]] = a
for a in session_alerts:
    if "alert_id" in a:
        all_alerts[a["alert_id"]] = a

alerts_list = list(all_alerts.values())

# 4. Auto-generate a sample report from offline datasets if list is empty
if not alerts_list:
    st.info("No generated reports found in MongoDB or active session state. Generating a sample report from offline Sysmon telemetry...")
    jsonl_files = glob.glob("datasets/sysmon/execution/*.jsonl")
    if jsonl_files:
        from backend.parsers.jsonl_parser import load_jsonl
        from backend.parsers.normalizer import normalize_log
        from backend.correlation.correlator import correlate_events
        try:
            raw_logs = load_jsonl(jsonl_files[0])
            logs = [normalize_log(l, "execution") for l in raw_logs]
            incident_groups = correlate_events(logs)
            if incident_groups:
                first_inc_id = list(incident_groups.keys())[0]
                inc_logs = incident_groups[first_inc_id][:10]
                
                with st.spinner("Running LangGraph state machine..."):
                    initial_state = {
                        "logs": inc_logs,
                        "incident_id": first_inc_id
                    }
                    result = app.invoke(initial_state)
                    alert_payload = result.get("output")
                    if alert_payload:
                        st.session_state[f"alert_res_{first_inc_id}"] = alert_payload
                        if mongodb_available:
                            try:
                                alerts_collection.replace_one(
                                    {"alert_id": first_inc_id},
                                    alert_payload,
                                    upsert=True
                                )
                            except Exception:
                                pass
                        alerts_list = [alert_payload]
                        all_alerts[first_inc_id] = alert_payload
        except Exception as e:
            st.error(f"Failed to auto-generate sample report: {e}")

# 5. Dashboard Summary Metrics
st.markdown("### 🛡️ AI SOC Report Center")

total_reports = len(alerts_list)
critical_alerts = sum(1 for a in alerts_list if a.get("severity") == "Critical")
high_alerts = sum(1 for a in alerts_list if a.get("severity") == "High")
verdict_approved = sum(1 for a in alerts_list if a.get("analyst_decision") == "approved")

m_col1, m_col2, m_col3, m_col4 = st.columns(4)
with m_col1:
    st.metric("Total Investigation Reports", total_reports)
with m_col2:
    st.metric("Critical Alerts", critical_alerts)
with m_col3:
    st.metric("High Severity Alerts", high_alerts)
with m_col4:
    st.metric("Approved Verdicts", verdict_approved)

st.markdown("---")

# 6. Layout: Left (Table of reports & selection), Right (Detailed Report Preview & PDF Generation)
col_left, col_right = st.columns([1, 1.2])

with col_left:
    st.subheader("Generated Reports List")
    if alerts_list:
        df_data = []
        for a in alerts_list:
            df_data.append({
                "Alert ID": a.get("alert_id"),
                "Severity": a.get("severity", "Low"),
                "Risk Score": a.get("risk_score", 0),
                "Recommended Action": a.get("recommended_action", "Investigate"),
                "Verdict": a.get("analyst_decision") or "Pending"
            })
        df = pd.DataFrame(df_data)
        st.dataframe(df, use_container_width=True, hide_index=True)
        
        selected_id = st.selectbox(
            "Select Alert ID to preview and export:",
            options=[a.get("alert_id") for a in alerts_list],
            key="selected_report_id"
        )
    else:
        st.warning("No investigation reports currently available.")
        selected_id = None

with col_right:
    st.subheader("Report Preview Workspace")
    if selected_id:
        alert = all_alerts[selected_id]
        
        # On-the-fly reconstruction of missing llm_report
        if not alert.get("llm_report"):
            st.info("LLM report text is missing. Attempting to reconstruct from telemetry...")
            import re
            cleaned_id = re.sub(r'_inc\d+$', '', selected_id)
            parts = cleaned_id.split("_", 1)
            hostname = parts[0]
            username = parts[1] if len(parts) > 1 else "unknown"
            
            # Query logs
            incident_logs = []
            if mongodb_available:
                try:
                    incident_logs = list(logs_collection.find({"hostname": hostname, "username": username}))
                except Exception:
                    pass
            
            if not incident_logs:
                # Try finding in offline logs
                jsonl_files = glob.glob("datasets/sysmon/execution/*.jsonl")
                if jsonl_files:
                    from backend.parsers.jsonl_parser import load_jsonl
                    from backend.parsers.normalizer import normalize_log
                    from backend.correlation.correlator import correlate_events
                    try:
                        raw_logs = load_jsonl(jsonl_files[0])
                        logs = [normalize_log(l, "execution") for l in raw_logs]
                        incident_groups = correlate_events(logs)
                        incident_logs = incident_groups.get(selected_id, [])
                    except Exception:
                        pass
            
            if incident_logs:
                with st.spinner("Executing agent graph to generate full report..."):
                    initial_state = {
                        "logs": incident_logs[:10],
                        "incident_id": selected_id
                    }
                    try:
                        result = app.invoke(initial_state)
                        alert_payload = result.get("output")
                        if alert_payload:
                            alert.update(alert_payload)
                            st.session_state[f"alert_res_{selected_id}"] = alert
                            if mongodb_available:
                                try:
                                    alerts_collection.replace_one(
                                        {"alert_id": selected_id},
                                        alert,
                                        upsert=True
                                    )
                                except Exception:
                                    pass
                    except Exception as e:
                        st.error(f"Reconstruction failed: {e}")
            else:
                st.error("Telemetry logs for this incident could not be found to reconstruct the report.")

        # Visual elements
        severity = alert.get("severity", "Low")
        score = alert.get("risk_score", 0)
        action = alert.get("recommended_action", "Investigate Process")
        summary = alert.get("reasoning_summary", "No reasoning summary available.")
        
        # Color coding for severity card
        sev_color = "#3a3a3c"
        if severity == "Critical":
            sev_color = "#7a1a1a"
        elif severity == "High":
            sev_color = "#8b4500"
        elif severity == "Medium":
            sev_color = "#8b7500"
        elif severity == "Low":
            sev_color = "#1c5c1c"
            
        st.markdown(f"""
        <div style="background-color: {sev_color}; padding: 15px; border-radius: 8px; margin-bottom: 20px;">
            <h4 style="margin: 0; color: white;">Incident ID: {selected_id}</h4>
            <p style="margin: 5px 0 0 0; color: #f0f2f6;">
                <b>Severity:</b> {severity} | <b>Risk Score:</b> {score}/100
            </p>
        </div>
        """, unsafe_allow_html=True)
        
        st.warning(f"**Recommended Action:** `{action}`")
        st.info(f"**Reasoning Summary:**\n{summary}")
        
        # MITRE ATT&CK Info
        techs = alert.get("mitre_techniques", [])
        tactics = alert.get("mitre_tactics", [])
        st.markdown("#### MITRE ATT&CK Alignment")
        st.write(f"**Techniques:** {', '.join(techs) if techs else 'None matched'}")
        st.write(f"**Tactics:** {', '.join(tactics) if tactics else 'None matched'}")
        
        # AI Analyst Report Preview
        st.markdown("#### 🤖 AI SOC Analyst Report Preview")
        llm_report_text = alert.get("llm_report", "No analyst report text has been generated.")
        st.markdown(llm_report_text)
        
        # Dynamic PDF Generation and Download
        st.markdown("---")
        st.markdown("### 📄 PDF Document Export")
        
        # Generate Button
        pdf_filename = f"report_{selected_id}.pdf"
        
        generate_btn = st.button("Generate Dynamic PDF Report", type="primary", use_container_width=True)
        
        if generate_btn:
            with st.spinner("Generating PDF report via ReportLab..."):
                try:
                    # Run generate_pdf with our new signature
                    generate_pdf(alert, pdf_filename)
                    st.success(f"PDF Investigation Report generated successfully as `{pdf_filename}`!")
                    
                    with open(pdf_filename, "rb") as f:
                        st.download_button(
                            label="⬇️ Download PDF Report",
                            data=f,
                            file_name=pdf_filename,
                            mime="application/pdf",
                            use_container_width=True
                        )
                except Exception as e:
                    st.error(f"Error generating PDF report: {e}")
                    
        # Check if already exists from previous generation in the current session
        elif Path(pdf_filename).exists():
            with open(pdf_filename, "rb") as f:
                st.download_button(
                    label="⬇️ Download Generated PDF Report",
                    data=f,
                    file_name=pdf_filename,
                    mime="application/pdf",
                    use_container_width=True
                )
    else:
        st.info("Select an investigation report from the list to preview details and download.")