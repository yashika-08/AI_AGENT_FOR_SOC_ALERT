# Streamlit page for incident explorer and AI investigation
import os
import sys
import glob
import json
import streamlit as st
import pandas as pd

# Add root folder to sys.path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from frontend.utils.db import logs_collection, alerts_collection
from backend.correlation.correlator import correlate_events
from backend.agent.graph import app
from backend.mitre.mitre_mapper import map_to_mitre

st.title("🚨 Incident Explorer & AI Investigation Workspace")

# Load logs (support local offline mock logs if MongoDB is not available)
logs = []
mongodb_available = True
try:
    logs = list(logs_collection.find({}, {"_id": 0}))
except Exception:
    mongodb_available = False

if not logs:
    # Attempt to load from offline jsonl files
    jsonl_files = glob.glob("datasets/sysmon/execution/*.jsonl")
    if jsonl_files:
        from backend.parsers.jsonl_parser import load_jsonl
        from backend.parsers.normalizer import normalize_log
        raw_logs = load_jsonl(jsonl_files[0])
        logs = [normalize_log(l, "execution") for l in raw_logs]

if not logs:
    st.error("No log database or raw logs found in the workspace directory.")
    st.stop()

# Correlate logs
incident_groups = correlate_events(logs)

# Layout: Split Screen
col_left, col_right = st.columns([1, 1.2])

with col_left:
    st.subheader("Incident Explorer")

    # Build incident summary list for sidebar list
    incidents_summary = []
    for key, events in incident_groups.items():
        severities = []
        for event in events:
            ev_id = event.get("event_id")
            if ev_id == 1102:
                severities.append("Medium")
            elif ev_id == 4688:
                severities.append("High")
            else:
                severities.append("Low")

        final_severity = "Low"
        if "High" in severities:
            final_severity = "High"
        elif "Medium" in severities:
            final_severity = "Medium"

        incidents_summary.append({
            "Incident ID": key,
            "Severity": final_severity,
            "Events": len(events),
            "Host": events[0].get("hostname") or "unknown_host",
            "User": events[0].get("username") or "unknown_user",
            "Techniques": list({map_to_mitre(e).get("technique_id") for e in events if map_to_mitre(e).get("technique_id") != "Unknown"})
        })

    df = pd.DataFrame(incidents_summary)

    # Filtering UI
    severity_filter = st.selectbox(
        "Filter by Severity",
        ["All", "High", "Medium", "Low"],
        key="sev_filter"
    )

    technique_filter = st.query_params.get("technique_id")
    if technique_filter:
        st.info(f"Filtering by MITRE Technique: **{technique_filter}**")
        if not df.empty:
            df = df[df["Techniques"].apply(lambda x: technique_filter in x)]

    if severity_filter != "All":
        df = df[df["Severity"] == severity_filter]

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )

    selected_incident_id = st.selectbox(
        "Select Incident ID to Investigate:",
        ["-- Select --"] + list(df["Incident ID"]),
        key="selected_inc"
    )

with col_right:
    st.subheader("AI Agent Investigation Workspace")

    if selected_incident_id == "-- Select --":
        st.info("Select an Incident ID from the list to start the AI analysis.")
    else:
        st.markdown(f"### Incident Details: `{selected_incident_id}`")
        incident_logs = incident_groups[selected_incident_id]

        host = incident_logs[0].get("hostname") or "unknown_host"
        user = incident_logs[0].get("username") or "unknown_user"

        meta_col1, meta_col2, meta_col3 = st.columns(3)
        with meta_col1:
            st.metric("Target Host", host)
        with meta_col2:
            st.metric("Target User", user)
        with meta_col3:
            st.metric("Event Count", len(incident_logs))

        with st.expander("📋 View Raw Telemetry Logs", expanded=False):
            st.json(incident_logs)

        # Look up in alerts collection if already evaluated
        existing_alert = None
        if mongodb_available:
            try:
                existing_alert = alerts_collection.find_one({"alert_id": selected_incident_id})
            except Exception:
                pass

        # Use session state to store live running results
        session_key = f"alert_res_{selected_incident_id}"
        if session_key not in st.session_state:
            st.session_state[session_key] = existing_alert

        trigger_investigation = st.button("🤖 Trigger AI Agent Investigation", type="primary", use_container_width=True)

        if trigger_investigation:
            with st.spinner("Executing LangGraph state machine..."):
                initial_state = {
                    "logs": incident_logs[:10], # Limit to first 10 events for performance
                    "incident_id": selected_incident_id
                }
                result = app.invoke(initial_state)
                alert_payload = result.get("output")

                if alert_payload:
                    st.session_state[session_key] = alert_payload
                    # Save to MongoDB if available
                    if mongodb_available:
                        try:
                            alerts_collection.replace_one(
                                {"alert_id": selected_incident_id},
                                alert_payload,
                                upsert=True
                            )
                        except Exception as db_err:
                            st.warning(f"Could not persist alert in MongoDB: {db_err}")
                else:
                    st.error("Failed to generate alert payload.")

        # Show investigation report details if available in session state
        active_alert = st.session_state[session_key]

        if active_alert:
            st.success("Investigation complete!")

            # Risk and Severity indicators
            score_col1, score_col2 = st.columns(2)
            with score_col1:
                st.metric("Risk Score", f"{active_alert.get('risk_score', 0)}/100")
            with score_col2:
                st.metric("Severity Level", active_alert.get("severity", "Low"))

            # Recommended Action callout
            rec_action = active_alert.get("recommended_action", "Investigate Process")
            st.warning(f"**Recommended Response Action:** `{rec_action}`")

            # Reasoning Summary
            st.info(f"**AI Reasoning Summary:**\n{active_alert.get('reasoning_summary', '')}")

            # Evidence Checklist
            st.markdown("#### Evidence Triggers")
            evidences = active_alert.get("evidence", [])
            for ev in evidences:
                st.markdown(f"- {ev}")

            # MITRE mapping
            st.markdown("#### MITRE ATT&CK Mapping")
            techs = active_alert.get("mitre_techniques", [])
            tactics = active_alert.get("mitre_tactics", [])
            st.write(f"**Techniques:** {', '.join(techs) if techs else 'None matched'}")
            st.write(f"**Tactics:** {', '.join(tactics) if tactics else 'None matched'}")

            # Risk Breakdown Chart
            breakdown = active_alert.get("risk_breakdown", {})
            if breakdown:
                st.markdown("#### Risk Score Factors")
                chart_data = pd.DataFrame({
                    "Risk Factor": list(breakdown.keys()),
                    "Score": list(breakdown.values())
                })
                st.bar_chart(chart_data.set_index("Risk Factor"))

            # Human-in-the-Loop Analyst Decision Feedback Panel
            st.markdown("---")
            st.markdown("#### Human Analyst Action Panel")

            # Quick Action Buttons
            col_approve, col_reject = st.columns(2)
            with col_approve:
                if st.button("✅ Approve", use_container_width=True):
                    active_alert["analyst_decision"] = "approved"
                    st.session_state[session_key] = active_alert
                    if mongodb_available:
                        try:
                            logs_collection.update_one(
                                {"alert_id": selected_incident_id},
                                {"$set": {"analyst_decision": "approved"}}
                            )
                            alerts_collection.update_one(
                                {"alert_id": selected_incident_id},
                                {"$set": {"analyst_decision": "approved"}}
                            )
                            st.success("Incident approved!")
                            st.rerun()
                        except Exception as db_err:
                            st.error(f"Error writing to MongoDB: {db_err}")
                    else:
                        st.info("Incident approved locally (MongoDB offline).")
                        st.rerun()

            with col_reject:
                if st.button("❌ Reject", use_container_width=True):
                    active_alert["analyst_decision"] = "rejected"
                    st.session_state[session_key] = active_alert
                    if mongodb_available:
                        try:
                            logs_collection.update_one(
                                {"alert_id": selected_incident_id},
                                {"$set": {"analyst_decision": "rejected"}}
                            )
                            alerts_collection.update_one(
                                {"alert_id": selected_incident_id},
                                {"$set": {"analyst_decision": "rejected"}}
                            )
                            st.success("Incident rejected!")
                            st.rerun()
                        except Exception as db_err:
                            st.error(f"Error writing to MongoDB: {db_err}")
                    else:
                        st.info("Incident rejected locally (MongoDB offline).")
                        st.rerun()

            current_decision = active_alert.get("analyst_decision") or "Review Pending"

            # Display Visual Verdict Status Badge
            if current_decision == "approved":
                st.success("✅ **Verdict: Approved**")
            elif current_decision == "rejected":
                st.error("❌ **Verdict: Rejected**")
            else:
                st.info(f"📋 **Verdict Status:** `{current_decision}`")

            st.markdown("##### Detailed Verdict:")
            decisions_list = [
                "Review Pending",
                "approved",
                "rejected",
                "Approve - Isolate Host",
                "Approve - Force Password Reset",
                "Approve - Block IP Address",
                "Dismiss - False Positive",
                "Investigating Further"
            ]

            # Find default index
            default_idx = 0
            if current_decision in decisions_list:
                default_idx = decisions_list.index(current_decision)

            new_decision = st.selectbox(
                "Record Analyst Verdict:",
                decisions_list,
                index=default_idx
            )

            save_decision = st.button("Save Analyst Decision")

            if save_decision:
                active_alert["analyst_decision"] = new_decision
                st.session_state[session_key] = active_alert

                if mongodb_available:
                    try:
                        alerts_collection.update_one(
                            {"alert_id": selected_incident_id},
                            {"$set": {"analyst_decision": new_decision}}
                        )
                        st.success(f"Analyst Decision successfully saved as `{new_decision}`!")
                        st.rerun()
                    except Exception as db_err:
                        st.error(f"Error writing to MongoDB: {db_err}")
                else:
                    st.info(f"Analyst Decision updated locally to `{new_decision}` (MongoDB offline).")
                    st.rerun()

        else:
            st.warning("This incident has not been processed by the AI Agent yet.")