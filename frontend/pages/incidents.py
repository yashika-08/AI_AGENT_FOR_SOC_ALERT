import streamlit as st
import pandas as pd

from utils.db import logs_collection

st.title("🚨 Incident Explorer")

# Load logs
logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    )
)

# Correlate incidents
incident_groups = {}

for log in logs:

    hostname = (
        log.get("hostname")
        or "unknown_host"
    )

    username = (
        log.get("username")
        or "unknown_user"
    )

    key = f"{hostname}_{username}"

    if key not in incident_groups:
        incident_groups[key] = []

    incident_groups[key].append(log)

# Build incident table
incidents = []

for incident_id, events in incident_groups.items():

    severities = []

    for event in events:

        event_id = event.get("event_id")

        if event_id == 1102:
            severities.append("Medium")

        elif event_id == 4688:
            severities.append("High")

        else:
            severities.append("Low")

    if "High" in severities:
        final_severity = "High"

    elif "Medium" in severities:
        final_severity = "Medium"

    else:
        final_severity = "Low"

    incidents.append(
        {
            "Incident ID": incident_id,
            "Severity": final_severity,
            "Event Count": len(events),
            "Host": events[0].get("hostname"),
            "User": events[0].get("username")
        }
    )

# Convert to dataframe
df = pd.DataFrame(incidents)

# Severity Filter
severity_filter = st.selectbox(
    "Filter by Severity",
    ["All", "High", "Medium", "Low"]
)

if severity_filter != "All":

    df = df[
        df["Severity"]
        == severity_filter
    ]

st.dataframe(
    df,
    use_container_width=True
)

st.subheader("Summary")

col1, col2, col3 = st.columns(3)

with col1:
    st.metric(
        "Total Incidents",
        len(df)
    )

with col2:
    st.metric(
        "High Severity",
        len(
            df[
                df["Severity"] == "High"
            ]
        )
    )

with col3:
    st.metric(
        "Medium Severity",
        len(
            df[
                df["Severity"] == "Medium"
            ]
        )
    )