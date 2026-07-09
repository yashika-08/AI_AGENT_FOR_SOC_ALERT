import os
import sys
import glob
import streamlit as st
import pandas as pd
from collections import defaultdict

# Add root folder to sys.path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from frontend.utils.db import logs_collection
from backend.correlation.correlator import correlate_events
from backend.mitre.mitre_mapper import map_to_mitre

st.set_page_config(page_title="MITRE ATT&CK Dashboard", layout="wide")
st.title("🛡️ MITRE ATT&CK Dashboard")

# Load logs
logs = []
mongodb_available = True
try:
    logs = list(logs_collection.find({}, {"_id": 0}))
except Exception:
    mongodb_available = False

if not logs:
    jsonl_files = glob.glob("datasets/sysmon/**/*.jsonl", recursive=True)
    if jsonl_files:
        from backend.parsers.jsonl_parser import load_jsonl
        from backend.parsers.normalizer import normalize_log
        for file_path in jsonl_files:
            category = os.path.basename(os.path.dirname(file_path))
            raw_logs = load_jsonl(file_path)
            if raw_logs:
                logs.extend([normalize_log(l, category) for l in raw_logs])

if not logs:
    st.error("No log database or raw logs found in the workspace directory.")
    st.stop()

# Correlate into incidents
incident_groups = correlate_events(logs)

# Data Processing
technique_counts = defaultdict(int)
technique_meta = {}
tactic_counts = defaultdict(int)

# Map and Dedupe per incident
for incident_id, events in incident_groups.items():
    incident_techniques = set()
    for event in events:
        mitre_info = map_to_mitre(event)
        tech_id = mitre_info.get("technique_id")
        
        if tech_id and tech_id != "Unknown":
            # Store metadata
            if tech_id not in technique_meta:
                technique_meta[tech_id] = {
                    "name": mitre_info.get("technique_name"),
                    "tactic": mitre_info.get("tactic")
                }
            incident_techniques.add(tech_id)
            
    # Aggregate per incident
    for tech_id in incident_techniques:
        technique_counts[tech_id] += 1
        tactic_counts[technique_meta[tech_id]["tactic"]] += 1

# Header Metrics Row
col1, col2, col3 = st.columns(3)
col1.metric("Total Incidents Analyzed", len(incident_groups))
col2.metric("Total Unique Techniques Triggered", len(technique_counts))
col3.metric("Total Tactics with ≥1 Hit", len(tactic_counts))

st.markdown("---")
st.subheader("ATT&CK Matrix")
st.markdown("Click on a technique cell to jump to incidents containing it.")

# Prepare Data for Heatmap
tactics = ["Execution", "Credential Access", "Discovery", "Persistence", "Lateral Movement"]
tactic_to_techniques = {t: [] for t in tactics}

for tech_id, count in technique_counts.items():
    meta = technique_meta[tech_id]
    tactic = meta["tactic"]
    # Handle slight tactic name differences (e.g. "Credential Access" vs "Credential access")
    # For robust matching, we normalize.
    normalized_tactic = tactic.title()
    if normalized_tactic in tactic_to_techniques:
         tactic_to_techniques[normalized_tactic].append({
             "id": tech_id,
             "name": meta["name"],
             "count": count
         })

# Sort techniques inside each tactic by count descending
for t in tactics:
    tactic_to_techniques[t].sort(key=lambda x: x["count"], reverse=True)

max_rows = max([len(v) for v in tactic_to_techniques.values()]) if tactic_counts else 0

if max_rows > 0:
    max_count_overall = max(technique_counts.values())
    
    # Generate custom HTML matrix
    html = '<div style="display: flex; gap: 10px; width: 100%; font-family: sans-serif;">'
    
    for tactic in tactics:
        html += '<div style="flex: 1; display: flex; flex-direction: column; gap: 5px;">'
        # Tactic Header
        html += f'''<div style="background-color: #f8f9fa; padding: 15px 10px; font-weight: bold; 
            font-size: 1.1em; border-radius: 4px; margin-bottom: 5px;">
    {tactic}
</div>'''
        
        # Rows
        for row in range(max_rows):
            if row < len(tactic_to_techniques[tactic]):
                tech = tactic_to_techniques[tactic][row]
                count = tech["count"]
                
                # Determine colors based on intensity
                intensity = count / max_count_overall if max_count_overall > 0 else 0
                
                if intensity > 0.75:
                    bg_color, text_color = "#572517", "#ffffff"
                elif intensity > 0.5:
                    bg_color, text_color = "#a74424", "#ffffff"
                elif intensity > 0.25:
                    bg_color, text_color = "#eba07e", "#000000"
                else:
                    bg_color, text_color = "#fce8e2", "#000000"
                
                border = "none"
                # Using target="_top" so Streamlit navigates at top window level (since markdown renders inside an iframe sometimes, but Streamlit handles raw html within the same DOM)
                # Actually, standard Streamlit HTML markdown is rendered directly in the DOM, so _self works.
                html += f'''<a href="incidents?technique_id={tech['id']}" target="_self" style="text-decoration: none;">
    <div style="background-color: {bg_color}; color: {text_color}; padding: 12px; 
                border-radius: 4px; border: {border}; min-height: 80px; 
                transition: transform 0.1s ease, box-shadow 0.1s ease;"
         onmouseover="this.style.transform='scale(1.02)'; this.style.boxShadow='0 4px 8px rgba(0,0,0,0.1)';" 
         onmouseout="this.style.transform='scale(1)'; this.style.boxShadow='none';">
        <div style="font-weight: bold; font-size: 1.05em; margin-bottom: 4px;">{tech['id']}</div>
        <div style="font-size: 0.9em; opacity: 0.9;">{tech['name']} · {count}</div>
    </div>
</a>'''
            else:
                # Empty / No Hits cell
                html += '''<div style="background-color: #fcfcfc; padding: 12px; border-radius: 4px; 
            border: 1px dashed #dddddd; min-height: 80px; display: flex; 
            align-items: center; justify-content: center;">
    <span style="color: #bbbbbb; font-size: 0.9em;">No hits</span>
</div>'''
                
        html += '</div>'
    
    html += '</div>'
    
    # Legend
    html += '''<div style="margin-top: 25px; display: flex; align-items: center; gap: 10px; font-family: sans-serif; font-size: 0.9em; color: #555;">
    <span>Cell shade = incident count</span>
    <div style="display: flex; gap: 4px;">
        <div style="width: 20px; height: 20px; background-color: #fce8e2; border-radius: 2px;"></div>
        <div style="width: 20px; height: 20px; background-color: #eba07e; border-radius: 2px;"></div>
        <div style="width: 20px; height: 20px; background-color: #a74424; border-radius: 2px;"></div>
        <div style="width: 20px; height: 20px; background-color: #572517; border-radius: 2px;"></div>
    </div>
    <span>low → high</span>
</div>'''
    
    st.markdown(html, unsafe_allow_html=True)

else:
    st.info("No MITRE techniques detected in the current logs.")

st.markdown("---")
st.subheader("Technique Detail Table")

if technique_counts:
    table_data = []
    for tech_id, count in technique_counts.items():
        meta = technique_meta[tech_id]
        table_data.append({
            "Technique ID": tech_id,
            "Name": meta["name"],
            "Tactic": meta["tactic"],
            "Incident Count": count
        })
    
    df_techniques = pd.DataFrame(table_data)
    # Sort by incident count descending
    df_techniques = df_techniques.sort_values("Incident Count", ascending=False)
    
    st.dataframe(
        df_techniques,
        width="stretch",
        hide_index=True
    )
