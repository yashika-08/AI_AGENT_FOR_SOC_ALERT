import streamlit as st

st.set_page_config(
    page_title="AI SOC Analyst",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI SOC Analyst Assistant")

st.markdown("""
Welcome to the AI-Powered SOC Analyst Platform.

Use the sidebar to navigate between:

- Security Overview
- Incident Explorer
- MITRE ATT&CK Dashboard
- AI Reports
""")