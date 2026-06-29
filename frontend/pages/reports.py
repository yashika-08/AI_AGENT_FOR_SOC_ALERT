import streamlit as st
from pathlib import Path

st.title(
    "📄 Investigation Reports"
)

pdf_path = Path(
    "incident_report.pdf"
)

if pdf_path.exists():

    with open(
        pdf_path,
        "rb"
    ) as file:

        st.download_button(
            "Download Latest Report",
            file,
            file_name="incident_report.pdf",
            mime="application/pdf"
        )

else:

    st.warning(
        "No report found."
    )