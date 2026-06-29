import streamlit as st
import pandas as pd

from utils.db import (
    logs_collection
)

logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(100)
)

df = pd.DataFrame(logs)

st.title("🚨 Incident Explorer")

st.dataframe(
    df,
    use_container_width=True
)