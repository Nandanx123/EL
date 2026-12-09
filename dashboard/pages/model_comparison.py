"""
dashboard/pages/model_comparison.py
-------------------------------------
Streamlit multipage stub — Model Comparison page.

Displays side-by-side performance metrics for RF, XGBoost, and LSTM
loaded from models/*_metrics.json artefacts.
"""
import json
import os

import streamlit as st
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from src.utils.auth import require_login, render_account_sidebar
from dashboard.theme import apply_soc_theme

st.set_page_config(
    page_title="Model Validation | SentinelX", page_icon="📊", layout="wide"
)
apply_soc_theme()
require_login()
render_account_sidebar()
st.title("📊 Model Validation")
st.warning(
    "DEMO METRICS · Synthetic holdout only · not real-network accuracy. Live monitoring uses separate logic.",
    icon="⚠️",
)

MODELS_DIR = os.path.join(ROOT, "models")

METRIC_FILES = {
    "Random Forest": "rf_metrics.json",
    "XGBoost":       "xgb_metrics.json",
    "LSTM":          "lstm_metrics.json",
}

records = []
for model_name, fname in METRIC_FILES.items():
    fpath = os.path.join(MODELS_DIR, fname)
    if os.path.exists(fpath):
        with open(fpath, encoding="utf-8") as fh:
            data = json.load(fh)
        data["Model"] = model_name
        records.append(data)

if records:
    import pandas as pd
    df = pd.DataFrame(records).set_index("Model")
    st.dataframe(df, use_container_width=True)
else:
    st.warning(
        "No model metrics · run notebooks 01–04.",
        icon="⚠️",
    )
