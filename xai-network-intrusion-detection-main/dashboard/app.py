"""
SentinelX — Network Security Operations Dashboard
====================================================
Author : Chandra Sekhar Chakraborty
Run    : streamlit run dashboard/app.py
Prereqs: Repository model/data artifacts must exist:
           models/random_forest.pkl
           models/xgboost_model.pkl
           data/processed/scaler.pkl
           data/processed/label_encoder.pkl
           data/processed/feature_names.json
           data/processed/preprocessing_meta.json
           data/shap/consensus_features.json
"""

import os, sys, json, time, warnings, html, hashlib
warnings.filterwarnings("ignore")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from dotenv import load_dotenv

load_dotenv(os.path.join(ROOT, ".env"))

import numpy as np
import pandas as pd
import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import joblib
import shap
from src.utils.live_store import LiveSensorStore
from src.utils.risk import priority_for_flow
from src.utils.live_session import reset_local_live_session
from src.utils.central_sensor_store import CentralSensorStore
from src.utils.sensor_control import SensorControlClient
from src.utils.threat_intel import ThreatIntelService
from src.utils.gemini_triage import GeminiTriageService
from src.utils.session_report import build_live_session_export
from src.utils.auth import require_login, render_account_sidebar
from dashboard.theme import apply_soc_theme

# ── Path setup ────────────────────────────────────────────────────────────────
MODELS_DIR    = os.path.join(ROOT, "models")
DATA_PROC_DIR = os.path.join(ROOT, "data", "processed")
SHAP_DATA_DIR = os.path.join(ROOT, "data", "shap")

# ── Streamlit page config ─────────────────────────────────────────────────────
st.set_page_config(
    page_title="SentinelX | Network Security Operations",
    page_icon="🟢",
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_soc_theme()
current_user = require_login()

# ══════════════════════════════════════════════════════════════════════════════
# LOAD ARTIFACTS  (cached so they load once)
# ══════════════════════════════════════════════════════════════════════════════
@st.cache_resource(show_spinner="Loading models…")
def load_artifacts():
    # Metadata
    with open(os.path.join(DATA_PROC_DIR, "preprocessing_meta.json")) as f:
        meta = json.load(f)
    with open(os.path.join(SHAP_DATA_DIR, "consensus_features.json")) as f:
        shap_meta = json.load(f)

    # The model artifact workflow writes this schema and feature order beside
    # its scaler. preprocessing_meta.json came from a different pipeline and
    # has the final fields in a different order.
    with open(os.path.join(DATA_PROC_DIR, "feature_names.json"), encoding="utf-8") as f:
        feature_cols = json.load(f)
    if len(feature_cols) != 78 or set(feature_cols) != set(meta["feature_cols"]):
        raise ValueError("Model feature schema does not match preprocessing metadata; regenerate consistent artifacts.")
    label_map = {str(k): v for k, v in meta["label_map"].items()}
    n_classes = len(label_map)
    class_names = [label_map[str(i)] for i in range(n_classes)]
    top_features  = shap_meta["top_features"]

    # Models
    rf   = joblib.load(os.path.join(MODELS_DIR, "random_forest.pkl"))
    xgb  = joblib.load(os.path.join(MODELS_DIR, "xgboost_model.pkl"))
    # Scaler + encoder
    scaler = joblib.load(os.path.join(DATA_PROC_DIR, "scaler.pkl"))
    le     = joblib.load(os.path.join(DATA_PROC_DIR, "label_encoder.pkl"))

    # Keep model predictions available if a SHAP/library-version mismatch
    # prevents constructing an explainer (XGBoost 3.1+ uses vector base_score).
    explainer_errors = {}
    try:
        rf_explainer = shap.TreeExplainer(rf)
    except Exception as exc:
        rf_explainer = None
        explainer_errors["Random Forest"] = str(exc)
    try:
        xgb_explainer = shap.TreeExplainer(xgb)
    except Exception as exc:
        xgb_explainer = None
        explainer_errors["XGBoost"] = str(exc)

    return {
        "feature_cols":  feature_cols,
        "n_classes":     n_classes,
        "class_names":   class_names,
        "top_features":  [f for f in top_features if f in feature_cols],
        "training_data_notice": "Synthetic training data · live-network accuracy unverified.",
        "rf":   rf,   "xgb":  xgb,
        "scaler": scaler, "le": le,
        "rf_explainer":  rf_explainer,
        "xgb_explainer": xgb_explainer,
        "explainer_errors": explainer_errors,
    }

# ══════════════════════════════════════════════════════════════════════════════
# TRAFFIC SIMULATOR
# ══════════════════════════════════════════════════════════════════════════════
@st.cache_data(show_spinner=False)
def load_test_pool():
    """Load a test CSV or the committed synthetic NumPy test split."""
    path = os.path.join(DATA_PROC_DIR, "test.csv")
    if os.path.exists(path):
        try:
            df = pd.read_csv(path)
            if len(df.columns) > 1 and not df.empty:
                return df
        except (pd.errors.ParserError, UnicodeDecodeError):
            pass
    try:
        feature_path = os.path.join(DATA_PROC_DIR, "X_test.npz")
        with np.load(feature_path) as packed:
            key = "X" if "X" in packed.files else packed.files[0]
            values = packed[key]
        labels = np.load(os.path.join(DATA_PROC_DIR, "y_test.npy"))
        with open(os.path.join(DATA_PROC_DIR, "feature_names.json"), encoding="utf-8") as fh:
            feature_names = json.load(fh)
        if values.ndim != 2 or values.shape[1] != len(feature_names):
            return None
        df = pd.DataFrame(values, columns=feature_names)
        if len(labels) == len(df):
            df["label"] = labels
        return df
    except (OSError, ValueError, IndexError):
        return None

def simulate_flow(pool_df, feature_cols, rng):
    """Draw a random flow from the test pool and add slight noise."""
    row = pool_df.sample(1, random_state=int(rng.integers(0, 999999))).iloc[0]
    X = row[feature_cols].values.astype(np.float32)
    # Add tiny noise so repeated flows look different
    X = np.clip(X + rng.normal(0, 0.005, size=X.shape), 0, 1)
    true_label = int(row["label"]) if "label" in row else -1
    return X, true_label

def predict_and_explain(X, model_name, artifacts):
    """Run inference + SHAP for one flow. Returns (pred_class, confidence, shap_vals_top20)."""
    fc      = artifacts["feature_cols"]
    top_f   = artifacts["top_features"]
    top_idx = [fc.index(f) for f in top_f if f in fc]
    X_row   = X.reshape(1, -1)

    if model_name == "Random Forest":
        proba  = artifacts["rf"].predict_proba(X_row)[0]
        pred   = int(np.argmax(proba))
        conf   = float(proba[pred])
        if artifacts["rf_explainer"] is None:
            return pred, conf, None, []
        try:
            sv_raw = artifacts["rf_explainer"].shap_values(X_row)
            sv = np.stack([v[0] for v in sv_raw], axis=-1)
            sv_top = sv[top_idx, pred]
        except Exception:
            return pred, conf, None, []
    elif model_name == "XGBoost":
        proba  = artifacts["xgb"].predict_proba(X_row)[0]
        pred   = int(np.argmax(proba))
        conf   = float(proba[pred])
        if artifacts["xgb_explainer"] is None:
            return pred, conf, None, []
        try:
            sv_raw = artifacts["xgb_explainer"].shap_values(X_row)
            if isinstance(sv_raw, list):
                sv = np.stack([v[0] for v in sv_raw], axis=-1)
            else:
                sv_array = np.asarray(sv_raw)
                sv = sv_array[0] if sv_array.ndim == 3 else sv_array
                if sv.ndim == 1:
                    sv = sv[:, np.newaxis]
            sv_top = sv[top_idx, min(pred, sv.shape[1] - 1)]
        except Exception:
            return pred, conf, None, []
    else:  # LSTM fallback to XGBoost SHAP
        proba  = artifacts["xgb"].predict_proba(X_row)[0]
        pred   = int(np.argmax(proba))
        conf   = float(proba[pred])
        sv_raw = artifacts["xgb_explainer"].shap_values(X_row)
        if isinstance(sv_raw, list):
            sv  = np.stack([v[0] for v in sv_raw], axis=-1)
        else:
            sv  = sv_raw[0, :, np.newaxis]
        sv_top = sv[top_idx, min(pred, sv.shape[1]-1)]

    return pred, conf, sv_top, [fc[i] for i in top_idx]

# ══════════════════════════════════════════════════════════════════════════════
# PLOTLY HELPERS
# ══════════════════════════════════════════════════════════════════════════════
ATTACK_COLORS = {
    "BENIGN":          "#62ff8b",
    "DDoS":            "#ff6475",
    "PortScan":        "#74baff",
    "Bot":             "#bc8cff",
    "Infiltration":    "#ffa657",
    "Web Attack":      "#d29922",
    "Brute Force":     "#ff7b72",
    "DoS Hulk":        "#f0883e",
    "DoS GoldenEye":   "#e3b341",
    "DoS Slowloris":   "#3fb950",
    "DoS Slowhttptest":"#56d364",
    "SSH-Patator":     "#79c0ff",
    "FTP-Patator":     "#a5d6ff",
    "Heartbleed":      "#ff6e96",
}
DEFAULT_COLOR = "#8aa291"

DARK_LAYOUT = dict(
    paper_bgcolor="#050907", plot_bgcolor="#0a120d",
    font=dict(color="#dff5e4", family="Inter, Segoe UI, sans-serif", size=11),
    margin=dict(l=8, r=8, t=36, b=8),
    xaxis=dict(gridcolor="#193323", zerolinecolor="#28563a"),
    yaxis=dict(gridcolor="#193323", zerolinecolor="#28563a"),
)


def dark_layout(**overrides):
    """Merge chart-specific settings before passing them to Plotly."""
    return {**DARK_LAYOUT, **overrides}

def waterfall_chart(sv_top, feat_names, pred_class_name, base_val=0.0):
    n = min(15, len(sv_top))
    order = np.argsort(np.abs(sv_top))[::-1][:n]
    vals  = sv_top[order]
    names = [feat_names[i][:28] for i in order]
    colors = ["#62ff8b" if v > 0 else "#ff6475" for v in vals]

    fig = go.Figure(go.Bar(
        x=vals, y=names, orientation="h",
        marker_color=colors, marker_line_width=0,
        text=[f"{v:+.4f}" for v in vals],
        textposition="outside", textfont=dict(size=9),
    ))
    fig.update_layout(**dark_layout(
        title=dict(text=f"SHAP Waterfall — <b>{pred_class_name}</b>", font=dict(size=12, color="#62ff8b")),
        height=420,
        yaxis=dict(autorange="reversed", gridcolor="#28563a"),
        xaxis_title="SHAP value",
        bargap=0.3,
    ))
    return fig

def timeline_chart(history_df):
    if history_df.empty:
        return go.Figure(layout={**DARK_LAYOUT, "height": 220})
    fig = go.Figure()
    for cls in history_df["class_name"].unique():
        sub = history_df[history_df["class_name"] == cls]
        fig.add_trace(go.Scatter(
            x=sub["ts"], y=[cls]*len(sub),
            mode="markers",
            marker=dict(
                color=ATTACK_COLORS.get(cls, DEFAULT_COLOR),
                size=10, symbol="circle",
                line=dict(width=1, color="#050907")
            ),
            name=cls,
        ))
    fig.update_layout(**dark_layout(
        title=dict(text="Attack Timeline", font=dict(size=12, color="#62ff8b")),
        height=260,
        showlegend=False,
        yaxis=dict(gridcolor="#102017"),
        xaxis_title="Time",
    ))
    return fig

def donut_chart(counts_df):
    if counts_df.empty:
        return go.Figure(layout={**DARK_LAYOUT, "height": 280})
    fig = go.Figure(go.Pie(
        labels=counts_df["class"], values=counts_df["count"],
        hole=0.55,
        marker=dict(colors=[ATTACK_COLORS.get(c, DEFAULT_COLOR) for c in counts_df["class"]],
                    line=dict(color="#050907", width=2)),
        textinfo="label+percent",
        textfont=dict(size=9),
        hovertemplate="<b>%{label}</b><br>Count: %{value}<br>%{percent}<extra></extra>",
    ))
    fig.update_layout(**dark_layout(
        title=dict(text="Traffic Distribution", font=dict(size=12, color="#62ff8b")),
        height=300,
        legend=dict(font=dict(size=8), bgcolor="rgba(0,0,0,0)"),
        margin=dict(l=4, r=4, t=36, b=4),
    ))
    return fig

def top_features_bar(sv_top, feat_names):
    order = np.argsort(np.abs(sv_top))[::-1][:12]
    vals  = np.abs(sv_top[order])
    names = [feat_names[i][:22] for i in order]
    fig = go.Figure(go.Bar(
        x=vals, y=names, orientation="h",
        marker=dict(
            color=vals, colorscale="teal",
            line=dict(width=0)
        ),
        text=[f"{v:.4f}" for v in vals],
        textposition="outside", textfont=dict(size=8),
    ))
    fig.update_layout(**dark_layout(
        title=dict(text="Top Feature Importances (|SHAP|)", font=dict(size=11, color="#62ff8b")),
        height=340,
        yaxis=dict(autorange="reversed"),
        xaxis_title="|SHAP value|",
        bargap=0.25,
    ))
    return fig

def confidence_gauge(conf, pred_class_name):
    color = ATTACK_COLORS.get(pred_class_name, DEFAULT_COLOR)
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=conf * 100,
        number=dict(suffix="%", font=dict(size=28, color=color)),
        gauge=dict(
            axis=dict(range=[0, 100], tickcolor="#8aa291", tickfont=dict(size=9)),
            bar=dict(color=color, thickness=0.25),
            bgcolor="#0a120d",
            bordercolor="#28563a",
            steps=[
                dict(range=[0,  50], color="#0e1912"),
                dict(range=[50, 80], color="#102017"),
                dict(range=[80,100], color="#102017"),
            ],
            threshold=dict(line=dict(color=color, width=3), thickness=0.75, value=conf*100),
        ),
        title=dict(text="Confidence", font=dict(size=11, color="#8aa291")),
    ))
    fig.update_layout(**dark_layout(
        height=200,
        margin=dict(l=16, r=16, t=32, b=8),
    ))
    return fig

# ══════════════════════════════════════════════════════════════════════════════
# SESSION STATE
# ══════════════════════════════════════════════════════════════════════════════
def init_state():
    defaults = dict(
        running=False,
        history=[],         # list of dicts: ts, pred, conf, class_name, true_label
        sv_top=None,
        sv_feat_names=None,
        last_pred=None,
        last_conf=None,
        last_class=None,
        total=0, attacks=0, tp=0, fp=0,
        rng=np.random.default_rng(42),
    )
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

init_state()


@st.cache_resource
def get_live_store(root: str) -> tuple[LiveSensorStore, bool, str]:
    if os.getenv("SENTINELX_CENTRAL_MODE", "0").strip() == "1":
        return CentralSensorStore(root), False, "Central shared feeds are retained across dashboard restarts."
    store = LiveSensorStore(root)
    try:
        reset = reset_local_live_session(root, store=store)
    except OSError as exc:
        return store, False, f"Could not clear the prior local capture files: {exc}"
    if reset:
        return store, True, "Previous local flows, incidents, counters, and capture files were cleared."
    return store, False, "A sensor capture is active; existing live data was kept to avoid interrupting it. Stop capture, restart the dashboard, then start a fresh capture."


live_store, live_session_reset, live_session_message = get_live_store(ROOT)


@st.cache_resource
def get_sensor_client(root: str) -> SensorControlClient:
    return SensorControlClient(root)


sensor_client = get_sensor_client(ROOT)


@st.cache_resource
def get_threat_intel(root: str) -> ThreatIntelService:
    return ThreatIntelService(root)


threat_intel = get_threat_intel(ROOT)


@st.cache_resource
def get_gemini_triage(root: str) -> GeminiTriageService:
    return GeminiTriageService(root)


gemini_triage = get_gemini_triage(ROOT)

# ══════════════════════════════════════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════════════════════════════════════
with st.sidebar:
    st.markdown("## SENTINELX")
    render_account_sidebar()
    live_enabled = os.getenv("SENTINELX_ENABLE_LIVE_CAPTURE", "0").strip() == "1"
    traffic_sources = ["Simulation"] + (["Shared live monitor"] if live_enabled else [])
    source_mode = st.radio(
        "Traffic source", traffic_sources, horizontal=True,
        index=1 if live_enabled else 0,
        format_func=lambda value: "Demo data" if value == "Simulation" else "Live monitor",
    )
    if not live_enabled:
        st.caption("LIVE CAPTURE DISABLED")
    if source_mode == "Shared live monitor":
        st.session_state.running = False
    if source_mode == "Simulation":
        st.markdown("<div class='section-hdr'>Model</div>", unsafe_allow_html=True)
        model_choice = st.selectbox("Active Model", ["Random Forest", "XGBoost"],
                                     label_visibility="collapsed")
    else:
        model_choice = "Random Forest"

    if source_mode == "Simulation":
        st.markdown("<div class='section-hdr'>Demo rate</div>", unsafe_allow_html=True)
        speed = st.slider("Flows per batch", 1, 10, 3, label_visibility="collapsed")
        delay = st.slider("Delay (seconds)", 0.2, 3.0, 0.8, step=0.1, label_visibility="collapsed")
    else:
        speed, delay = 1, 1.0

    if source_mode == "Simulation":
        st.markdown("<div class='section-hdr'>Event filters</div>", unsafe_allow_html=True)
        show_benign = st.checkbox("Show BENIGN traffic", value=False)
        conf_threshold = st.slider("Min confidence to alert", 0.0, 1.0, 0.5, step=0.05)
    else:
        show_benign, conf_threshold = True, 0.0

    start_btn = stop_btn = reset_btn = False
    if source_mode == "Simulation":
        st.divider()
        col_a, col_b = st.columns(2)
        with col_a:
            start_btn = st.button("▶ Start", use_container_width=True, type="primary")
        with col_b:
            stop_btn = st.button("⏹ Stop", use_container_width=True, disabled=not st.session_state.running)
        st.divider()
        reset_btn = st.button("🔄 Reset Simulation", use_container_width=True)
    else:
        sidebar_snapshot = live_store.snapshot(limit=100)
        sidebar_status = sidebar_snapshot.get("status", {})
        sidebar_state = str(sidebar_status.get("state", "stopped")).upper()
        state_class = "sidebar-ops-live" if sidebar_state == "CAPTURING" else "sidebar-ops-idle"
        interface_label = str(sidebar_status.get("interface") or "Not selected")
        operations_tab, display_tab, guide_tab = st.tabs(["OPS", "VIEW", "GUIDE"])
        with operations_tab:
            st.markdown(
                "<div class='sidebar-ops'>"
                "<div class='sidebar-ops-title'>Sensor status</div>"
                f"<div class='sidebar-ops-state {state_class}'>● {html.escape(sidebar_state)}</div>"
                "<div class='sidebar-ops-grid'>"
                f"<div class='sidebar-ops-cell'><div class='sidebar-ops-label'>Packets</div><div class='sidebar-ops-value'>{int(sidebar_status.get('packets') or 0):,}</div></div>"
                f"<div class='sidebar-ops-cell'><div class='sidebar-ops-label'>Flows</div><div class='sidebar-ops-value'>{int(sidebar_status.get('flows_total') or 0):,}</div></div>"
                f"<div class='sidebar-ops-cell'><div class='sidebar-ops-label'>Review</div><div class='sidebar-ops-value'>{int(sidebar_status.get('alert_flows') or 0):,}</div></div>"
                f"<div class='sidebar-ops-cell'><div class='sidebar-ops-label'>Incidents</div><div class='sidebar-ops-value'>{int(sidebar_status.get('correlated_incidents') or 0):,}</div></div>"
                "</div>"
                f"<div class='sidebar-checklist'><span>HOST</span> {html.escape(interface_label)}</div>"
                "</div>",
                unsafe_allow_html=True,
            )
            if st.button("↻ Refresh sensor status", use_container_width=True):
                st.rerun()
        with display_tab:
            live_feed_limit = st.select_slider("Flow rows in view", options=[100, 250, 500], value=500)
            live_auto_refresh = st.toggle("Auto-refresh live view", value=False)
            st.caption("Auto-refresh redraws the full dashboard. Leave it off for a stable view and use Refresh sensor status when you want new data.")
        with guide_tab:
            st.markdown("<div class='section-hdr'>Operator sequence</div>", unsafe_allow_html=True)
            st.markdown("**01 · Adapter**  Select the active Wi-Fi or Ethernet interface in Sensor control.\n\n**02 · Capture**  Start capture and wait for completed flows.\n\n**03 · Triage**  Review High, Critical, and Needs review items.\n\n**04 · Investigate**  Open a flow to inspect risk factors, model scores, and XAI evidence.")
            st.caption("Only monitor traffic you are authorized to inspect.")
    


if start_btn:
    st.session_state.running = True
if stop_btn:
    st.session_state.running = False
if reset_btn:
    for k in ["history","sv_top","sv_feat_names","last_pred","last_conf",
              "last_class","total","attacks","tp","fp"]:
        st.session_state[k] = [] if k == "history" else None if "last" in k or "sv" in k else 0
    st.session_state.running = False
    st.session_state.rng = np.random.default_rng(42)
    st.rerun()

# ══════════════════════════════════════════════════════════════════════════════
# LOAD ARTIFACTS
# ══════════════════════════════════════════════════════════════════════════════
try:
    artifacts = load_artifacts()
    pool_df   = load_test_pool()
    data_ok   = pool_df is not None
except Exception as e:
    st.error(f"Model/data artifacts unavailable: {e}", icon="🚨")
    st.stop()

# ══════════════════════════════════════════════════════════════════════════════
# HEADER
# ══════════════════════════════════════════════════════════════════════════════
live_active = source_mode == "Shared live monitor"
sensor_snapshot = live_store.snapshot(limit=live_feed_limit) if live_active else None
sensor_status = sensor_snapshot["status"] if sensor_snapshot else {}
sensor_running = sensor_status.get("state") == "capturing"
threat_intel_status = threat_intel.status()
gemini_status = gemini_triage.status()
response_status: dict = {}
# A button-triggered Gemini call finishes just before Streamlit reruns the
# script. Keep its short notification for that next render, rather than losing
# it during the rerun that displays the result panel.
pending_gemini_notice = st.session_state.pop("gemini_pending_notice", None)
if pending_gemini_notice:
    st.toast(str(pending_gemini_notice), icon="🤖")
if live_active and sensor_snapshot:
    # Query external reputation only for the highest-priority model alerts.
    # This limits API usage and avoids sending routine traffic metadata out.
    candidates = [
        flow for flow in sensor_snapshot.get("flows", [])
        if priority_for_flow(flow) in {"High", "Critical"}
        and str(flow.get("model_verdict", "")) == "Likely attack"
    ]
    reputation_by_destination = threat_intel.enrich_high_risk_flows(candidates)
    for flow in sensor_snapshot.get("flows", []):
        destination = str(flow.get("destination", ""))
        if destination in reputation_by_destination:
            flow["threat_intel"] = reputation_by_destination[destination]
            reputation = flow["threat_intel"]
            if reputation.get("verdict") == "malicious":
                alert_key = f"{destination}:{reputation.get('checked_at', '')}"
                seen = st.session_state.setdefault("threat_intel_alerts_seen", set())
                if alert_key not in seen:
                    st.toast(f"Threat-intelligence alert: {destination} is reported malicious.", icon="🚨")
                    seen.add(alert_key)
    gemini_results = gemini_triage.triage_high_risk_flows(sensor_snapshot.get("flows", []))
    for index, result in gemini_results.items():
        flow = sensor_snapshot["flows"][index]
        flow["gemini_triage"] = result
        if result.get("state") == "ready":
            alert_key = f"gemini:{index}:{result.get('checked_at', '')}"
            seen = st.session_state.setdefault("gemini_alerts_seen", set())
            if alert_key not in seen:
                assessment = str(result.get("assessment", "insufficient_evidence")).replace("_", " ").upper()
                if result.get("assessment") == "likely_malicious":
                    st.toast(f"Gemini AI triage: {assessment} — investigate this flow.", icon="🚨")
                elif result.get("assessment") == "suspicious":
                    st.toast("Gemini AI triage: SUSPICIOUS — analyst review recommended.", icon="⚠️")
                else:
                    st.toast(f"Gemini AI triage completed: {assessment}.", icon="🤖")
                st.session_state["gemini_last_auto_result"] = result
                seen.add(alert_key)
system_status = "CAPTURING" if sensor_running else ("DEMO RUNNING" if st.session_state.running and source_mode == "Simulation" else sensor_status.get("state", "READY").upper() if live_active else "READY")
mode_label = "LIVE NETWORK MONITOR" if live_active else f"DEMO MODE · {model_choice.upper()}"
status_color = "#62ff8b" if sensor_running or (st.session_state.running and source_mode == "Simulation") else "#8aa291"
st.markdown(
    f"<div class='brand-header'><div class='brand-left'><div class='brand-mark'>SX</div><div>"
    f"<div class='brand-title'>SENTINELX</div><div class='brand-subtitle'>{mode_label}</div></div></div>"
    f"<div class='brand-status'><span class='status-chip'><span class='status-dot' style='color:{status_color}'>●</span> {system_status}</span></div></div>",
    unsafe_allow_html=True,
)
if live_active:
    classifier_status = {}
    with st.container(border=True):
        st.subheader("Sensor control")
        if os.getenv("SENTINELX_CENTRAL_MODE", "0").strip() == "1":
            sensors = sensor_snapshot.get("sensors", [])
            if sensors:
                for sensor in sensors:
                    is_admin = bool(current_user and current_user.get("role") == "admin")
                    is_owner = bool(current_user and sensor.get("owner_username") and current_user.get("username", "").casefold() == sensor["owner_username"].casefold())
                    can_control = is_admin or is_owner
                    with st.container(border=True):
                        status_col, detail_col = st.columns([3, 2])
                        with status_col:
                            st.markdown(f"### {sensor['name']}")
                            st.caption(f"{sensor['state'].upper()} · {sensor.get('owner_username') or 'Admin controlled'}")
                        with detail_col:
                            st.metric("Packets", f"{int(sensor.get('packets') or 0):,}")
                            st.caption(f"{int(sensor.get('flows_total') or 0):,} completed flows")
                        if not can_control:
                            st.caption("Owner or admin controls")
                            continue
                        if not sensor.get("online"):
                            st.warning("Sensor offline · start the host agent")
                            continue
                        choices = sensor.get("interfaces", [])
                        if not choices:
                            st.warning("No interfaces reported")
                            continue
                        left, right = st.columns([3, 1])
                        with left:
                            selected = st.selectbox("Capture interface", choices, key=f"central-interface-{sensor['sensor_id']}")
                        with right:
                            st.write("")
                            if sensor["state"] in {"starting", "capturing"}:
                                if st.button("Stop capture", key=f"central-stop-{sensor['sensor_id']}", use_container_width=True):
                                    try:
                                        live_store.enqueue_command(sensor["sensor_id"], "stop")
                                        st.success("Stop requested")
                                    except ValueError as exc:
                                        st.error(str(exc))
                            elif st.button("Start capture", key=f"central-start-{sensor['sensor_id']}", type="primary", use_container_width=True):
                                try:
                                    live_store.enqueue_command(sensor["sensor_id"], "start", selected)
                                    st.success("Start requested")
                                except ValueError as exc:
                                    st.error(str(exc))
            else:
                st.info("No sensors online")
                if current_user and current_user.get("role") == "admin":
                    st.caption("Register a host sensor")
                    st.code('.\\.venv\\Scripts\\python.exe scripts\\manage_sensors.py create --name "Office sensor" --owner "analyst_username"', language="powershell")
            st.caption("HOST-VISIBLE TRAFFIC")
        else:
            try:
                agent_status = sensor_client.status()
                interfaces = sensor_client.interfaces()
                classifier_status = agent_status.get("live_classifier", {})
                if classifier_status.get("available"):
                    st.caption("MODEL · " + " / ".join(classifier_status.get("classes", [])))
                    if classifier_status.get("validation_status") != "passed":
                        with st.expander("Model validation · details"):
                            accuracy = classifier_status.get("benchmark_accuracy")
                            macro_f1 = classifier_status.get("benchmark_macro_f1")
                            if accuracy is not None and macro_f1 is not None:
                                validation_mode = classifier_status.get("validation_mode")
                                scope = "grouped rows; capture files may overlap" if validation_mode == "grouped" else "held-out capture rows"
                                st.caption(
                                    f"{scope} · accuracy {float(accuracy):.1%} · macro-F1 {float(macro_f1):.3f}. "
                                    "Target-network performance is unverified."
                                )
                            if classifier_status.get("independent_of_training_files") is False:
                                st.caption("No independent capture validation · live accuracy unverified")
                            elif classifier_status.get("validation_status") == "failed":
                                st.caption("Capture validation failed · review evaluation report")
                    st.caption("NOVELTY " + ("ON" if classifier_status.get("novelty_detection") else "OFF")
                               + " · XAI " + ("READY" if classifier_status.get("explanations") else "OFF"))
                else:
                    st.caption("CLASSIFIER OFFLINE · CONTEXT INDICATORS ONLY")
                response_status = agent_status.get("response", {}) if isinstance(agent_status, dict) else {}
                website_monitor_status = agent_status.get("website_monitor", {}) if isinstance(agent_status, dict) else {}
                with st.expander("AI triage, threat intelligence & containment"):
                    if gemini_status.get("configured"):
                        st.success("GEMINI AI TRIAGE ENABLED · " + str(gemini_status.get("model", "")).upper())
                        st.caption("At most one High/Critical review flow is automatically triaged per dashboard refresh.")
                        if st.button("Test dashboard notification", key="test-gemini-notification"):
                            st.toast("SentinelX notification channel is working.", icon="🤖")
                        last_auto = st.session_state.get("gemini_last_auto_result")
                        if isinstance(last_auto, dict) and last_auto.get("state") == "ready":
                            st.caption(
                                "Last automatic Gemini assessment · "
                                f"{str(last_auto.get('assessment', 'insufficient_evidence')).replace('_', ' ').upper()} · "
                                f"{float(last_auto.get('confidence', 0) or 0):.0%} confidence"
                            )
                    else:
                        st.info(str(gemini_status.get("detail", "Gemini AI triage is disabled.")))
                        st.code('$env:SENTINELX_GEMINI_API_KEY="paste-your-key-here"', language="powershell")
                    st.caption(str(gemini_status.get("privacy_note", "")))
                    if threat_intel_status.get("configured"):
                        st.success("REPUTATION LOOKUPS ENABLED · " + str(threat_intel_status.get("provider", "")).upper())
                        st.caption("Only public destination IPs on High/Critical model alerts are queried automatically.")
                    else:
                        st.info(str(threat_intel_status.get("detail", "Threat intelligence is disabled.")))
                        st.code(
                            '$env:SENTINELX_THREAT_INTEL_PROVIDER="virustotal"\n'
                            '$env:SENTINELX_VIRUSTOTAL_API_KEY="paste-your-key-here"',
                            language="powershell",
                        )
                    st.caption(str(threat_intel_status.get("privacy_note", "")))
                    st.markdown("##### Website reputation monitor")
                    if website_monitor_status.get("enabled"):
                        st.success("BROWSER DOMAIN MONITOR READY · VIRUSTOTAL")
                        st.caption("The optional Chrome/Edge extension submits a visited domain only—never the full URL or page content—to the local sensor.")
                    else:
                        st.info(str(website_monitor_status.get("detail", "Website reputation monitor is not configured.")))
                    website_events = website_monitor_status.get("events", []) if isinstance(website_monitor_status, dict) else []
                    if website_events:
                        newest_event = website_events[0]
                        event_key = f"{newest_event.get('observed_at')}:{newest_event.get('domain')}:{newest_event.get('verdict')}"
                        seen_website = st.session_state.setdefault("website_alerts_seen", set())
                        if event_key not in seen_website and str(newest_event.get("verdict")) in {"malicious", "suspicious"}:
                            st.toast(
                                f"Website reputation alert: {newest_event.get('domain')} is {str(newest_event.get('verdict')).upper()}.",
                                icon="🚨" if newest_event.get("verdict") == "malicious" else "⚠️",
                            )
                            seen_website.add(event_key)
                        website_table = pd.DataFrame(website_events)
                        if "observed_at" in website_table:
                            website_table["observed_at"] = pd.to_datetime(website_table["observed_at"], unit="s", errors="coerce").dt.strftime("%Y-%m-%d %H:%M:%S")
                        keep_columns = [column for column in ("observed_at", "domain", "verdict", "malicious_engines", "suspicious_engines", "message") if column in website_table]
                        st.dataframe(website_table[keep_columns], use_container_width=True, hide_index=True, height=min(240, 52 + len(website_table) * 35))
                    else:
                        st.caption("No suspicious or malicious website-reputation events recorded yet.")
                    blocks = response_status.get("blocks", []) if isinstance(response_status, dict) else []
                    if blocks:
                        st.caption(f"{len(blocks)} temporary Windows Firewall block(s) active.")
                    else:
                        st.caption("No temporary firewall blocks are active.")
                    automatic = response_status.get("automatic_containment", {}) if isinstance(response_status, dict) else {}
                    if automatic.get("enabled"):
                        st.warning(
                            "AUTOMATIC LOCAL CONTAINMENT ENABLED · "
                            f"{automatic.get('threshold')} qualifying High/Critical flows to one public destination "
                            f"within {automatic.get('window_seconds')} seconds → temporary {automatic.get('duration_minutes')}-minute outbound block."
                        )
                    else:
                        st.caption(
                            "Automatic local containment is OFF · it can be enabled only in the sensor host's .env. "
                            "It never shuts down an external website; it temporarily blocks this Windows host from reaching a qualifying public destination."
                        )
                control_col_a, control_col_b, control_col_c = st.columns([3, 1, 1])
                with control_col_a:
                    selected_interface = st.selectbox(
                        "Host network interface", interfaces or ["No interfaces detected"],
                        disabled=not interfaces,
                    )
                with control_col_b:
                    st.write("")
                    st.write("")
                    start_capture_btn = st.button(
                        "▶ Start capture", use_container_width=True, type="primary",
                        disabled=not interfaces or agent_status.get("state") in {"starting", "capturing"},
                    )
                with control_col_c:
                    st.write("")
                    st.write("")
                    stop_capture_btn = st.button(
                        "⏹ Stop capture", use_container_width=True,
                        disabled=agent_status.get("state") not in {"starting", "capturing"},
                    )
                if start_capture_btn:
                    st.session_state.pop("live_session_export", None)
                    sensor_client.start(selected_interface)
                    st.success("CAPTURE STARTED · " + selected_interface)
                if stop_capture_btn:
                    sensor_client.stop()
                    st.success("CAPTURE STOPPED")
                if os.getenv("SENTINELX_CENTRAL_MODE", "0").strip() != "1":
                    if live_session_reset:
                        st.caption("SESSION RESET · READY")
                    elif live_session_message:
                        st.caption(live_session_message)
            except RuntimeError as exc:
                st.warning(str(exc))
st.divider()

# ══════════════════════════════════════════════════════════════════════════════
# KPI ROW
# ══════════════════════════════════════════════════════════════════════════════
k1, k2, k3, k4, k5, k6 = st.columns(6)
if live_active:
    k1.metric("Packets seen", f"{sensor_status.get('packets', 0):,}")
    k2.metric("Completed flows", f"{sensor_status.get('flows_total', 0):,}")
    k3.metric("Review signals", f"{sensor_status.get('alert_flows', 0):,}")
    k4.metric("Correlated incidents", f"{sensor_status.get('correlated_incidents', 0):,}")
    k5.metric("Capture state", sensor_status.get("state", "stopped").title())
    k6.metric("Interface", sensor_status.get("interface") or "—")
else:
    total   = st.session_state.total
    attacks = st.session_state.attacks
    tp      = st.session_state.tp
    fp      = st.session_state.fp
    dr  = tp  / max(attacks, 1) * 100
    far = fp  / max(total - attacks, 1) * 100
    k1.metric("Simulated flows", f"{total:,}")
    k2.metric("Predicted attacks", f"{attacks:,}")
    k3.metric("Detection rate", f"{dr:.1f}%")
    k4.metric("False alarm rate", f"{far:.2f}%")
    k5.metric("Predicted benign", f"{total - attacks:,}")
    k6.metric("Capture state", "Offline")

if live_active:
    st.markdown("<div class='section-hdr'>Session insights & export</div>", unsafe_allow_html=True)
    if sensor_running:
        st.info("Capture is still running. You can prepare a snapshot now, but stop capture first for the final session report.")
    elif int(sensor_status.get("flows_total") or 0) > 0:
        st.success("Capture session is ready for export. The ZIP includes captured flows, incidents, metrics, and a readable report.")
    else:
        st.caption("Run a capture session first. Completed flows become available after connections close or when capture stops.")

    session_visual_df = pd.DataFrame(sensor_snapshot.get("flows", []))
    if not session_visual_df.empty:
        st.caption("Visual session summary · model outputs are triage evidence, not confirmed attacks")
        visual_a, visual_b, visual_c = st.columns(3, gap="medium")
        risk_visual = (session_visual_df.get("risk_level", pd.Series(dtype=str)).fillna("Unscored")
                       .replace("", "Unscored").value_counts().rename_axis("Risk level").reset_index(name="Flows"))
        verdict_visual = (session_visual_df.get("model_verdict", pd.Series(dtype=str)).fillna("Unclassified")
                          .replace("", "Unclassified").value_counts().rename_axis("Verdict").reset_index(name="Flows"))
        destination_visual = (session_visual_df.get("destination", pd.Series(dtype=str)).fillna("Unknown")
                               .replace("", "Unknown").value_counts().head(6).rename_axis("Destination").reset_index(name="Flows"))
        with visual_a:
            risk_figure = px.pie(
                risk_visual, names="Risk level", values="Flows", hole=.62,
                color="Risk level",
                color_discrete_map={"Critical":"#ef476f", "High":"#ff7f50", "Medium":"#f4c95d", "Low":"#42c7b4", "Unscored":"#718078"},
            )
            risk_figure.update_layout(**dark_layout(title="Risk priority", height=260, margin={"l":8,"r":8,"t":40,"b":8}))
            st.plotly_chart(risk_figure, use_container_width=True, config={"displayModeBar":False})
        with visual_b:
            verdict_figure = px.bar(verdict_visual, x="Verdict", y="Flows", color="Verdict",
                                    color_discrete_sequence=["#62ff8b", "#f4c95d", "#ff7f50", "#ef476f"])
            verdict_figure.update_layout(**dark_layout(title="Model verdicts", height=260, showlegend=False,
                                                        xaxis_title=None, yaxis_title=None, margin={"l":8,"r":8,"t":40,"b":8}))
            st.plotly_chart(verdict_figure, use_container_width=True, config={"displayModeBar":False})
        with visual_c:
            destination_figure = px.bar(destination_visual.sort_values("Flows"), x="Flows", y="Destination", orientation="h",
                                        color_discrete_sequence=["#74baff"])
            destination_figure.update_layout(**dark_layout(title="Top destinations", height=260, showlegend=False,
                                                            xaxis_title=None, yaxis_title=None, margin={"l":8,"r":8,"t":40,"b":8}))
            st.plotly_chart(destination_figure, use_container_width=True, config={"displayModeBar":False})

    report_state = st.session_state.get("live_session_export")
    if isinstance(report_state, dict) and report_state.get("capture_started_at") != sensor_status.get("started_at"):
        # A new capture started after a report was prepared. Avoid offering a
        # stale download for the new session.
        report_state = None
        st.session_state.pop("live_session_export", None)

    export_columns = st.columns([1.25, 1.75], gap="medium")
    with export_columns[0]:
        if st.button(
            "Prepare session report",
            type="primary",
            use_container_width=True,
            disabled=not bool(sensor_status.get("flows_total")),
            key="prepare-live-session-export",
        ):
            try:
                with st.spinner("Building session export…"):
                    full_snapshot = live_store.snapshot(limit=getattr(live_store, "MAX_FLOWS", 10_000))
                    report_state = build_live_session_export(full_snapshot, classifier_status)
                    report_state["capture_started_at"] = sensor_status.get("started_at")
                    report_state["file_name"] = "sentinelx_session_" + time.strftime("%Y%m%d_%H%M%S") + ".zip"
                    st.session_state["live_session_export"] = report_state
                st.rerun()
            except Exception as exc:
                st.error(f"Could not build the session export: {type(exc).__name__}: {exc}")
    with export_columns[1]:
        st.caption(
            "Accuracy note: live flows have no confirmed labels. The report therefore separates live model confidence "
            "from any offline validation accuracy stored with the model."
        )

    if isinstance(report_state, dict):
        st.download_button(
            "Download session report (.zip)",
            data=report_state["zip_bytes"],
            file_name=report_state["file_name"],
            mime="application/zip",
            type="primary",
            key="download-live-session-export",
        )
        st.caption(
            f"Prepared {int(report_state.get('flow_count') or 0):,} flow record(s). "
            "The ZIP contains session_flows.csv, session_incidents.csv, session_metrics.csv, "
            "session_summary.json, sentinelx_session_report.md, and a visual dashboard with three SVG charts."
        )
        with st.expander("Performance metrics included in this export"):
            st.dataframe(report_state["metrics"], use_container_width=True, hide_index=True)

def _risk_level_for_display(flow: dict) -> str:
    return priority_for_flow(flow)


def _live_operational_board(flow_df: pd.DataFrame, status: dict) -> None:
    """Render compact SOC context around the current live feed."""
    st.markdown("<div class='section-hdr'>Live operations</div>", unsafe_allow_html=True)
    source_count = int(flow_df["source"].replace("", np.nan).nunique()) if "source" in flow_df else 0
    destination_count = int(flow_df["destination"].replace("", np.nan).nunique()) if "destination" in flow_df else 0
    protocol_count = int(flow_df["protocol"].replace("", np.nan).nunique()) if "protocol" in flow_df else 0
    review_count = int(flow_df.get("status", pd.Series("", index=flow_df.index)).eq("Needs review").sum())
    high_risk = int(flow_df.get("risk_level", pd.Series("", index=flow_df.index)).isin(["High", "Critical"]).sum())
    state = str(status.get("state", "stopped")).upper()
    interface = str(status.get("interface") or "Awaiting interface")
    state_class = "soc-panel-live" if state == "CAPTURING" else "soc-panel-idle"
    latest_flow = "No completed flows yet"
    if not flow_df.empty and "time" in flow_df:
        times = flow_df["time"].dropna()
        if not times.empty:
            latest_flow = str(times.iloc[-1])

    a, b, c = st.columns([1.25, 1, 1], gap="medium")
    with a:
        st.markdown(
            f"<div class='soc-panel'><div class='soc-panel-title'>Capture health</div>"
            f"<div class='soc-panel-value {state_class}'>● {state}</div>"
            f"<div class='soc-panel-detail'>{html.escape(interface)}</div>"
            f"<div class='soc-panel-detail'>Latest completed flow · {html.escape(latest_flow)}</div></div>",
            unsafe_allow_html=True,
        )
    with b:
        st.markdown(
            "<div class='soc-panel'><div class='soc-panel-title'>Network scope</div>"
            "<div class='soc-mini-grid'>"
            f"<div class='soc-mini-cell'><div class='soc-mini-label'>Sources</div><div class='soc-mini-value'>{source_count}</div></div>"
            f"<div class='soc-mini-cell'><div class='soc-mini-label'>Targets</div><div class='soc-mini-value'>{destination_count}</div></div>"
            f"<div class='soc-mini-cell'><div class='soc-mini-label'>Protocols</div><div class='soc-mini-value'>{protocol_count}</div></div>"
            "</div><div class='soc-panel-detail' style='margin-top:10px'>Unique endpoints in this session</div></div>",
            unsafe_allow_html=True,
        )
    with c:
        st.markdown(
            "<div class='soc-panel'><div class='soc-panel-title'>Analyst queue</div>"
            f"<div class='soc-panel-value'>{review_count}</div><div class='soc-panel-detail'>Flows awaiting review</div>"
            f"<div class='soc-mini-grid'><div class='soc-mini-cell' style='grid-column:span 3'><div class='soc-mini-label'>Elevated priority</div><div class='soc-mini-value'>{high_risk} HIGH / CRITICAL</div></div></div></div>",
            unsafe_allow_html=True,
        )


# ══════════════════════════════════════════════════════════════════════════════
# MAIN LAYOUT
# ══════════════════════════════════════════════════════════════════════════════
if live_active:
    flow_chart_df = pd.DataFrame(sensor_snapshot.get("flows", []))
    if not flow_chart_df.empty:
        flow_chart_df["risk_level"] = flow_chart_df.apply(
            lambda row: _risk_level_for_display(row.to_dict()), axis=1
        )
    _live_operational_board(flow_chart_df, sensor_status)
    chart_left, chart_right = st.columns([1.7, 1], gap="medium")
    with chart_left:
        st.markdown("<div class='section-hdr'>Risk over time</div>", unsafe_allow_html=True)
        if not flow_chart_df.empty and "captured_epoch" in flow_chart_df:
            flow_chart_df["capture_time"] = pd.to_datetime(
                pd.to_numeric(flow_chart_df["captured_epoch"], errors="coerce"), unit="s", errors="coerce"
            )
            if "risk_score" in flow_chart_df:
                flow_chart_df["risk_score"] = pd.to_numeric(flow_chart_df["risk_score"], errors="coerce")
            else:
                flow_chart_df["risk_score"] = np.nan
            hover_fields = [field for field in ("source", "destination", "model_verdict", "attack_type") if field in flow_chart_df]
            risk_figure = px.scatter(
                flow_chart_df.dropna(subset=["capture_time"]), x="capture_time", y="risk_score",
                color="risk_level", hover_data=hover_fields,
                color_discrete_map={"Critical":"#ef476f", "High":"#ff7f50", "Medium":"#f4c95d", "Low":"#42c7b4", "Unscored":"#718078"},
            )
            risk_figure.update_traces(marker={"size":10, "opacity":.88})
            risk_figure.update_layout(**dark_layout(title=None, height=300, showlegend=True,
                xaxis_title=None, yaxis_title="Risk score", legend_title=None,
                margin={"l":10,"r":10,"t":10,"b":8}))
            st.plotly_chart(risk_figure, use_container_width=True, config={"displayModeBar":False})
        else:
            st.plotly_chart(go.Figure(layout={**dark_layout(height=300), "annotations":[{"text":"No completed flows", "xref":"paper", "yref":"paper", "x":.5, "y":.5, "showarrow":False, "font":{"color":"#8aa291"}}]}), use_container_width=True, config={"displayModeBar":False})
    with chart_right:
        st.markdown("<div class='section-hdr'>Severity distribution</div>", unsafe_allow_html=True)
        if not flow_chart_df.empty and "risk_level" in flow_chart_df:
            severity_df = flow_chart_df["risk_level"].fillna("Unknown").value_counts().rename_axis("Severity").reset_index(name="Flows")
            severity_figure = px.bar(severity_df, x="Severity", y="Flows", color="Severity",
                color_discrete_map={"Critical":"#ef476f", "High":"#ff7f50", "Medium":"#f4c95d", "Low":"#42c7b4", "Unscored":"#718078"})
            severity_figure.update_layout(**dark_layout(title=None, height=300, showlegend=False,
                xaxis_title=None, yaxis_title=None, margin={"l":8,"r":8,"t":10,"b":8}))
            st.plotly_chart(severity_figure, use_container_width=True, config={"displayModeBar":False})
        else:
            st.plotly_chart(go.Figure(layout={**dark_layout(height=300), "annotations":[{"text":"No severity data", "xref":"paper", "yref":"paper", "x":.5, "y":.5, "showarrow":False, "font":{"color":"#8aa291"}}]}), use_container_width=True, config={"displayModeBar":False})
    context_left, context_right = st.columns([1, 1], gap="medium")
    with context_left:
        st.markdown("<div class='section-hdr'>Protocol mix</div>", unsafe_allow_html=True)
        if not flow_chart_df.empty and "protocol" in flow_chart_df:
            protocol_df = flow_chart_df["protocol"].fillna("Unknown").replace("", "Unknown").value_counts().rename_axis("Protocol").reset_index(name="Flows")
            protocol_figure = px.pie(protocol_df, names="Protocol", values="Flows", hole=.62,
                                     color_discrete_sequence=["#62ff8b", "#74baff", "#c1ff75", "#ffc46b", "#c2a0ff"])
            protocol_figure.update_layout(**dark_layout(height=260, showlegend=True, legend_title=None,
                margin={"l":8,"r":8,"t":10,"b":8}))
            st.plotly_chart(protocol_figure, use_container_width=True, config={"displayModeBar":False})
        else:
            st.info("Protocol distribution appears after flows complete")
    with context_right:
        st.markdown("<div class='section-hdr'>Active destinations</div>", unsafe_allow_html=True)
        if not flow_chart_df.empty and "destination" in flow_chart_df:
            endpoint_df = (flow_chart_df["destination"].fillna("Unknown").replace("", "Unknown").value_counts()
                           .head(6).rename_axis("Destination").reset_index(name="Flows"))
            st.dataframe(endpoint_df, use_container_width=True, hide_index=True, height=260)
        else:
            st.info("Destination activity appears after flows complete")
else:
    history_df = pd.DataFrame(st.session_state.history) if st.session_state.history else pd.DataFrame()
    chart_left, chart_right = st.columns([1.7, 1], gap="medium")
    with chart_left:
        st.plotly_chart(timeline_chart(history_df), use_container_width=True, config={"displayModeBar":False})
    with chart_right:
        if st.session_state.last_conf is not None:
            st.plotly_chart(confidence_gauge(st.session_state.last_conf, st.session_state.last_class or ""), use_container_width=True, config={"displayModeBar":False})
        elif not history_df.empty:
            counts = history_df["class_name"].value_counts().reset_index()
            counts.columns = ["class", "count"]
            st.plotly_chart(donut_chart(counts), use_container_width=True, config={"displayModeBar":False})

# ── Analyst workbench ─────────────────────────────────────────────────────────
FEATURE_MEANINGS = {
    "flow duration": "Total time between the first and last packet.",
    "total fwd packets": "Packets sent by the connection initiator.",
    "total backward packets": "Packets sent by the responder.",
    "total length of fwd packets": "Bytes sent by the initiator.",
    "total length of bwd packets": "Bytes sent by the responder.",
    "flow bytes/s": "Transfer rate across both directions.",
    "flow packets/s": "Packet rate across both directions.",
    "flow iat mean": "Average gap between packets in both directions.",
    "flow iat std": "Variation in gaps between packets.",
    "flow iat max": "Largest gap between packets.",
    "flow iat min": "Smallest gap between packets.",
    "fwd iat mean": "Average gap between initiator packets.",
    "bwd iat mean": "Average gap between responder packets.",
    "fwd packet length mean": "Average packet size from the initiator.",
    "bwd packet length mean": "Average packet size from the responder.",
    "average packet size": "Average packet size across the flow.",
    "down/up ratio": "Responder packet count compared with initiator packets.",
    "init win bytes forward": "TCP receive window advertised by the initiator.",
    "init win bytes backward": "TCP receive window advertised by the responder.",
    "active mean": "Average duration of active transfer periods.",
    "idle mean": "Average duration of quiet periods.",
}


def _feature_text(name: object) -> tuple[str, str]:
    raw = str(name)
    normalized = " ".join(raw.replace("_", " ").casefold().split())
    label = raw.replace("_", " ").strip()
    meaning = FEATURE_MEANINGS.get(normalized)
    if meaning is None:
        if "iat" in normalized:
            meaning = "Time gap between packets" + (" from the initiator." if "fwd" in normalized else " from the responder." if "bwd" in normalized else " across the flow.")
        elif "flag" in normalized:
            flag = next((flag.upper() for flag in ("fin", "syn", "rst", "psh", "ack", "urg", "cwe", "ece") if flag in normalized), "TCP")
            meaning = f"Count of packets carrying the {flag} flag."
        elif "packet length" in normalized or "packet size" in normalized:
            direction = "initiator" if "fwd" in normalized else "responder" if "bwd" in normalized else "both directions"
            meaning = f"Packet-size statistic for {direction} traffic."
        elif "bytes/s" in normalized:
            meaning = "Byte transfer rate" + (" from the initiator." if "fwd" in normalized else " from the responder." if "bwd" in normalized else " across the flow.")
        elif "packets/s" in normalized:
            meaning = "Packet rate" + (" from the initiator." if "fwd" in normalized else " from the responder." if "bwd" in normalized else " across the flow.")
        elif "port" in normalized:
            meaning = "Transport-layer port associated with the flow."
        elif "packet" in normalized and "fwd" in normalized:
            meaning = "Packet count or packet statistic for initiator traffic."
        elif "packet" in normalized and "bwd" in normalized:
            meaning = "Packet count or packet statistic for responder traffic."
        elif "length" in normalized and "fwd" in normalized:
            meaning = "Byte or header-length statistic for initiator traffic."
        elif "length" in normalized and "bwd" in normalized:
            meaning = "Byte or header-length statistic for responder traffic."
        elif "active" in normalized:
            meaning = "Duration or statistic for active transfer periods."
        elif "idle" in normalized:
            meaning = "Duration or statistic for quiet periods."
        else:
            meaning = "Flow statistic used by the classifier."
    return label, meaning


def _render_shap_evidence(rows: list[dict], verdict: str) -> None:
    frame = pd.DataFrame(rows)
    if frame.empty or "contribution" not in frame:
        st.caption("SHAP evidence unavailable for this flow.")
        return
    frame["contribution"] = pd.to_numeric(frame["contribution"], errors="coerce")
    frame = frame.dropna(subset=["contribution"]).copy()
    if frame.empty:
        st.caption("SHAP evidence unavailable for this flow.")
        return
    frame["feature_raw"] = frame.get("feature", "Feature").astype(str)
    feature_details = frame["feature_raw"].map(_feature_text)
    frame["feature_label"] = feature_details.map(lambda item: item[0])
    frame["meaning"] = feature_details.map(lambda item: item[1])
    frame["flow_value"] = frame.get("value", pd.Series("—", index=frame.index)).astype(str)
    frame["influence"] = frame["contribution"].map(
        lambda amount: f"Supports {verdict}" if amount >= 0 else f"Opposes {verdict}"
    )
    colors = ["#62ff8b" if value >= 0 else "#ff6475" for value in frame["contribution"]]
    custom = frame[["feature_raw", "flow_value", "meaning", "influence"]].to_numpy()
    figure = go.Figure(go.Bar(
        x=frame["contribution"], y=frame["feature_label"], orientation="h",
        marker_color=colors, customdata=custom,
        hovertemplate=("<b>%{y}</b><br>Feature: %{customdata[0]}<br>Flow value: %{customdata[1]}"
                       "<br>SHAP contribution: %{x:+.5f}<br>%{customdata[3]}<br>%{customdata[2]}<extra></extra>"),
    ))
    figure.add_vline(x=0, line_color="#4d6b57", line_width=1)
    figure.update_layout(**dark_layout(
        title=dict(text=f"What pushed the model toward or away from {html.escape(verdict)}", font=dict(size=13)),
        height=max(250, 38 * len(frame)), showlegend=False, yaxis=dict(autorange="reversed", gridcolor="#193323"),
        xaxis_title="SHAP contribution · sign shows direction", margin={"l":10,"r":20,"t":42,"b":10},
    ))
    st.plotly_chart(figure, use_container_width=True, config={"displayModeBar": False})
    strongest_support = frame[frame["contribution"] > 0].nlargest(1, "contribution")
    strongest_opposition = frame[frame["contribution"] < 0].nsmallest(1, "contribution")
    summary = []
    if not strongest_support.empty:
        row = strongest_support.iloc[0]
        summary.append(f"Most supports verdict: {row['feature_label']} ({row['contribution']:+.4f})")
    if not strongest_opposition.empty:
        row = strongest_opposition.iloc[0]
        summary.append(f"Most opposes verdict: {row['feature_label']} ({row['contribution']:+.4f})")
    if summary:
        st.caption(" · ".join(summary))
    st.caption("+ supports verdict · − opposes · model evidence, not proof")
    with st.expander("Feature values and meanings"):
        details = frame[["feature_label", "feature_raw", "meaning", "flow_value", "contribution", "influence"]].rename(columns={
            "feature_label":"Feature", "feature_raw":"Model field", "meaning":"What it measures",
            "flow_value":"Observed value", "contribution":"SHAP impact", "influence":"Effect on verdict",
        })
        st.dataframe(details, use_container_width=True, hide_index=True)


def _render_novelty_evidence(rows: list[dict]) -> None:
    frame = pd.DataFrame(rows)
    if frame.empty or "robust_deviation" not in frame:
        return
    frame["robust_deviation"] = pd.to_numeric(frame["robust_deviation"], errors="coerce")
    frame = frame.dropna(subset=["robust_deviation"]).copy()
    if frame.empty:
        return
    frame["feature_raw"] = frame.get("feature", "Feature").astype(str)
    frame["feature_label"] = frame["feature_raw"].map(lambda name: _feature_text(name)[0])
    custom = frame[["feature_raw", "value", "benign_median", "direction"]].astype(str).to_numpy()
    figure = go.Figure(go.Bar(
        x=frame["robust_deviation"], y=frame["feature_label"], orientation="h",
        marker_color=["#c1ff75" if value >= 0 else "#43d889" for value in frame["robust_deviation"]],
        customdata=custom,
        hovertemplate=("<b>%{y}</b><br>Observed: %{customdata[1]}<br>Benign median: %{customdata[2]}"
                       "<br>Deviation: %{x:+.2f} robust units<br>%{customdata[3]}<extra></extra>"),
    ))
    figure.add_vline(x=0, line_color="#4d6b57", line_width=1)
    figure.update_layout(**dark_layout(
        title=dict(text="Features furthest from the learned benign profile", font=dict(size=13)),
        height=max(230, 36 * len(frame)), showlegend=False, yaxis=dict(autorange="reversed", gridcolor="#193323"),
        xaxis_title="Deviation from benign baseline · robust units", margin={"l":10,"r":20,"t":42,"b":10},
    ))
    st.plotly_chart(figure, use_container_width=True, config={"displayModeBar": False})
    st.caption("Novelty = deviation from the learned benign profile.")


def _render_risk_breakdown(breakdown: dict) -> None:
    labels = {
        "family_or_anomaly_baseline": "Attack-family / anomaly baseline",
        "confidence_multiplier": "Model confidence multiplier",
        "novelty_strength": "Novelty strength",
        "behavioral_signal_points": "Behavior-rule points",
        "asset_criticality_multiplier": "Asset criticality multiplier",
        "internet_exposure_points": "Internet-exposure points",
        "minimum_review_floor": "Minimum review priority floor",
    }
    rows = [{"Risk component": labels.get(key, key.replace("_", " ").title()), "Value": value}
            for key, value in breakdown.items() if value is not None]
    if rows:
        st.caption("Triage priority")
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def render_feed(history, show_benign, conf_threshold, class_names):
    rows = []
    for h in reversed(history[-50:]):
        if not show_benign and h["class_name"] == "BENIGN":
            continue
        if h["conf"] < conf_threshold:
            continue
        color_cls = "alert-benign" if h["class_name"] == "BENIGN" else "alert-row"
        true_lbl  = class_names[h["true_label"]] if 0 <= h.get("true_label", -1) < len(class_names) else "?"
        rows.append(
            f"<div class='{color_cls}'>"
            f"<b>{h['ts']}</b> &nbsp; "
            f"<span style='color:{ATTACK_COLORS.get(h['class_name'], DEFAULT_COLOR)}'><b>{h['class_name']}</b></span>"
            f" &nbsp; conf={h['conf']:.3f} &nbsp; true={true_lbl}"
            f"</div>"
        )
    st.markdown("\n".join(rows) if rows else "<p style='color:#8aa291'>No predictions yet.</p>",
                unsafe_allow_html=True)

if not live_active:
    st.markdown("<div class='section-hdr'>Recent predictions</div>", unsafe_allow_html=True)
    render_feed(st.session_state.history, show_benign, conf_threshold, artifacts["class_names"])
else:
    queue_tab, incidents_tab, investigate_tab = st.tabs(["Alert queue", "Incident correlation", "Investigate flow"])
    flow_rows = sensor_snapshot.get("flows", [])
    with queue_tab:
        if flow_rows:
            queue_df = pd.DataFrame(flow_rows)
            queue_df["risk_level"] = queue_df.apply(
                lambda row: _risk_level_for_display(row.to_dict()), axis=1
            )
            review_status = queue_df.get("status", pd.Series("", index=queue_df.index)).eq("Needs review")
            elevated_risk = queue_df.get("risk_level", pd.Series("", index=queue_df.index)).isin(["High", "Critical"])
            alert_df = queue_df[review_status | elevated_risk].copy()
            if "risk_score" in alert_df:
                alert_df["risk_score"] = pd.to_numeric(alert_df["risk_score"], errors="coerce").fillna(0)
                alert_df = alert_df.sort_values("risk_score", ascending=False)
            show_columns = [column for column in (
                "time", "source", "source_port", "destination", "destination_port", "protocol",
                "model_verdict", "attack_type", "risk_level", "risk_score", "status",
            ) if column in alert_df]
            if alert_df.empty:
                st.success("No open review signals")
            else:
                st.dataframe(alert_df[show_columns], use_container_width=True, hide_index=True)
            with st.expander("All observed flows"):
                all_columns = [column for column in show_columns if column in queue_df]
                st.dataframe(queue_df[all_columns], use_container_width=True, hide_index=True)
        else:
            st.info("No completed flows")
    with incidents_tab:
        incidents = sensor_snapshot.get("incidents", [])
        if incidents:
            incident_table = pd.DataFrame(incidents)
            for column in ("attack_types", "evidence_types", "destinations", "sensor_names", "sensor_ids", "sources", "correlation_basis"):
                if column in incident_table:
                    incident_table[column] = incident_table[column].apply(lambda values: ", ".join(values) if isinstance(values, list) else values)
            if "source" in incident_table:
                incident_table = incident_table.drop(columns=["source"])
            for column in ("first_seen", "last_seen"):
                if column in incident_table:
                    incident_table[column] = pd.to_datetime(incident_table[column], unit="s", errors="coerce").dt.strftime("%Y-%m-%d %H:%M:%S")
            st.dataframe(incident_table, use_container_width=True, hide_index=True)
        else:
            st.info("No correlated incidents")
    with investigate_tab:
        if flow_rows:
            flow_rows = sorted(flow_rows, key=lambda row: float(row.get("risk_score", 0) or 0), reverse=True)

            def _investigation_flow_id(flow: dict) -> str:
                """Stable, per-flow UI identity; do not reuse a result by destination alone."""
                identity = {
                    "id": flow.get("flow_id"),
                    "time": flow.get("time") or flow.get("capture_time"),
                    "source": flow.get("source"),
                    "source_port": flow.get("source_port"),
                    "destination": flow.get("destination"),
                    "destination_port": flow.get("destination_port"),
                    "protocol": flow.get("protocol"),
                    "bytes": flow.get("total_length_of_fwd_packets"),
                }
                raw = json.dumps(identity, sort_keys=True, default=str, separators=(",", ":"))
                return "flow-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

            flow_by_id = {_investigation_flow_id(flow): flow for flow in flow_rows}
            selected_flow_id = st.selectbox(
                "Flow", list(flow_by_id), label_visibility="collapsed",
                format_func=lambda flow_id: (lambda flow: f"{_risk_level_for_display(flow)} · "
                    f"{flow.get('source', '?')} → {flow.get('destination', '?')} · "
                    f"{flow.get('model_verdict', 'Unclassified')} · {flow.get('time', '')}")(flow_by_id[flow_id]),
                # New key intentionally discards the old index-based selection
                # state from earlier dashboard versions.
                key="live_evidence_flow_v2",
            )
            evidence = flow_by_id[selected_flow_id]
            evidence_cols = st.columns(5)
            evidence_cols[0].metric("Classification", evidence.get("model_verdict") or "Unclassified")
            probability_label = "ML attack probability" if evidence.get("decision_source") == "behavior rule" else "Attack probability"
            evidence_cols[1].metric(probability_label, "—" if evidence.get("attack_probability") is None else f"{float(evidence['attack_probability']):.1%}")
            evidence_cols[2].metric("ML class confidence", "—" if evidence.get("classifier_confidence") is None else f"{float(evidence['classifier_confidence']):.1%}")
            score_value = evidence.get("risk_score")
            score_label = f"{score_value}/100" if score_value is not None else "—"
            evidence_cols[3].metric("Risk priority", f"{score_label} · {_risk_level_for_display(evidence)}")
            evidence_cols[4].metric("Destination asset", evidence.get("asset_name") or "—")
            if evidence.get("decision_source"):
                st.caption("Decision source · " + str(evidence["decision_source"]).upper())
            destination = str(evidence.get("destination", "")).strip()
            # A destination can have many independent flows.  Key all analyst
            # actions to the selected flow so changing selection never leaks a
            # Gemini/reputation result from a prior flow into the next one.
            response_key = "response-" + selected_flow_id
            gemini_result = evidence.get("gemini_triage") or st.session_state.get(response_key + "-gemini")
            with st.expander("Gemini AI triage", expanded=bool(gemini_result and gemini_result.get("assessment") == "likely_malicious")):
                if not gemini_status.get("configured"):
                    st.info(str(gemini_status.get("detail", "Gemini AI triage is disabled.")))
                    st.caption("Set GEMINI_API_KEY in `.env`, restart the dashboard, then use this control.")
                elif gemini_result is None:
                    if st.button("Analyze sanitized flow evidence with Gemini", key=response_key + "-gemini-run"):
                        result = gemini_triage.triage_flow(evidence)
                        st.session_state[response_key + "-gemini"] = result
                        if result.get("state") == "ready":
                            assessment = str(result.get("assessment", "insufficient_evidence")).replace("_", " ").upper()
                            st.session_state["gemini_pending_notice"] = f"Gemini AI triage completed: {assessment}."
                        else:
                            st.session_state["gemini_pending_notice"] = "Gemini AI triage could not complete; see the flow panel."
                        st.rerun()
                elif gemini_result.get("state") == "error":
                    st.error(str(gemini_result.get("message", "Gemini triage failed.")))
                else:
                    assessment = str(gemini_result.get("assessment", "insufficient_evidence")).replace("_", " ").upper()
                    severity = str(gemini_result.get("severity", "low")).upper()
                    confidence = float(gemini_result.get("confidence", 0) or 0)
                    if gemini_result.get("assessment") == "likely_malicious":
                        st.error(f"AI assessment · {assessment} · {severity} · confidence {confidence:.0%}")
                    elif gemini_result.get("assessment") == "suspicious":
                        st.warning(f"AI assessment · {assessment} · {severity} · confidence {confidence:.0%}")
                    else:
                        st.info(f"AI assessment · {assessment} · {severity} · confidence {confidence:.0%}")
                    st.write(str(gemini_result.get("summary", "No summary returned.")))
                    for reason in gemini_result.get("rationale", []):
                        st.write("• " + str(reason))
                    if gemini_result.get("limitations"):
                        st.caption("Limitations · " + " · ".join(str(item) for item in gemini_result["limitations"]))
                    st.caption(
                        "Gemini is a secondary analyst aid, not attack confirmation. "
                        "Manual containment requires administrator approval; optional threshold-based local containment is configured separately on the sensor host."
                    )
            reputation = evidence.get("threat_intel") or st.session_state.get(response_key + "-reputation")
            with st.expander("Threat intelligence & response", expanded=bool(reputation and reputation.get("verdict") == "malicious")):
                if not destination:
                    st.caption("This flow has no destination IP to check.")
                elif not threat_intel_status.get("configured"):
                    st.info(str(threat_intel_status.get("detail", "Threat intelligence is disabled.")))
                    st.caption("Configure a provider and API key in the dashboard PowerShell, then restart the dashboard.")
                else:
                    if reputation is None:
                        if st.button("Check destination reputation", key=response_key + "-lookup"):
                            st.session_state[response_key + "-reputation"] = threat_intel.lookup_ip(destination)
                            st.rerun()
                    else:
                        verdict = str(reputation.get("verdict", "unknown"))
                        if verdict == "malicious":
                            st.error("External reputation result: MALICIOUS")
                        elif verdict == "suspicious":
                            st.warning("External reputation result: SUSPICIOUS")
                        elif verdict == "no_detection":
                            st.success("No malicious reputation result was returned.")
                        else:
                            st.info(str(reputation.get("message", "No reputation result.")))
                        if reputation.get("malicious_engines") is not None:
                            st.caption(
                                f"VirusTotal engines · malicious {int(reputation.get('malicious_engines') or 0)} · "
                                f"suspicious {int(reputation.get('suspicious_engines') or 0)}"
                            )
                        elif reputation.get("abuse_confidence") is not None:
                            st.caption(
                                f"AbuseIPDB confidence · {int(reputation.get('abuse_confidence') or 0)}% · "
                                f"reports {int(reputation.get('reports') or 0)}"
                            )
                        st.caption("Reputation is external context, not proof. Check the destination and business impact before blocking.")

                        active_blocks = response_status.get("blocks", []) if isinstance(response_status, dict) else []
                        active_block = next((block for block in active_blocks if block.get("destination") == destination), None)
                        local_response = os.getenv("SENTINELX_CENTRAL_MODE", "0").strip() != "1"
                        is_admin = bool(current_user and current_user.get("role") == "admin")
                        if active_block:
                            st.warning(f"Temporary outbound block active · about {active_block.get('remaining_minutes', 0)} minute(s) remaining.")
                            if is_admin and local_response and st.button("Remove temporary block", key=response_key + "-unblock"):
                                try:
                                    sensor_client.unblock_destination(destination)
                                    st.success("Temporary block removed.")
                                    st.rerun()
                                except RuntimeError as exc:
                                    st.error(str(exc))
                        elif verdict == "malicious":
                            if not local_response:
                                st.caption("Containment is performed on the local Windows sensor host; central-mode analysts must respond through that host's controls.")
                            elif not is_admin:
                                st.caption("An administrator account is required to add a temporary firewall block.")
                            elif not response_status.get("supported", False):
                                st.caption("The current sensor host does not support Windows Firewall containment.")
                            else:
                                minutes = st.select_slider("Temporary block duration", options=[15, 30, 60, 120], value=15, key=response_key + "-duration")
                                approved = st.checkbox(
                                    "I checked this destination and approve blocking its outbound traffic from this laptop.",
                                    key=response_key + "-approved",
                                )
                                if st.button("Block destination temporarily", type="primary", disabled=not approved, key=response_key + "-block"):
                                    try:
                                        sensor_client.block_destination(
                                            destination, int(minutes),
                                            f"Analyst-approved {verdict} reputation result",
                                        )
                                        st.success(f"Blocked {destination} for {minutes} minutes on this Windows host.")
                                        st.rerun()
                                    except RuntimeError as exc:
                                        st.error(str(exc))
            class_rows = evidence.get("class_probabilities")
            if class_rows:
                with st.expander("Class scores and decision checks"):
                    st.caption("CICIDS model scores · behavior-rule verdict shown separately")
                    score_frame = pd.DataFrame(class_rows)
                    if not score_frame.empty:
                        score_frame["probability"] = pd.to_numeric(score_frame["probability"], errors="coerce").fillna(0)
                        score_frame["probability"] = score_frame["probability"].map(lambda value: f"{value:.1%}")
                        st.dataframe(score_frame.rename(columns={"class":"Model class", "probability":"Score"}),
                                     hide_index=True, width="stretch")
                    decision = evidence.get("decision_evidence", {})
                    if decision.get("source") == "transparent flow-behavior rule":
                        st.write("Rule: " + str(decision.get("summary", "Flow pattern crossed a review rule.")))
                        st.write("Rule strength: " + f"{float(decision.get('rule_strength') or 0):.0%}")
                    elif decision.get("attack_threshold") is not None:
                        st.write(
                            f"Attack score {float(evidence.get('attack_probability') or 0):.1%} "
                            f"vs threshold {float(decision.get('attack_threshold') or 0):.1%}; "
                            f"top family score {float(decision.get('top_attack_class_confidence') or 0):.1%} "
                            f"vs class cutoff {float(decision.get('class_confidence_threshold') or 0):.1%}."
                        )
                        if decision.get("benign_profile_deviation"):
                            st.caption("Novelty deviation · no attack family assigned")
            detail_left, detail_right = st.columns(2)
            with detail_left:
                if evidence.get("risk_breakdown"):
                    st.markdown("**Why this risk priority?**")
                    _render_risk_breakdown(evidence["risk_breakdown"])
                if evidence.get("risk_factors"):
                    st.markdown("**Supporting evidence**")
                    for factor in evidence["risk_factors"]:
                        st.write("• " + str(factor))
                if evidence.get("indicators"):
                    st.markdown("**Behavior indicators**")
                    st.write(evidence["indicators"])
            with detail_right:
                if evidence.get("decision_source") == "behavior rule":
                    st.markdown("**Why the behavior rule alerted**")
                    decision = evidence.get("decision_evidence", {})
                    if decision.get("summary"):
                        st.write(decision["summary"])
                    for reason in decision.get("supporting_indicators", evidence.get("behavior_evidence", [])):
                        st.write("• " + str(reason))
                    st.caption("Flow-pattern evidence only")
                    if evidence.get("classifier_explanation"):
                        with st.expander("What the ML model scored separately"):
                            _render_shap_evidence(evidence["classifier_explanation"], evidence.get("classifier_verdict") or "classifier prediction")
                elif evidence.get("explanation"):
                    _render_shap_evidence(evidence["explanation"], evidence.get("model_verdict") or "predicted class")
                elif evidence.get("novelty_evidence"):
                    _render_novelty_evidence(evidence["novelty_evidence"])
                elif evidence.get("model_verdict") in {"Likely attack", "Likely benign"}:
                    st.caption(evidence.get("explanation_status") or "SHAP unavailable")
                if evidence.get("explanation") and evidence.get("novelty_evidence"):
                    with st.expander("Benign-profile deviation"):
                        _render_novelty_evidence(evidence["novelty_evidence"])
        elif sensor_running and sensor_status.get("packets", 0) > 0:
            st.info("Packets seen · flow pending")
        else:
            st.info("No completed flows")

# ══════════════════════════════════════════════════════════════════════════════
# SIMULATION LOOP
# ══════════════════════════════════════════════════════════════════════════════
if live_active and live_auto_refresh:
    time.sleep(5)
    st.rerun()
else:
    if st.session_state.running and data_ok:
        simulation_error = None
        for _ in range(speed):
            X_flow, true_label = simulate_flow(pool_df, artifacts["feature_cols"], st.session_state.rng)

            try:
                pred, conf, sv_top, feat_names = predict_and_explain(X_flow, model_choice, artifacts)
            except Exception as exc:
                simulation_error = f"{model_choice} prediction failed: {type(exc).__name__}: {exc}"
                st.session_state.running = False
                break

            class_name = artifacts["class_names"][pred] if pred < len(artifacts["class_names"]) else "Unknown"
            ts = pd.Timestamp.now().strftime("%H:%M:%S.%f")[:-3]

            st.session_state.history.append(dict(ts=ts, pred=pred, conf=conf,
                                                  class_name=class_name, true_label=true_label))
            st.session_state.total += 1
            is_attack = class_name != "BENIGN"
            if is_attack:
                st.session_state.attacks += 1
                if true_label != -1 and true_label == pred:
                    st.session_state.tp += 1
                elif true_label != -1 and true_label == 0:
                    st.session_state.fp += 1

            if is_attack or show_benign:
                st.session_state.sv_top = sv_top
                st.session_state.sv_feat_names = feat_names
                st.session_state.last_pred = pred
                st.session_state.last_conf = conf
                st.session_state.last_class = class_name

        if simulation_error:
            st.error(simulation_error)
        else:
            time.sleep(delay)
            st.rerun()
    elif st.session_state.running and not data_ok:
        st.warning("No demo data available · select Shared live monitor.")
        st.session_state.running = False
