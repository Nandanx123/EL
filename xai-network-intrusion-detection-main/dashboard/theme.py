"""Shared SentinelX SOC visual theme for the main dashboard and analysis pages."""
import streamlit as st


SOC_CSS = r"""
<style>
:root {
  color-scheme: dark;
  --sx-bg: #050907;
  --sx-panel: #0a120d;
  --sx-panel-raised: #0e1912;
  --sx-panel-soft: #101c15;
  --sx-border: #1a3825;
  --sx-border-bright: #28563a;
  --sx-green: #62ff8b;
  --sx-green-soft: #26d96a;
  --sx-lime: #c1ff75;
  --sx-text: #e6f5e9;
  --sx-muted: #8aa291;
  --sx-red: #ff6475;
  --sx-amber: #ffc46b;
  --sx-blue: #74baff;
  --sx-purple: #c2a0ff;
}

.stApp {
  color: var(--sx-text);
  background:
    radial-gradient(ellipse at 82% -16%, rgba(34, 218, 91, .12), transparent 40%),
    radial-gradient(ellipse at 5% 20%, rgba(28, 107, 54, .10), transparent 32%),
    var(--sx-bg);
  font-family: Inter, "Segoe UI", sans-serif;
}
.stApp::before {
  content: "";
  position: fixed;
  inset: 0;
  z-index: 0;
  pointer-events: none;
  opacity: .15;
  background-image:
    linear-gradient(rgba(98,255,139,.035) 1px, transparent 1px),
    linear-gradient(90deg, rgba(98,255,139,.035) 1px, transparent 1px);
  background-size: 44px 44px;
  mask-image: linear-gradient(to bottom, black, transparent 82%);
}
.stApp > header { background: rgba(5,9,7,.76); }
[data-testid="stHeader"] { background: rgba(5,9,7,.78); }
[data-testid="stSidebarNav"] { display: none; }
h1, h2, h3 { letter-spacing: -.025em; }
h1 { color: #effff2; font-weight: 760; }
h2 { color: #e7f8e9; font-weight: 720; }
h3 { color: #d7f0dc; font-weight: 680; }
.block-container {
  position: relative;
  z-index: 1;
  max-width: 1880px;
  padding-top: 1.25rem;
  padding-bottom: 2rem;
}

section[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #08100b 0%, #070c09 100%);
  border-right: 1px solid var(--sx-border);
}
section[data-testid="stSidebar"] > div { padding-top: 1.2rem; }
section[data-testid="stSidebar"] h2 {
  color: var(--sx-green);
  letter-spacing: .11em;
  font-family: ui-monospace, Consolas, monospace;
}
section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
section[data-testid="stSidebar"] label { color: var(--sx-text); }
.sidebar-ops {
  margin: 18px 0 8px;
  padding: 13px;
  border: 1px solid var(--sx-border);
  border-radius: 11px;
  background: linear-gradient(145deg, rgba(10,24,15,.94), rgba(5,13,8,.9));
}
.sidebar-ops-title { color: var(--sx-green); font: 750 .62rem ui-monospace, Consolas, monospace; letter-spacing: .12em; text-transform: uppercase; }
.sidebar-ops-state { margin: 9px 0 11px; font: 700 .95rem ui-monospace, Consolas, monospace; }
.sidebar-ops-live { color: var(--sx-green); }
.sidebar-ops-idle { color: var(--sx-amber); }
.sidebar-ops-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 7px; }
.sidebar-ops-cell { padding: 8px; border: 1px solid rgba(40,86,58,.62); border-radius: 7px; background: rgba(3,9,5,.5); }
.sidebar-ops-label { color: var(--sx-muted); font: 650 .54rem ui-monospace, Consolas, monospace; letter-spacing: .06em; text-transform: uppercase; }
.sidebar-ops-value { margin-top: 3px; color: var(--sx-text); font: 700 .88rem ui-monospace, Consolas, monospace; }
.sidebar-checklist { margin-top: 13px; color: var(--sx-muted); font-size: .76rem; line-height: 1.7; }
.sidebar-checklist span { color: var(--sx-green); }

.brand-header {
  position: relative;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 18px;
  margin: 3px 0 17px;
  padding: 17px 20px;
  overflow: hidden;
  background: linear-gradient(105deg, rgba(11,24,15,.98), rgba(8,15,11,.96) 58%, rgba(11,26,16,.96));
  border: 1px solid var(--sx-border-bright);
  border-radius: 13px;
  box-shadow: 0 8px 34px rgba(0,0,0,.22), inset 0 1px rgba(255,255,255,.025);
}
.brand-header::after {
  content: "";
  position: absolute;
  right: -65px;
  top: -115px;
  width: 260px;
  height: 260px;
  border: 1px solid rgba(98,255,139,.14);
  border-radius: 50%;
  box-shadow: 0 0 0 22px rgba(98,255,139,.025), 0 0 0 48px rgba(98,255,139,.018);
  pointer-events: none;
}
.brand-left { display: flex; align-items: center; gap: 14px; min-width: 0; }
.brand-mark {
  display: grid;
  place-items: center;
  width: 43px;
  height: 43px;
  border: 1px solid rgba(98,255,139,.54);
  border-radius: 11px;
  color: var(--sx-green);
  background: rgba(38,217,106,.09);
  box-shadow: 0 0 22px rgba(38,217,106,.12), inset 0 0 16px rgba(38,217,106,.06);
  font: 800 .86rem ui-monospace, Consolas, monospace;
  letter-spacing: -.06em;
}
.brand-title { color: #f0fff2; font-size: 1.24rem; line-height: 1.1; font-weight: 800; letter-spacing: .11em; }
.brand-subtitle { margin-top: 5px; color: var(--sx-muted); font: 650 .66rem ui-monospace, Consolas, monospace; letter-spacing: .1em; }
.brand-status { position: relative; z-index: 1; display: flex; align-items: center; gap: 9px; }
.status-chip {
  padding: 7px 11px;
  border: 1px solid var(--sx-border-bright);
  border-radius: 999px;
  color: var(--sx-green);
  background: rgba(6,14,9,.82);
  font: 700 .68rem ui-monospace, Consolas, monospace;
  letter-spacing: .08em;
  white-space: nowrap;
}
.status-dot { color: var(--sx-green); text-shadow: 0 0 10px currentColor; }

.section-hdr {
  margin: 12px 0 8px;
  color: var(--sx-green);
  font: 750 .66rem ui-monospace, Consolas, monospace;
  letter-spacing: .13em;
  text-transform: uppercase;
}
.soc-panel {
  min-height: 132px;
  padding: 15px 16px;
  border: 1px solid var(--sx-border);
  border-radius: 12px;
  background: linear-gradient(145deg, rgba(12,24,16,.95), rgba(7,14,10,.92));
  box-shadow: inset 0 1px rgba(255,255,255,.025), 0 8px 22px rgba(0,0,0,.13);
}
.soc-panel-title { color: var(--sx-muted); font: 700 .64rem ui-monospace, Consolas, monospace; letter-spacing: .12em; text-transform: uppercase; }
.soc-panel-value { margin: 8px 0 5px; color: #effff2; font: 700 1.6rem ui-monospace, Consolas, monospace; }
.soc-panel-detail { color: var(--sx-muted); font-size: .78rem; line-height: 1.45; }
.soc-panel-live { color: var(--sx-green); }
.soc-panel-idle { color: var(--sx-amber); }
.soc-mini-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin-top: 10px; }
.soc-mini-cell { padding: 8px; border-radius: 7px; border: 1px solid rgba(40,86,58,.65); background: rgba(4,10,6,.45); }
.soc-mini-label { color: var(--sx-muted); font: 650 .56rem ui-monospace, Consolas, monospace; letter-spacing: .06em; text-transform: uppercase; }
.soc-mini-value { margin-top: 3px; color: #dff5e4; font: 700 .9rem ui-monospace, Consolas, monospace; }
div[data-testid="stMetric"] {
  min-height: 108px;
  padding: 15px 16px;
  background: linear-gradient(145deg, rgba(13,25,17,.98), rgba(8,15,11,.98));
  border: 1px solid var(--sx-border);
  border-radius: 12px;
  box-shadow: inset 0 1px rgba(255,255,255,.025), 0 7px 22px rgba(0,0,0,.16);
  transition: border-color .18s ease, transform .18s ease, box-shadow .18s ease;
}
div[data-testid="stMetric"]:hover { border-color: #34764a; transform: translateY(-2px); box-shadow: 0 10px 26px rgba(0,0,0,.25), 0 0 18px rgba(38,217,106,.07); }
div[data-testid="stMetricLabel"] { color: var(--sx-muted); font: 650 .68rem ui-monospace, Consolas, monospace; letter-spacing: .045em; text-transform: uppercase; }
div[data-testid="stMetricValue"] { color: #edfff0; font-family: ui-monospace, Consolas, monospace; font-weight: 650; }
div[data-testid="stMetricDelta"] { font-family: ui-monospace, Consolas, monospace; }

div[data-testid="stVerticalBlockBorderWrapper"] > div {
  border-color: var(--sx-border) !important;
  border-radius: 12px !important;
  background: rgba(9,17,12,.58);
}
div[data-testid="stAlert"] { border-radius: 10px; border-width: 1px; }
.stSuccess, [data-testid="stAlert"] [data-baseweb="notification"] { border-radius: 10px; }
.stButton > button, [data-testid="stDownloadButton"] button {
  min-height: 2.55rem;
  border-radius: 9px;
  border: 1px solid var(--sx-border-bright);
  color: var(--sx-text);
  background: linear-gradient(180deg, #101d14, #0b150f);
  font-weight: 700;
  transition: all .16s ease;
}
.stButton > button:hover, [data-testid="stDownloadButton"] button:hover {
  color: #f1fff4;
  border-color: var(--sx-green);
  box-shadow: 0 0 18px rgba(98,255,139,.15);
  transform: translateY(-1px);
}
.stButton > button[kind="primary"] {
  color: #061009;
  border-color: var(--sx-green);
  background: linear-gradient(110deg, #62ff8b, #a8ff78);
  box-shadow: 0 0 19px rgba(98,255,139,.15);
}
.stButton > button[kind="primary"]:hover { color: #020604; box-shadow: 0 0 25px rgba(98,255,139,.28); }

[data-baseweb="select"] > div, [data-baseweb="input"] > div,
[data-baseweb="textarea"] > div, [data-baseweb="popover"] {
  background-color: #0b140e !important;
  border-color: var(--sx-border) !important;
  border-radius: 8px !important;
}
[data-baseweb="select"] > div:focus-within, [data-baseweb="input"] > div:focus-within {
  border-color: var(--sx-green) !important;
  box-shadow: 0 0 0 1px var(--sx-green) !important;
}
[data-testid="stDataFrame"] { border: 1px solid var(--sx-border); border-radius: 10px; overflow: hidden; }
[data-testid="stPlotlyChart"] { border: 1px solid rgba(26,56,37,.7); border-radius: 11px; background: rgba(7,13,9,.55); overflow: hidden; }
[data-testid="stExpander"] { border: 1px solid var(--sx-border); border-radius: 9px; background: rgba(9,17,12,.45); }
[data-testid="stTabs"] [role="tablist"] { gap: 7px; border-bottom: 1px solid var(--sx-border); }
[data-testid="stTabs"] button[role="tab"] { color: var(--sx-muted); font-size: .82rem; }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color: var(--sx-green); border-bottom-color: var(--sx-green); }
[data-testid="stCaptionContainer"] { color: var(--sx-muted); }
code, pre { color: var(--sx-green) !important; background: #08110b !important; border-color: var(--sx-border) !important; }
hr { border-color: var(--sx-border); opacity: .8; }

@keyframes sx-pulse { 0%,100% { opacity: 1; text-shadow: 0 0 8px rgba(98,255,139,.4); } 50% { opacity: .62; text-shadow: 0 0 17px rgba(98,255,139,.75); } }
.status-dot { animation: sx-pulse 2.4s ease-in-out infinite; }
@media (max-width: 800px) {
  .block-container { padding: .7rem .8rem 1.4rem; }
  .brand-header { padding: 13px; gap: 8px; }
  .brand-title { font-size: 1rem; }
  .brand-subtitle { font-size: .56rem; letter-spacing: .06em; }
  .status-chip { padding: 6px 8px; font-size: .58rem; }
  .brand-mark { width: 37px; height: 37px; }
  div[data-testid="stMetric"] { min-height: 92px; padding: 11px; }
}
@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation-duration: .01ms !important; transition-duration: .01ms !important; } }
</style>
"""


def apply_soc_theme() -> None:
    """Apply SentinelX's shared neon-green SOC theme."""
    st.markdown(SOC_CSS, unsafe_allow_html=True)
