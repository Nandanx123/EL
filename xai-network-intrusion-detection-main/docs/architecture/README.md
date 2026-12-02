# SentinelX architecture

SentinelX has a Streamlit analyst dashboard, a privileged host sensor, an optional central ingestion API, and persistent SQLite stores. The browser does not capture packets: capture runs on an authorized host with Npcap and CICFlowMeter installed.

## Live path

```mermaid
flowchart LR
    NET[Host-visible network traffic] --> NPC[Npcap]
    NPC --> CIC[CICFlowMeter flows]
    CIC --> SENSOR[Host sensor service]
    SENSOR --> MODEL[Optional CICIDS live classifier]
    SENSOR --> RULES[Behavior context indicators]
    MODEL --> FUSE[Decision and evidence]
    RULES --> FUSE
    FUSE --> RISK[Risk score and priority]
    RISK --> CORR[Five-minute incident correlation]
    CORR --> DB[(SQLite shared feed)]
    DB --> UI[Streamlit SOC dashboard]
    UI --> XAI[Per-flow SHAP / novelty evidence]
```

## Local and central modes

- **Local:** `sensor_service.py --serve` runs on the capture host with elevated privileges. The dashboard controls it over an authenticated loopback-only control API and reads the local shared feed.
- **Central:** `central_api.py` serves authenticated sensor ingestion. A remote host runs `sensor_service.py --remote`, captures its own visible traffic, and publishes flow metadata over HTTPS. The dashboard and API share persistent central storage. Put a TLS reverse proxy in front; keep application ports private.
- **Offline demo:** The dashboard can use sample data independently of live capture. Demo model artifacts do not provide live-network classification.

## Four analyst objectives

| Objective | Current implementation |
|---|---|
| Attack classification | Optional separately trained live model returns a family, probabilities, thresholds, and abstention/review decisions. The bundled active model has failed capture-held-out validation; it is not a reliable field detector. |
| Risk prioritization | Configurable 0–100 triage score uses model/review evidence, flow indicators, destination asset context, and bounded correlation points. It is not attack probability or calibrated business loss. |
| Attack correlation | Review signals are grouped using time, source/destination, family, and evidence, with the join basis recorded. Correlation does not prove common actor or causality. |
| Explainable AI | SHAP feature contributions and benign-profile deviation are surfaced separately from behavior indicators and risk factors. These explain model behavior, not attacker intent. |

## Validation status

See [Objective status](../OBJECTIVE_STATUS.md) and the reports under `reports/`. The capture-held-out classifier gate failed. Behavior heuristics remain context-only because their benchmark performance was poor. These results do not support production SOC claims or automated blocking.

## Deployment references

See the root [README](../../README.md) for Windows setup and central deployment. `docker-compose.yml` runs the dashboard and ingestion API; authorized host capture still runs in a separate sensor process.
