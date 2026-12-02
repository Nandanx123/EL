# Live pipeline diagram

SentinelX has a separate offline demonstration pipeline and an authorized live sensor pipeline. The diagram below describes the live path.

```mermaid
flowchart TD
    A[Authorized host network interface] --> B[Npcap capture]
    B --> C[CICFlowMeter completed flow records]
    C --> D[Live family classifier]
    C --> E[Context-only behavior rules]
    D --> F[Decision: family / benign / anomaly / unclassified]
    E --> F
    F --> G[SHAP and novelty evidence]
    F --> H[Configured 0–100 triage score]
    H --> I[Low / Medium / High / Critical]
    F --> J[Time and evidence correlation]
    J --> K[(Local or central SQLite feed)]
    I --> K
    G --> K
    K --> L[Streamlit SOC dashboard]
```

## Components

- `sensor_service.py`: local or remote privileged sensor process.
- `src/utils/live_capture.py`: interface capture and flow conversion.
- `src/utils/live_classifier.py`: optional trained live model.
- `src/utils/risk.py`: priority computation.
- `src/utils/live_store.py`: persistence and incident grouping.
- `src/utils/central_sensor_store.py` / `central_api.py`: remote sensor ingestion.
- `dashboard/app.py`: analyst controls and evidence panels.

Offline model-comparison artifacts and sample flows are separate from this live path. The current capture-held-out model evaluation failed; see [Objective status](../OBJECTIVE_STATUS.md). This diagram describes software flow, not validated detection performance.
