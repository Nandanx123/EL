# SentinelX data flow

## Live capture and triage

```mermaid
sequenceDiagram
    participant Host as Authorized capture host
    participant Sensor as SentinelX sensor
    participant API as Central API (optional)
    participant Store as Shared SQLite feed
    participant UI as Analyst dashboard

    Host->>Sensor: Npcap packets on selected host interface
    Sensor->>Sensor: CICFlowMeter creates completed flow rows
    Sensor->>Sensor: Optional live model + contextual behavior rules
    Sensor->>Sensor: Risk score, priority, evidence, incident correlation
    alt Central deployment
        Sensor->>API: Authenticated flow batches over HTTPS
        API->>Store: Validate and persist flow evidence
    else Local deployment
        Sensor->>Store: Persist flow evidence locally
    end
    UI->>Store: Read status, flows, alerts, incidents
    UI-->>Host: Analyst sees classification, priority, correlation, explanation
```

## Decision fields

- **Classification:** Model verdict and attack family, or `Unclassified` / `Unknown anomaly` when evidence or confidence is insufficient.
- **Priority:** 0–100 triage rank mapped by `config/risk_policy.json` to Low, Medium, High, or Critical. It is not probability or calibrated impact.
- **Correlation:** Repeated review signals can join an incident within the configured time window. The stored basis explains the join; it is not actor attribution.
- **Explanation:** SHAP contributions describe the model's feature-level evidence. Novelty evidence describes deviation from the learned benign profile. Behavior rules and risk factors are shown separately.

## Offline demonstration

The offline demo uses sample flows and separate demo models. It is not the live capture path and must not be interpreted as proof of live network detection.

## Current validation limit

The active live model failed capture-held-out evaluation. The current behavior heuristics also failed their benchmark checks and remain contextual evidence only. See [Objective status](../OBJECTIVE_STATUS.md) before interpreting results.
