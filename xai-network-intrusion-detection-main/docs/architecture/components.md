# SentinelX component reference

## Dashboard — `dashboard/`

- `app.py`: authenticated Streamlit dashboard for offline demo and local or central live monitor modes. It renders capture status, flows, review queue, risk, correlation, SHAP, and novelty evidence.
- `theme.py`: shared SOC visual theme.
- `pages/global_shap.py`: precomputed global SHAP feature summary.
- `pages/model_comparison.py`: offline model metrics; explicitly labeled as synthetic demonstration metrics.

## Capture and live decisions — `src/utils/`

- `live_capture.py`: starts CICFlowMeter on the selected host interface, reads completed flow rows, and evaluates contextual indicators.
- `cicflowmeter_runner.py`: wraps CICFlowMeter process management and output.
- `live_classifier.py`: loads the optional `models/live` artifact and maps CICFlowMeter fields into its training schema; emits family probabilities, thresholds, abstentions, SHAP, and novelty evidence.
- `risk.py`: combines decision evidence, configured behavior weights, destination asset context, and priority thresholds.
- `live_store.py`: persists flow evidence, builds the shared local feed, and groups review signals into incidents.
- `sensor_control.py`: authenticated loopback control service and local capture lifecycle.
- `remote_sensor.py`: remote capture agent and HTTPS client for the central API.
- `central_sensor_store.py`: sensor registry, token authentication, commands, and multi-sensor feed.
- `auth.py`: operator-provisioned analyst/admin accounts and login handling.
- `live_session.py`: local session reset handling.

## Processes and entry points

- `sensor_service.py --serve`: privileged local sensor/control agent.
- `sensor_service.py --remote`: privileged remote sensor forwarding flow metadata to the central server.
- `central_api.py`: authenticated sensor ingestion API; place behind HTTPS reverse proxy for remote use.
- `dashboard/app.py`: analyst-facing web application; the browser itself does not capture packets.

## Training and evaluation — `scripts/`

- `train_live_classifier.py`: trains live-family artifacts from user-supplied labeled flow CSVs.
- `evaluate_live_classifier.py`: evaluates the live model on selected held-out files and writes a report.
- `evaluate_behavior_rules.py`: benchmarks stateful heuristics against labeled flow data.
- Windows setup, sensor startup, enrollment, and user management scripts are also in this directory.

## Data and validation

- `models/live/`: optional active live model artifacts; not the offline demo weights.
- `models/live_capture_candidate/`: separately evaluated candidate, not the active model.
- `config/risk_policy.json`: score and priority thresholds.
- `config/asset_inventory.example.json`: example asset context; replace with authorized environment data before use.
- `reports/` and `docs/OBJECTIVE_STATUS.md`: current evaluation evidence and limitations.

The active classifier failed capture-held-out validation, and the behavior rules did not meet their benchmark checks. The code paths exist, but this evidence does not establish reliable production detection. Risk is a triage rank, correlation is not actor attribution, and SHAP is not proof of an attack.
