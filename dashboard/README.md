# SentinelX dashboard

The app is a Streamlit research/demo dashboard with password-protected accounts, offline simulation, model comparison, SHAP views, and shared host capture controlled from the dashboard. The packaged classifiers use synthetic data and are never applied to live traffic. Live rows can be classified as likely attack/likely benign only when a separate binary model has been trained from labeled flow CSVs with `scripts/train_live_classifier.py`; otherwise live rows remain unclassified except for heuristic review signals. Dataset holdout metrics do not guarantee performance on a target network.

Follow the Windows setup, account creation, local run, and HTTPS hosting steps in the project [README](../README.md#quick-start). Install `requirements-deploy.txt` for the web app. Packet capture is provided by the elevated local agent, which uses a separate `.sensor-venv` from `requirements-live.txt`; the dashboard controls capture through its Start/Stop buttons.
