SentinelX

**Explainable network-flow monitoring and SOC triage for authorised Windows hosts.**

SentinelX captures host-visible network traffic, converts packets into flows, presents model and behaviour evidence, assigns a review priority, correlates related signals, and creates downloadable session reports.

> **Important:** SentinelX is an academic research and analyst-review prototype. Its current live classifier has not demonstrated reliable capture-held-out attack detection. Treat alerts as review candidates, not confirmed intrusions or evidence for automatic blocking.

## What SentinelX does

- Captures authorised Wi-Fi or Ethernet traffic using **Npcap**.
- Converts packets into completed flow records using **CICFlowMeter**.
- Shows packet counts, flows, risk levels, protocol mix, destinations, and review signals.
- Adds machine-learning classification and SHAP feature evidence when a compatible live model is available.
- Prioritises flows with transparent risk factors.
- Groups related review signals into short-window incidents.
- Exports session data, metrics, charts, incidents, and a readable report.
- Optionally adds Gemini AI triage and VirusTotal IP/domain reputation context.

## Before you start

SentinelX local live capture is for **Windows 10/11**.

Install:

- [Python 3.11 or Python 3.12](https://www.python.org/downloads/)
- [Git for Windows](https://git-scm.com/downloads)
- [Npcap](https://npcap.com/#download)

During Npcap installation, select:

```text
Install Npcap in WinPcap API-compatible Mode
```

## Quick start

### 1. Download the project

Open normal PowerShell:

```powershell
cd "$HOME\Downloads"
git clone YOUR_GITHUB_REPOSITORY_LINK
cd YOUR_PROJECT_FOLDER
```

If Git is not installed, download the repository ZIP from GitHub, extract it, and open PowerShell in the extracted project folder.

Confirm that you are in the right folder:

```powershell
Test-Path ".\scripts\setup_windows.ps1"
```

It must return `True`.

### 2. Install dashboard libraries

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\setup_windows.ps1"
```

This creates `.venv` and installs the dashboard dependencies automatically:

```text
Streamlit, Pandas, NumPy, SciPy, scikit-learn, XGBoost,
SHAP, Plotly, PyArrow, FastAPI, Uvicorn, Joblib, python-dotenv
```

### 3. Install sensor libraries

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\setup_sensor_windows.ps1"
```

This creates `.sensor-venv` and installs the live-capture dependencies automatically:

```text
CICFlowMeter, Scapy, NumPy 1.x, Pandas, scikit-learn, SHAP, Joblib
```

Two Python environments are intentional: CICFlowMeter requires NumPy 1.x, while the Streamlit dashboard requires NumPy 2.x.

### 4. Create a local configuration file

```powershell
Copy-Item ".env.example" ".env"
```

Normal live capture works without API keys. Never upload `.env` or API keys to GitHub.

### 5. Create the first account

```powershell
.\.venv\Scripts\python.exe .\scripts\manage_users.py create --role admin
```

Enter a username and a password with at least 12 characters.

### 6. Start the sensor

Open **PowerShell as Administrator**. Then run:

```powershell
cd "C:\path\to\YOUR_PROJECT_FOLDER"
powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\run_sensor_windows.ps1"
```

Keep this window open. It should display:

```text
SentinelX sensor control agent listening on 127.0.0.1:8765
```

### 7. Start the dashboard

Open a second, normal PowerShell window:

```powershell
cd "C:\path\to\YOUR_PROJECT_FOLDER"
powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\run_sentinelx_windows.ps1"
```

### 8. Open SentinelX

Open Chrome or Edge:

```text
http://127.0.0.1:8501
```

Log in, choose **Live monitor**, open **Sensor control**, select the active Wi-Fi/Ethernet interface, and click **Start capture**.

When finished, click **Stop capture**. Use **Session insights & export** to download captured flow data, incidents, metrics, charts, and the session report.

## Optional API features

Open `.env`:

```powershell
notepad .env
```

### Gemini AI triage

```env
GEMINI_API_KEY=your_gemini_key
```

Create a key at [Google AI Studio](https://aistudio.google.com/app/apikey). Gemini receives sanitised flow evidence only. It is a secondary analyst aid, not attack confirmation.

### VirusTotal reputation alerts

```env
SENTINELX_THREAT_INTEL_PROVIDER=virustotal
SENTINELX_VIRUSTOTAL_API_KEY=your_virustotal_key
```

Create a key at [VirusTotal](https://www.virustotal.com/). Restart the Administrator sensor after changing `.env`.

### Browser website-reputation monitor

With VirusTotal configured:

1. Open `chrome://extensions` or `edge://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked**.
4. Select the `browser_extension` folder from this project.
5. Click the SentinelX extension icon and choose **Test notification**.

The extension sends only the visited domain name to the local SentinelX sensor. It does not send full URLs, page content, cookies, passwords, or API keys.

## How it works

```mermaid
flowchart LR
    A[Authorised network interface] --> B[Npcap]
    B --> C[CICFlowMeter]
    C --> D[Completed flow records]
    D --> E[Classifier and behaviour context]
    E --> F[Risk prioritisation]
    F --> G[Incident correlation]
    G --> H[SentinelX SOC dashboard]
    H --> I[Analyst investigation and session export]
```

## Project structure

```text
dashboard/              Streamlit SOC dashboard
scripts/                Windows setup and launch scripts
src/utils/              Capture, classification, risk, correlation, XAI utilities
sensor_service.py       Administrator-only local sensor service
browser_extension/      Optional Chrome/Edge website-reputation extension
data/live/              Local runtime data; ignored by Git
docs/                   Architecture, evaluation, and project documentation
```

## Limitations

- A host sensor sees traffic available to its selected interface, not automatically every device’s traffic on a network.
- Completed flows may appear after a connection ends or capture is stopped.
- Flow data cannot inspect encrypted website content or confirm SQL injection, malware execution, or successful login compromise.
- SHAP describes which features influenced a model output; it does not prove causality.
- Live traffic has no ground-truth labels, so live accuracy cannot be calculated without an authorised labelled test set.
- See [objective status](docs/OBJECTIVE_STATUS.md) and [performance matrix](docs/final_phase/PERFORMANCE_MATRIX.md) for current evaluation evidence.

## Licence

This project is released under the MIT License.
