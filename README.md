# SentinelX — Network Intrusion Detection & SOC Dashboard

**SentinelX** is a network security research project that detects suspicious network traffic, explains why it flagged each alert (using **SHAP** and **LIME**), and displays everything in a web dashboard.

> **Important Note:** This is a research prototype, not a production security tool. The demo models use synthetic data, and the live model is meant for analyst review—not automatic traffic blocking.

---

## What It Can Do

- **Demo Mode:** Simulate network attacks in the dashboard using sample data and pre-trained models (**Random Forest** & **XGBoost**).
- **Live Monitor Mode:** Capture real-time traffic from your computer (or remote sensors) using **Npcap** and **CICFlowMeter**.
- **Explainable Alerts:** Shows which traffic features triggered an alert, plus a **0–100 risk score**.
- **Extra Tools (Optional):**
  - Look up suspicious IPs/domains with **VirusTotal** or **AbuseIPDB**.
  - Get AI-assisted triage summaries using **Google Gemini**.
  - Check visited website domains with a **Chrome/Edge browser extension**.
  - Export incident reports as a `.zip` file.

---

## What You Need Before Starting

- **Operating System:** **Windows 10/11** is recommended (especially for live packet capture). Linux/macOS work for Demo Mode and tests.
- **Git:** To clone the repository.
- **Python 3.11 or 3.12:** Recommended for compatibility with all packages.
- **Npcap** *(only if you want Live Capture on Windows)*: Download from [https://npcap.com/](https://npcap.com/) and install with **WinPcap API-compatible mode** checked.
- **Docker** *(optional)*: Only needed if running with `docker-compose.yml`.

---

## Quick Start (Windows — Demo Mode)

### 1. Clone the repository
```powershell
git clone [https://github.com/nandanx123/el.git](https://github.com/nandanx123/el.git)
cd el
```

### 2. Set up the dashboard environment (`.venv`)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_windows.ps1
```

### 3. Create your admin login
*(Passwords must be at least 12 characters)*
```powershell
.\.venv\Scripts\python.exe scripts\manage_users.py create --role admin
```

### 4. Start the dashboard
```powershell
.\scripts\run_sentinelx_windows.ps1 -DisableLiveCapture
```

Open `http://127.0.0.1:8501` in your browser and sign in.

---

## Live Packet Capture Setup (Optional — Windows)

> **Important:** SentinelX uses a separate `.sensor-venv` environment for live capture so packet-capture dependencies don't conflict with the dashboard.

### 1. Install Npcap
Download and install from [https://npcap.com/](https://npcap.com/) (enable **WinPcap API-compatible mode**).

### 2. Set up the sensor environment (`.sensor-venv`)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_sensor_windows.ps1
```

### 3. Start the local sensor agent (Administrator PowerShell)
Keep this terminal open while capturing:
```powershell
.\scripts\run_sensor_windows.ps1
```

### 4. Start the dashboard (Normal PowerShell)
```powershell
.\scripts\run_sentinelx_windows.ps1
```

Open `http://127.0.0.1:8501`, log in, and switch to **Live Monitor Mode**.

---

## Remote Multi-Sensor & Central API (Optional)

Run `central_api.py` on a central server and connect remote Windows sensors:

```powershell
# On the server: enroll a sensor
.\.venv\Scripts\python.exe scripts\manage_sensors.py create --name "Office sensor" --owner "admin"

# On the server: start Central API + Dashboard
.\scripts\run_central_api_windows.ps1
.\scripts\run_sentinelx_windows.ps1 -CentralMode

# On the remote Windows sensor (Administrator PowerShell)
.\scripts\run_remote_sensor_windows.ps1
```

---

## Optional API Keys (`.env`)

To enable AI triage or threat-intel lookups, set these environment variables (or add them to a `.env` file in the root folder):

```env
GEMINI_API_KEY=your_gemini_key_here
SENTINELX_THREAT_INTEL_PROVIDER=virustotal
SENTINELX_VIRUSTOTAL_API_KEY=your_virustotal_key_here
```

---

## Running Tests

```powershell
PYTHONPATH=. python -m pytest tests/ -v --tb=short
```

---

## Project Structure

```text
el/
├── central_api.py          # FastAPI server for remote sensors
├── sensor_service.py       # Live packet capture sensor
├── dashboard/              # Streamlit SOC UI (app.py, pages/)
├── src/                    # ML models, preprocessing, SHAP/LIME & utilities
├── scripts/                # Windows setup/run scripts & CLI tools
├── models/                 # Pre-trained demo models & live_candidate_capture/
├── data/                   # Processed data & sample CSVs
├── config/                 # Risk policy & example inventory configs
├── browser_extension/      # Chrome/Edge website monitor extension
├── docs/                   # Architecture & API reference
└── tests/                  # Pytest test suite
```
