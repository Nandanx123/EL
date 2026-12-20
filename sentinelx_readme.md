# **SentinelX — Network Intrusion Detection & SOC Dashboard**

**SentinelX** is a network security research project that detects suspicious network traffic, explains *why* it flagged each alert (using **SHAP** and **LIME**), and displays everything in a web dashboard.

> **Important Note:** This is a **research prototype**, not a production security tool. The demo models use synthetic data, and the live model is meant for analyst review—not automatic traffic blocking.

---

# **What It Can Do**

* **Demo Mode:** Simulate network attacks in the dashboard using sample data and pre-trained models (**Random Forest** & **XGBoost**).
* **Live Monitor Mode:** Capture real-time traffic from your computer (or remote sensors) using **Npcap** and **CICFlowMeter**.
* **Explainable Alerts:** Shows which traffic features triggered an alert, plus a **0–100 risk score**.
* **Extra Tools (Optional):**
  * Look up suspicious IPs/domains with **VirusTotal** or **AbuseIPDB**.
  * Get AI-assisted triage summaries using **Google Gemini**.
  * Check visited website domains with a **Chrome/Edge browser extension**.
  * Export incident reports as a **`.zip`** file.

---

# **What You Need Before Starting**

1. **Operating System:** **Windows 10/11** is recommended (especially for live packet capture). Linux/macOS work for Demo Mode and tests.
2. **Python:** Install **Python 3.11 or 3.12**.
3. **For Live Capture Only (Optional):**
   * On Windows, install [**Npcap**](https://npcap.com/) (enable *WinPcap API-compatible mode* if asked).
   * On Linux, install `libpcap`.
4. **Optional Tools:**
   * **Google Chrome** or **Microsoft Edge** (if you want the browser extension).
   * **Docker** (if you prefer running containers).

---

# **How to Run Locally (Windows Quick Start)**

> SentinelX uses **two separate Python environments** on Windows so the packet-capture tool (`cicflowmeter`) and the dashboard (`streamlit`) don't conflict with each other.

### **1. Download the project**

```powershell
git clone https://github.com/nandanx123/el.git
cd el
```

### **2. Set up the Dashboard environment**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_windows.ps1
```

### **3. Create your login account**

There is no default password. Create an admin account (password must be at least **12 characters**):

```powershell
.\.venv\Scripts\python.exe scripts\manage_users.py create --role admin
```

### **4. Start the Dashboard (Demo Mode)**

```powershell
.\scripts\run_sentinelx_windows.ps1 -DisableLiveCapture
```

Open **`http://127.0.0.1:8501`** in your browser and sign in!

---

# **Optional: Enable Live Packet Capture (Windows)**

### **1. Install Npcap**
Download and install [**Npcap**](https://npcap.com/) on your Windows machine.

### **2. Set up the separate sensor environment**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_sensor_windows.ps1
```

### **3. Start the sensor agent (Administrator PowerShell)**
Open an **Administrator PowerShell** window and keep it open while capturing:

```powershell
.\scripts\run_sensor_windows.ps1
```

### **4. Start the Dashboard with live capture enabled**
In a **normal PowerShell** window:

```powershell
.\scripts\run_sentinelx_windows.ps1
```

---

# **Optional: API Keys & Extra Features**

Create a **`.env`** file in the project folder if you want to turn on these extras:

* **Gemini AI triage:** `GEMINI_API_KEY=your_key`
* **VirusTotal lookups:** `SENTINELX_THREAT_INTEL_PROVIDER=virustotal` and `SENTINELX_VIRUSTOTAL_API_KEY=your_key`
* **AbuseIPDB lookups:** `SENTINELX_THREAT_INTEL_PROVIDER=abuseipdb` and `SENTINELX_ABUSEIPDB_API_KEY=your_key`

**Browser Extension Setup:**
Open `chrome://extensions` (or `edge://extensions`), turn on **Developer mode**, click **Load unpacked**, and select the **`browser_extension/`** folder.

---

# **Multi-Sensor Mode (Advanced)**

If you want one central dashboard receiving traffic from multiple computers:

### **1. Create a sensor ID & token (on the server)**

```powershell
.\.venv\Scripts\python.exe scripts\manage_sensors.py create --name "Office PC" --owner "your_admin_user"
```

### **2. Start the Central API (Terminal 1)**

```powershell
.\scripts\run_central_api_windows.ps1
```

### **3. Start the Dashboard in Central Mode (Terminal 2)**

```powershell
.\scripts\run_sentinelx_windows.ps1 -CentralMode
```

### **4. Connect the remote Windows computer (Administrator PowerShell)**

```powershell
.\scripts\run_remote_sensor_windows.ps1
```

*(See `Caddyfile.example` for HTTPS setup and `docker-compose.yml` for Docker.)*

---

# **Running Tests & Training Models**

### **Run tests**

```powershell
PYTHONPATH=. python -m pytest tests/ -v --tb=short
```

### **Regenerate demo models & sample data**

```powershell
python scripts\bootstrap_artifacts.py --skip-lstm
python scripts\generate_samples.py --rows 200 --out data\samples\sample_200rows.csv
```

### **Train & evaluate the live classifier**
See `scripts/fetch_cicids2017_flows.py`, `scripts/train_live_classifier.py`, and `scripts/evaluate_live_classifier.py`. Results are saved in `reports/` and summarized in [`docs/OBJECTIVE_STATUS.md`](docs/OBJECTIVE_STATUS.md).

---

# **Project Folder Map**

* **`dashboard/`** — Streamlit web UI (`app.py`, theme, and XAI/comparison pages)
* **`central_api.py`** — API server for receiving data from remote sensors
* **`sensor_service.py`** — Live packet capture service
* **`src/`** — Core code (preprocessing, ML models, SHAP/LIME, risk scoring, auth, threat intel)
* **`models/`** — Saved demo models and live classifier (`live_candidate_capture/`)
* **`data/`** — Processed datasets and ready-to-use sample CSVs (`data/samples/`)
* **`config/`** — Risk scoring rules and asset/response templates
* **`browser_extension/`** — Chrome/Edge website domain checker
* **`scripts/`** — Setup, startup, user/sensor management, and training scripts
* **`docs/` & `reports/`** — Architecture notes, API docs, and evaluation results
* **`tests/`** — Automated tests