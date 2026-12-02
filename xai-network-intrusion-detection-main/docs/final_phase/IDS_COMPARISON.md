# SentinelX compared with established IDS and NSM tools

This comparison is for an academic project report. It does not claim that SentinelX replaces mature security products.

| Dimension | SentinelX | Snort / Suricata | Zeek |
|---|---|---|---|
| Primary role | Explainable flow-based analyst triage prototype | Mature signature/rule-driven intrusion detection and prevention engines | Mature network security monitoring and investigation platform |
| Main evidence | CICFlowMeter connection-flow statistics, model scores, behavioural context, reputation checks | Packet/protocol inspection and detection rules | Rich connection and protocol transaction logs |
| Known attack detection | Optional supervised classifier can score families represented in its training data | Strong fit for known threats that have quality signatures/rules | Usually detected/investigated through logs, scripts, and integrations |
| Unknown-pattern handling | Benign-profile deviation can nominate a flow for review; it does not confirm an attack | Rules normally require known conditions/signatures | Baseline, scripting, and analyst investigation can identify unusual activity |
| Explainability | SHAP feature attribution, class probabilities, transparent risk factors, and correlation basis | Triggered rule and packet/protocol evidence | Detailed structured logs and protocol context |
| Risk prioritisation | 0–100 transparent triage score; currently uncalibrated | Rule severity and external SIEM/SOAR enrichment commonly used | Typically enriched/ranked downstream in a SIEM or analytics stack |
| Incident correlation | Five-minute evidence/source/target grouping | Usually handled through a SIEM/SOAR rather than the engine alone | Often performed in a SIEM, scripts, or downstream analytics |
| Website reputation | Optional Chrome/Edge extension sends domain only to local SentinelX; VirusTotal returns reputation context | Requires rules, DNS/HTTP visibility, or external threat-intel integration | Requires scripts/log enrichment or external threat-intel integration |
| Current project readiness | Research/analyst-review prototype; capture-held-out model gate failed | Production-capable when correctly deployed, tuned, updated, and monitored | Production-capable network monitoring when correctly deployed and operated |

## Main difference in one sentence

Snort and Suricata are primarily **rule/signature detection engines**, Zeek is primarily a **rich network telemetry and investigation platform**, while SentinelX is an **academic flow-ML workflow that combines classification, transparent triage, correlation, explainability, reporting, and optional website-reputation context in one dashboard**.

## Fair strengths of SentinelX

- It turns raw host-visible packets into CICFlowMeter flows and presents them in a simple SOC-style interface.
- It keeps model output, risk factors, correlation evidence, and SHAP evidence together for one analyst workflow.
- It has a session-report export that contains flow data, incidents, metrics, and visual summaries.
- It can add domain-reputation alerts through an optional browser extension without sending full URLs or API keys to the browser.

## Honest limitations relative to mature IDS products

- The active flow classifier failed its capture-held-out evaluation; it cannot be presented as a reliable production detector.
- Flow metadata cannot inspect encrypted page content, prove SQL injection, prove successful brute force, or confirm malware execution.
- SentinelX is host-visible: it sees the monitored host’s available interface traffic, not automatically every device’s traffic on a Wi-Fi network.
- The current risk score and correlation rules are transparent but not validated against analyst-confirmed incidents.
- Production IDS/NSM deployments need signature maintenance, threat intelligence, asset inventory, log retention, access control, monitoring, and incident-response processes beyond this prototype.

## Appropriate positioning for the final presentation

> “SentinelX is not proposed as a replacement for Snort, Suricata, or Zeek. It is an explainable intrusion-triage research prototype that demonstrates how live flow capture, machine-learning classification, risk prioritisation, correlation, SHAP explanation, session reporting, and website reputation can be brought into a single analyst workflow.”

## External references

- Snort explains that its IDS/IPS protection relies on detection rules: <https://docs.snort.org/rules/>.
- Suricata describes itself as a real-time IDS, IPS, NSM, and offline-PCAP-processing engine: <https://docs.suricata.io/en/latest/what-is-suricata.html>.
- Zeek documents its role as a network security monitor that creates structured logs for post-processing: <https://docs.zeek.org/en/v7.1.1/about.html>.
