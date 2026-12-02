# SentinelX: an explainable network intrusion-triage system

**Project report draft**  
**Student:** [Name]  
**Register number:** [Number]  
**Department / institution:** [Department and institution]  
**Guide:** [Guide name]

## Abstract

Networks generate more traffic than an analyst can manually inspect. SentinelX was developed as an academic network-security prototype that collects host-visible traffic, converts packets into connection flows, applies machine-learning classification, assigns a transparent risk priority, groups related review signals, and explains model decisions through SHAP feature attribution. The system also produces visual session reports and can optionally raise domain-reputation alerts through a browser extension and VirusTotal.

The project focuses on making security evidence understandable rather than presenting a black-box attack label. A captured connection is shown with its model verdict, confidence, risk factors, correlation context, and the flow features that influenced the decision. The evaluation also revealed an important limitation: although the active model achieved 81.92% raw accuracy on a capture-held-out benchmark, its macro F1-score was 22.6% and its known-attack alert rate was 1.81%. The raw accuracy is dominated by benign traffic and does not demonstrate reliable live-network attack detection. Therefore, SentinelX is positioned as an explainable analyst-triage and research prototype, not as an autonomous production IDS.

**Keywords:** Network intrusion detection, CICFlowMeter, machine learning, SHAP, risk prioritisation, incident correlation, website reputation, SOC dashboard.

## 1. Introduction

Modern networks carry web, cloud, DNS, authentication, and background-service traffic continuously. A security analyst needs more than a packet counter: the analyst needs a way to identify flows that deserve attention, understand why they were flagged, compare their priority, and preserve the evidence in a report.

Traditional IDS tools are especially strong at matching known rules and signatures. However, an academic prototype can explore a complementary question: can flow-based machine learning, risk scoring, correlation, and explanation be placed in one usable workflow? SentinelX addresses this question. It does not attempt to replace established tools such as Snort, Suricata, or Zeek. Instead, it demonstrates an end-to-end analyst workflow around host-visible network traffic.

## 2. Objectives

The project addresses four technical objectives.

1. **Attack classification:** classify completed network flows into benign or represented attack-family categories, while allowing uncertain traffic to be reviewed rather than forcing a label.
2. **Risk prioritisation:** assign a transparent 0–100 triage score and Low, Medium, High, or Critical priority based on model evidence, behavioural context, and available asset context.
3. **Attack correlation:** group related review signals that share a source, destination, attack evidence, or time window into analyst incidents.
4. **Explainable AI:** show the model evidence behind a decision using class probabilities, SHAP feature contributions, and deviation from the learned benign profile.

Additional usability objectives were added during implementation: live host capture, browser-domain reputation alerts, visual session analytics, and downloadable evidence packs.

## 3. System architecture and workflow

SentinelX operates in the following sequence.

1. The Windows sensor runs with Administrator permission and uses **Npcap** to access packets visible to the selected network interface.
2. **CICFlowMeter** groups packets belonging to the same connection into a flow and computes numerical features such as duration, packet counts, byte counts, packet lengths, TCP flags, and inter-arrival times.
3. The live classifier receives the compatible flow features and returns a class score, confidence, decision threshold information, and, where available, SHAP attribution.
4. Stateful behavioural checks retain context such as high rate, scan-like fan-out, authentication-service bursts, or web-flow bursts. These are shown as context, not treated as attack proof.
5. The risk engine combines the available evidence into a transparent triage score and priority band.
6. The correlation engine groups related review signals within a short time window and records the exact basis for the grouping.
7. The Streamlit dashboard displays live operations, risk charts, alerts, incidents, feature explanations, and investigation details.
8. At the end of a capture session, the system creates a downloadable ZIP containing flow data, incidents, metrics, a readable report, and visual charts.
9. Optionally, the browser extension sends a visited domain name only to the local sensor. VirusTotal reputation results can generate a browser and dashboard alert. The browser extension never receives the API key and never sends full URLs or page content.

## 4. Implementation

The application is implemented in Python. The user interface is built with Streamlit and Plotly. The sensor uses Npcap and CICFlowMeter. The machine-learning and explainability components use scikit-learn, XGBoost, SHAP, pandas, and NumPy. SQLite stores the shared live feed, incidents, temporary containment state, and optional reputation results. The dashboard runs normally; packet capture and temporary Windows Firewall response require the separate Administrator sensor process.

The system supports a local single-host mode. In this mode, it observes only the traffic visible to the laptop’s selected interface. Connecting the laptop to a busy college network can produce more completed flows than a quiet mobile hotspot because the laptop communicates with more network services; this does not by itself mean the network is under attack.

## 5. Performance evaluation

### 5.1 Evaluation method

The active live classifier was trained using CICIDS-2017-derived flow CSV files. A capture-held-out evaluation excluded five files from training and removed exact overlapping feature rows. This is stricter than a random-row split because related flows from the same capture can otherwise appear in both training and evaluation.

### 5.2 Results

The known-family capture-held-out score used 12,047 rows. It produced 81.92% overall accuracy, 22.6% macro F1-score, 1.81% known-attack alert rate, and 1.31% benign false-alert rate. Benign recall was 98.69%, while DDoS/DoS and residual Other Attack recall were both 0%.

The apparent 81.92% accuracy must not be interpreted as successful attack detection. The test subset was benign-heavy, so classifying most flows as benign can produce a high raw accuracy while missing attacks. Macro F1 and per-family recall are the more meaningful measures here, and both show that the current classifier does not generalise reliably.

The project also contains a grouped diagnostic result with 98.56% accuracy and 0.832 macro F1. That diagnostic reuses capture files across training and evaluation, so it is not independent evidence and is not claimed as field performance.

### 5.3 Interpretation

The evaluation demonstrates that SentinelX’s software workflow is functional, but it does not validate the classifier for autonomous real-world intrusion detection. The correct project claim is that the prototype identifies, prioritises, correlates, explains, and reports **review candidates**. Future work must use authorised, independently captured and labelled attack scenarios, capture-level train/validation/test separation, realistic prevalence, and per-family precision/recall evaluation.

## 6. Comparison with existing systems

Snort and Suricata are mature signature/rule-driven IDS/IPS tools. They are designed for known threat detection and can inspect packet and protocol evidence subject to deployment and encryption limitations. Zeek is a mature network security monitoring platform that produces rich, structured connection and protocol logs for investigation.

SentinelX differs because it concentrates on flow-based ML triage and explanation. Its dashboard keeps the flow verdict, model confidence, SHAP evidence, risk score, correlation basis, and session export together. It also includes an optional browser reputation monitor. This integration is useful for an academic SOC-style demonstration, but the current classifier’s capture-held-out performance means SentinelX should complement—not replace—mature IDS, NSM, SIEM, and endpoint-security systems.

## 7. Limitations and ethical boundary

SentinelX does not inspect encrypted web content, prove SQL injection, confirm successful brute-force login attempts, or establish that a flow caused a compromise. SHAP values describe the feature evidence that influenced the model; they do not prove causality. A reputation result is external context, not proof that a specific visit delivered malware.

The system must be used only on authorised hosts and networks. Captured flow records can contain internal addresses and traffic metadata, so exports should be protected according to laboratory or organisational policy. Automatic local containment, when enabled, blocks only the selected public destination from the monitored Windows host for a limited period; it does not shut down external websites.

## 8. Conclusion

SentinelX delivers an end-to-end explainable network-triage workflow: authorised capture, flow extraction, classification, risk prioritisation, incident correlation, SHAP evidence, visual reporting, and optional website-reputation context. The project’s strongest outcome is this integrated and transparent workflow rather than a validated attack-classification percentage.

The evaluation was deliberately reported honestly. The current model does not meet the required reliability for real-world autonomous detection because its independent capture-held-out attack recall and macro F1 are low. The next stage is not cosmetic improvement; it is independent labelled-data collection, retraining, calibration, and repeatable per-family validation. This boundary makes SentinelX a credible academic research prototype and a clear base for future development.

## References

1. Canadian Institute for Cybersecurity, “CICIDS2017 Dataset,” University of New Brunswick. https://www.unb.ca/cic/datasets/ids-2017.html
2. Snort, “Snort 3 Rule Writing Guide.” https://docs.snort.org/rules/
3. Open Information Security Foundation, “What is Suricata?” https://docs.suricata.io/en/latest/what-is-suricata.html
4. Zeek Project, “About Zeek.” https://docs.zeek.org/en/v7.1.1/about.html
5. Lundberg, S. M., and Lee, S.-I., “A Unified Approach to Interpreting Model Predictions,” NeurIPS, 2017.

## Appendix: files that support this draft

- `reports/live_classifier_capture_evaluation.json`
- `reports/live_classifier_grouped_evaluation.json`
- `reports/behavior_rule_evaluation.json`
- `docs/OBJECTIVE_STATUS.md`
- `docs/final_phase/PERFORMANCE_MATRIX.md`
- `docs/final_phase/IDS_COMPARISON.md`
