# SentinelX performance matrix

**Purpose.** This document records the performance evidence currently available for SentinelX. It separates a diagnostic result that reused capture files from the independent capture-held-out result. Only the latter should be used when discussing likely generalisation. Neither result measures accuracy on a user's live Wi-Fi network.

## 1. Which number should be presented?

Use the **capture-held-out** result as the main result. The model was evaluated on five CICIDS-2017-derived capture files that were excluded from training; exact overlapping feature rows were also removed. The evaluation contained 18,047 sampled flow rows before the known-family subset was scored.

Do **not** present the grouped result as real-world accuracy. Its training and evaluation sets contain the same capture files, so related flow patterns can leak across the split.

| Evaluation protocol | Rows in reported known-family score | Overall accuracy | Macro F1 | Known-attack alert rate | Benign false-alert rate | Can it be claimed as field accuracy? |
|---|---:|---:|---:|---:|---:|---|
| Grouped diagnostic; same capture files occur in training and evaluation | 24,863 | 98.56% | 0.832 | 99.81% | 2.08% | **No** — diagnostic only |
| Capture-held-out; evaluation files excluded from training | 12,047 | 81.92% | 0.226 | 1.81% | 1.31% | **No** — independent benchmark evidence, but the gate failed |

### Why accuracy alone is misleading

The capture-held-out known-family set contains 10,000 benign rows, 2,000 DDoS/DoS rows, and only 47 residual “Other Attack” rows. The model predicted most DDoS/DoS rows as benign. It can therefore obtain an 81.92% overall accuracy mainly by being good at the largest benign class. Macro F1 gives every class equal importance and is only 0.226, which reveals the poor attack-family performance.

## 2. Capture-held-out model results

| True class | Support | Precision | Recall / detection rate | F1-score | Interpretation |
|---|---:|---:|---:|---:|---|
| Benign | 10,000 | 83.08% | 98.69% | 90.21% | Benign flows were usually recognised. |
| DDoS/DoS | 2,000 | 0.00% | 0.00% | 0.00% | The held-out DDoS/DoS flows were missed. |
| Other Attack | 47 | 0.00% | 0.00% | 0.00% | The held-out residual attack flows were missed. |
| Macro average | 12,047 | 20.77% | 24.67% | 22.55% | Balanced class performance is poor. |
| Weighted average | 12,047 | 68.96% | 81.92% | 74.89% | Dominated by the large benign class. |

### Binary alert behaviour

| Metric | Result | What it means |
|---|---:|---|
| Known-attack alert rate | 1.81% | Of known held-out attack flows, only a very small fraction was surfaced as an alert. |
| Benign false-alert rate | 1.31% | Of benign held-out flows, 1.31% were surfaced as alerts. |
| Unknown-attack review rate | 0.40% | A small share of held-out unseen-family traffic was sent for review. |
| Capture-generalisation gate | Failed | The project’s minimum 50% known-attack alert-rate requirement was not met. |

## 3. Risk-priority, correlation, and XAI metrics

The following components are implemented, but their quality cannot yet be expressed as a reliable percentage because the project does not have analyst-confirmed severity labels or labelled attack-campaign ground truth.

| Component | What is currently measured | Current result | What is still required |
|---|---|---|---|
| Risk prioritisation | Mean triage score and High/Critical share by known benchmark label | DDoS/DoS high-or-critical share: 0%; Brute Force: 0%; Web Attacks: 0%; Port Scanning: 0.1% | Compare ranked alerts with analyst-confirmed severity/impact; measure ranking quality such as precision@k or NDCG. |
| Attack correlation | Count of related-flow incident groups and stored join basis | Implemented; no campaign truth set | Label multi-step campaigns; measure correlation precision, recall, false joins, and missed joins. |
| Explainable AI | Per-flow SHAP values, class probabilities, and novelty evidence | Available when the live classifier is available | Conduct analyst review or explanation-faithfulness testing; SHAP is not causal proof. |
| Website reputation | Browser extension domain check against VirusTotal | Implemented when a local VirusTotal key is configured | Measure alert latency, provider coverage, and analyst disposition of alerts. |

## 4. How to measure accuracy correctly

1. Collect or generate **authorised, labelled** benign and attack traffic. Keep attack start/end times, hosts, and true attack family.
2. Split the data by whole capture, site, or date: development, validation, and final test. Never let closely related flows from one capture appear in both training and final test.
3. Freeze the model and threshold before running the final test.
4. Compare every SentinelX prediction with its true label and produce a confusion matrix.
5. Report overall accuracy **with** macro F1, per-family precision/recall/F1, false-positive rate, alert precision, alert recall, and confidence calibration.
6. For a live lab session, annotate each planned benign action and each authorised test scenario. Without labels, report flow counts, alert counts, and model confidence—not accuracy.

## 5. What to say during the final evaluation

> “The model achieved 81.92% raw accuracy on our capture-held-out benchmark, but accuracy is not our main claim because the test data was benign-heavy. Macro F1 was 22.6% and known-attack alert rate was 1.81%, so the current classifier does not yet generalise reliably. SentinelX is presented as an explainable analyst-triage prototype. Its production value is the end-to-end workflow—capture, flow conversion, classification, risk prioritisation, correlation, explanation, reporting, and website reputation context—while model retraining and independent labelled validation remain necessary before operational deployment.”

## Sources in this repository

- `reports/live_classifier_capture_evaluation.json` — canonical capture-held-out evaluation used above.
- `reports/live_classifier_grouped_evaluation.json` — non-independent diagnostic result; included only to explain why it must not be presented as field accuracy.
- `reports/behavior_rule_evaluation.json` — contextual-rule benchmark.
- `docs/OBJECTIVE_STATUS.md` — current implementation and validation boundary.
