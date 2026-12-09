# SentinelX objective status

This is an implementation and validation status, not a claim of production security performance.

## Current evidence

- The active six-class live model was trained on user-supplied CICIDS-2017-derived flow CSVs. Its manifest says `validation_mode: grouped`, and the same capture files occur in training and evaluation. Those grouped results are not independent-capture evidence.
- The capture-held-out report (`reports/live_classifier_capture_evaluation.json`) evaluated 18,047 sampled, non-overlapping flows from five files. It reports macro-F1 **0.226**, known-attack alert rate **1.81%**, benign false-alert rate **1.31%**, and a failed research gate. In its confusion matrix, the held-out DDoS and “Other Attack” examples were almost entirely classified benign. A separate whole-capture candidate (`models/live_capture_candidate/manifest.json`) evaluated 26,005 rows and did worse: macro-F1 **0.120** and attack recall **0.053%**. It was kept separate and not activated. These are serious generalization failures.
- The complete stateful-rule pass covered **3,119,345** rows across eight daily files (`reports/behavior_rule_evaluation.json`). It observed 284 scan signals with zero same-flow Port Scanning label matches; 466 authentication-burst signals with two same-flow Brute Force matches and 333 benign trigger rows; no DDoS fan-in signals. Those are flow-row comparisons, not event-level precision/recall, and not independent target-network validation.
- Because those heuristic signals did not validate, the current live pipeline now preserves them as context but does not let them override the classifier or independently create alert-queue entries.

## Four objectives

| Objective | Implemented path | Current status |
|---|---|---|
| Attack classification | CICFlowMeter flow → separately trained six-class model → per-family scores, thresholds, abstention/review, stored class and decision evidence. | **Implemented, but not achieved to a reliable real-world standard.** The available capture-held-out result failed badly. The supplied dataset has attack families concentrated in single captures, which limits honest whole-capture validation. Do not present grouped metrics as field accuracy. |
| Risk prioritization | Every stored flow gets a 0–100 heuristic triage score, priority band, feature/rule context, destination asset criticality/exposure when configured, and bounded incident-correlation contribution. | **Implemented as a transparent triage heuristic; not calibrated.** No analyst-confirmed incident/impact labels or customer asset inventories were supplied to establish ranking quality. A score is not attack probability or expected loss. |
| Attack correlation | Five-minute incident grouping uses shared family/evidence or source-target progression; cross-sensor same-destination/same-family evidence is retained with the join basis and capped escalation. | **Implemented as correlation logic; not validated as campaign attribution.** A code-level smoke check covered unrelated and matching events. There is no labeled campaign ground truth to measure false joins/missed joins. It must not be described as proof of common actor or causation. |
| Explainable AI | The live model stores per-class probabilities, threshold/abstention checks, top SHAP contributions, and separate deviation-from-benign evidence; the dashboard presents those separately from rule indicators and risk factors. | **Implemented for model decisions.** SHAP explains learned feature associations, not causal intent or proof of attack. The available dataset does not establish that the model explanation is faithful to unseen networks. |

## Readiness

The four software workflows exist, but the four objectives are **not yet demonstrated end to end at real-world SOC reliability**. Classification is specifically blocked by poor capture-held-out performance. Risk and correlation are operationally useful prototypes without outcome-based calibration. Explainability is attached to model output but does not fix detection generalization. SentinelX should remain an analyst-review research/pilot system; it must not automatically block traffic or be marketed as a validated production detector.

The next validation work is concrete: obtain authorized labeled captures across independent sites and time periods, ensure every attack family appears in both development and held-out data, retrain with capture-level splits, test at realistic traffic prevalence, tune using a separate validation set, then measure alert precision/recall and calibration. Validate risk ranking against analyst-confirmed severity and correlation against labeled campaigns. Encrypted web-exploit classification additionally needs endpoint/proxy/WAF application logs or authorized payload inspection; flow metadata alone cannot establish the exploit.
