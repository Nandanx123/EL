# SentinelX network intrusion triage — research draft

> **Not for submission or operational claims.** This draft reports only evidence present in the repository. The active live classifier failed the capture-held-out research gate, and its performance is inadequate for reliable attack detection. Earlier unsupported CICIDS metrics have been removed.

## System under study

SentinelX combines an authorized host packet sensor, CICFlowMeter flow extraction, an optional supervised live classifier, contextual flow indicators, a configurable risk-priority score, time-window incident correlation, and SHAP/novelty evidence in a Streamlit analyst dashboard. Offline synthetic model experiments are separate from the live path.

## Available evaluation evidence

The repository's capture-held-out report evaluated 18,047 sampled flows from five CICIDS-2017-derived files after removing training-file and exact feature-vector overlap. The active model achieved macro-F1 **0.226**, a known-attack alert rate of **1.81%**, and a benign false-alert rate of **1.31%**. The research gate failed. Held-out DDoS and residual Other Attack examples were almost entirely classified as benign. This is benchmark transfer evidence only; it does not estimate performance on another organization's network.

A separate whole-capture candidate evaluated 26,005 rows and achieved macro-F1 **0.120** with attack recall **0.053%**; it was not activated.

The stateful behavior-rule benchmark covered 3,119,345 flow rows. It recorded 284 port-scan signals with zero same-flow Port Scanning label matches, 466 authentication-burst signals with two same-flow Brute Force matches and 333 benign trigger rows, and no DDoS fan-in signals. These are conservative flow-row comparisons, not event-level precision or recall. The current system therefore displays these rules as context rather than allowing them to override model decisions.

## Objective status

- **Attack classification:** implemented, but the available independent-capture evaluation failed.
- **Risk prioritization:** transparent configured triage score; not calibrated against analyst-confirmed impact.
- **Attack correlation:** time/evidence grouping is implemented; no labeled campaign ground truth is available to validate attribution quality.
- **Explainable AI:** per-flow SHAP and benign-profile deviation evidence are implemented; neither establishes causality or proves an attack.

## Required follow-up study

A valid operational evaluation needs authorized labeled captures from multiple independent networks and time periods, capture-level train/validation/test separation, realistic benign-to-attack prevalence, per-family alert precision and recall, calibration, risk ranking against analyst severity, and correlation metrics against labeled campaigns. Web exploit identification also requires application-layer evidence such as authorized proxy, WAF, or endpoint logs; encrypted flow metadata alone cannot confirm exploit content.

See [`docs/OBJECTIVE_STATUS.md`](../docs/OBJECTIVE_STATUS.md) and the machine-readable evaluation reports in `reports/` for current project evidence.
