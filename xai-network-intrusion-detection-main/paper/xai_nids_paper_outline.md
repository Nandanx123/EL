# SentinelX research paper outline

**Status:** proposed study structure only. This outline contains no verified result claims.

## Research questions

1. How well do live flow classifiers generalize across capture files, time periods, and networks?
2. What are per-family precision, recall, false-alert rate, and calibration at realistic traffic prevalence?
3. Do model explanations help analysts assess evidence, and how faithful are they under distribution shift?
4. How accurately does incident correlation group labeled multi-flow campaigns?

## Proposed sections

1. Introduction and threat model
2. Related work
3. Data provenance, consent, and capture-level split design
4. Flow features, model training, calibration, and abstention policy
5. Independent evaluation and per-family results
6. Risk prioritization and correlation evaluation against incident ground truth
7. SHAP/novelty explanation fidelity and analyst workflow
8. Limitations, deployment boundaries, and conclusion

## Required evidence before writing results

- Independent labeled captures from multiple dates or networks, with no capture leakage across splits.
- Per-class confusion matrices, alert precision/recall, false-alert rates, and calibration at realistic prevalence.
- Risk ranking validated against analyst-assessed severity and asset context.
- Correlation precision/recall against labeled campaigns.
- Explanation fidelity and an explicit statement that SHAP is not causal proof.

Current evidence and limits are in [`docs/OBJECTIVE_STATUS.md`](../docs/OBJECTIVE_STATUS.md). The active live model failed the existing capture-held-out research gate; do not use synthetic demo metrics or grouped-row results as operational evidence.
