# Model Card — Random Forest Classifier

> **Deployment status: research demo only.** The checked-in artifact and metrics were generated using synthetic CICIDS-shaped data. They do not establish performance on CICIDS-2017 or live traffic. Do not use this model for operational blocking or incident confirmation.

## Model Details

| Property | Value |
|----------|-------|
| **Model Type** | Random Forest (Ensemble of Decision Trees) |
| **Framework** | scikit-learn 1.4+ |
| **Serialization** | `joblib` → `models/random_forest.pkl` |
| **Version** | 1.0 (April 2026) |
| **Author** | Chandra Sekhar Chakraborty |
| **License** | MIT |

### Hyperparameters

```python
RandomForestClassifier(
    n_estimators=200,
    max_depth=None,
    min_samples_split=2,
    class_weight='balanced',
    n_jobs=-1,
    random_state=42
)
```

---

## Intended Use

### Primary Use
Research demonstration of classifying CICIDS-shaped flow records into 14 labels using 78 features. The packaged weights are trained on synthetic rows and are not validated for real-world alerting.

### Intended Users
- SOC analysts using the Streamlit dashboard for alert triage
- Security researchers exploring CICIDS-shaped feature schemas
- Students learning ML-based intrusion detection

### Out-of-Scope Use
- **Do not use** as a standalone production firewall without human oversight
- **Do not use** on raw packet payloads — model expects CICFlowMeter flow-level features only
- **Do not use** on encrypted traffic where flow metadata is absent

---

## Training Data

| Property | Detail |
|----------|--------|
| **Packaged model training data** | Synthetic CICIDS-shaped flows from `.github/scripts/train_artifacts.py` |
| **Train/test rows** | 11,200 / 2,240 synthetic rows (see `models/model_registry.yaml`) |
| **Features / labels** | 78 numeric features / 14 labels |
| **CICIDS-2017 use** | Feature schema reference only; packaged artifact is not trained or tested on the full dataset |
| **Live validation** | None |

The real CICIDS-2017 class counts are not the distribution used to train this packaged artifact.

---

## Evaluation Results

> Metrics below are from the 2,240-row synthetic holdout in `models/rf_metrics.json`, not real-network or CICIDS-2017 evaluation.

| Metric | Value |
|--------|-------|
| **Accuracy** | 70.625% |
| **Macro F1** | 0.704948 |
| **Mean FPR** | 2.2596% (synthetic evaluation only) |
| **Inference Time** | 0.0103 ms/flow (reported by artifact generation; hardware-specific) |

### Strengths
- Demonstrates Random Forest inference and a tree-based SHAP workflow.
- Metrics are suitable only for reproducing the bundled synthetic demo.

### Limitations
- Larger serialized file size compared to XGBoost
- Slower inference than XGBoost for single-sample predictions
- Does not model temporal sequences (see LSTM card for slow-rate attacks)
- No real-world validation; do not use for operational detection, blocking, or SOC performance claims.

---

## Explainability

**SHAP Method:** `TreeExplainer` (exact Shapley values for tree ensembles)

```python
explainer = shap.TreeExplainer(model)
shap_values = explainer.shap_values(X_sample)  # shape: (n_samples, n_features, n_classes)
```

**Top 5 Features by Mean |SHAP| (Global):**
1. `Flow Duration`
2. `Bwd Packet Length Max`
3. `Flow Bytes/s`
4. `Fwd IAT Total`
5. `Destination Port`

See `notebooks/04_xai_shap.ipynb` for full beeswarm plots and dependence analysis.

---

## Ethical Considerations & Bias

- The synthetic data does not represent measured enterprise traffic; operational error rates are unknown.
- **Temporal bias:** All captures are from 2017. Modern attack variants (e.g., encrypted C2, HTTP/3 floods) are not represented.
- **Class imbalance:** Infiltration (36 samples) and Web Attack — SQL Injection (21 samples) are extremely rare. Despite SMOTE, performance on these classes should be interpreted cautiously.
- **No demographic bias:** Network flow features are purely technical (byte counts, timing) — no personal data is involved.
- **Misuse risk:** This model should complement, not replace, human analyst judgment. All high-severity alerts require human review before action.

---

## Caveats & Recommendations

- Retrain periodically as network baselines evolve
- Use alongside XGBoost (lower FPR) for high-precision deployments
- Do not deploy without a human-in-the-loop review workflow for Severity=HIGH alerts
- Monitor for concept drift if deploying on live traffic

---

*Model card follows [Mitchell et al. (2019)](https://arxiv.org/abs/1810.03993) model card framework.*
