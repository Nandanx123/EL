# Model Card — XGBoost Classifier

> **Deployment status: research demo only.** The checked-in artifact and metrics were generated using synthetic CICIDS-shaped data. They do not establish performance on CICIDS-2017 or live traffic. Do not use this model for operational blocking or incident confirmation.

## Model Details

| Property | Value |
|----------|-------|
| **Model Type** | XGBoost (Gradient Boosted Trees) |
| **Framework** | xgboost 2.0+ |
| **Serialization** | `joblib` → `models/xgboost_model.pkl` |
| **Version** | 1.0 (April 2026) |
| **Author** | Chandra Sekhar Chakraborty |
| **License** | MIT |

### Hyperparameters

```python
XGBClassifier(
    n_estimators=300,
    max_depth=8,
    learning_rate=0.05,
    subsample=0.8,
    colsample_bytree=0.8,
    eval_metric='mlogloss',
    use_label_encoder=False,
    random_state=42
)
```

---

## Intended Use

### Primary Use
Research comparison of gradient-boosted classification on synthetic CICIDS-shaped flows. It has not been evaluated for SOC deployment or real-network false-positive rates.

### Intended Users
- SOC analysts who need high-confidence alerts with minimal noise
- DevSecOps pipelines requiring automated alert triage with low FPR
- Security researchers benchmarking boosting-based NIDS

### Out-of-Scope Use
- Same exclusions as Random Forest card — see [random_forest_card.md](random_forest_card.md)
- Not intended for raw packet-level analysis

---

## Training Data

The packaged artifact uses the same synthetic CICIDS-shaped training and holdout set described in [the Random Forest card](random_forest_card.md#training-data). It was not trained on CICIDS-2017.

| Property | Detail |
|----------|--------|
| **Packaged model training data** | Synthetic CICIDS-shaped flows; 11,200 train and 2,240 test rows |
| **CICIDS-2017 use** | Feature schema reference only |
| **Live validation** | None |

---

## Evaluation Results

> Metrics below are from the 2,240-row synthetic holdout in `models/xgb_metrics.json`, not real-network or CICIDS-2017 evaluation.

| Metric | Value |
|--------|-------|
| **Accuracy** | 70.9375% |
| **Macro F1** | 0.709471 |
| **Mean FPR** | 2.2356% (synthetic evaluation only) |
| **Inference Time** | 0.006 ms/flow (reported by artifact generation; hardware-specific) |

> These demonstration scores do not establish a production false-positive rate.

### Strengths
- Demonstrates XGBoost inference and a tree-based SHAP workflow.
- Metrics are suitable only for reproducing the bundled synthetic demo.

### Limitations
- No real-world validation; do not use for operational detection, blocking, or SOC performance claims.

---

## Explainability

**SHAP Method:** `TreeExplainer` with `approximate=False` for exact interaction values

```python
explainer = shap.TreeExplainer(model)
shap_values = explainer.shap_values(X_sample)
shap_interaction = explainer.shap_interaction_values(X_sample)  # feature pair analysis
```

**Top 5 Features by Mean |SHAP| (Global):**
1. `Flow Duration`
2. `Flow Bytes/s`
3. `Fwd Packet Length Max`
4. `Bwd IAT Total`
5. `Destination Port`

---

## Ethical Considerations & Bias

- Synthetic training data does not establish how the model behaves on modern or enterprise traffic.
- **FPR is measured on synthetic data only** and cannot estimate live false alerts.
- **Feature interaction values** (via `shap_interaction_values`) expose which feature *pairs* drive detections — useful for auditing potential proxy discrimination on port/protocol combinations
- **Recommendation:** Always surface SHAP explanations to analysts rather than delivering bare labels

---

## Caveats & Recommendations

- Do not deploy this artifact for operational alerting, automated blocking, or SOC performance claims.
- Train and independently validate on representative, labeled traffic before considering an operational use.

---

*Model card follows [Mitchell et al. (2019)](https://arxiv.org/abs/1810.03993) model card framework.*
