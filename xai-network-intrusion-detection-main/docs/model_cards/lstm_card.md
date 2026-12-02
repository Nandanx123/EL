# Model Card — LSTM Neural Network Classifier

> **Deployment status: research demo only.** The checked-in artifact and metrics were generated using synthetic CICIDS-shaped data. They do not establish performance on CICIDS-2017 or live traffic. Do not use this model for operational blocking or incident confirmation. The bootstrap LSTM repeats each flow vector across its time axis; it is not trained on meaningful temporal flow sequences.

## Model Details

| Property | Value |
|----------|-------|
| **Model Type** | LSTM (Long Short-Term Memory) Recurrent Neural Network |
| **Framework** | TensorFlow / Keras 2.15+ |
| **Serialization** | `models/lstm_model.tar.gz` (contains `lstm_model.h5` weights + architecture) |
| **Version** | 1.0 (April 2026) |
| **Author** | Chandra Sekhar Chakraborty |
| **License** | MIT |

### Architecture

```python
model = Sequential([
    LSTM(128, input_shape=(time_steps=5, n_features=78), return_sequences=True),
    Dropout(0.3),
    LSTM(64, return_sequences=False),
    Dropout(0.3),
    Dense(32, activation='relu'),
    Dense(n_classes=14, activation='softmax')
])

model.compile(
    optimizer=Adam(learning_rate=1e-3),
    loss='sparse_categorical_crossentropy',
    metrics=['accuracy']
)
```

| Layer | Output Shape | Parameters |
|-------|-------------|------------|
| LSTM-1 (128 units) | (batch, 5, 128) | 106,496 |
| Dropout (0.3) | (batch, 5, 128) | 0 |
| LSTM-2 (64 units) | (batch, 64) | 49,408 |
| Dropout (0.3) | (batch, 64) | 0 |
| Dense-1 (32, ReLU) | (batch, 32) | 2,080 |
| Dense-out (14, Softmax) | (batch, 14) | 462 |
| **Total** | | **~158K trainable params** |

---

## Intended Use

### Primary Use
Research demonstration of an LSTM classifier on synthetic CICIDS-shaped rows. The packaged training script repeats a flow vector across the sequence axis; it does not learn meaningful temporal relationships between flows.

### Input behavior

The packaged training artifact repeats each individual synthetic feature row along its time dimension. It does not group live flows, sort by timestamp, or train on sequences of separate flows. The dashboard does not run LSTM inference.

### Intended Users
- Security researchers studying temporal pattern detection in network flows
- ML engineers exploring recurrent neural network demonstrations

### Out-of-Scope Use
- Do not use the packaged weights for live detections, automated blocking, or incident confirmation.

---

## Training Data

| Property | Detail |
|----------|--------|
| **Packaged model training data** | Synthetic CICIDS-shaped rows; 11,200 train and 2,240 test rows |
| **Input reshaping** | Each individual row is repeated across the time axis; no real flow sequence is used |
| **CICIDS-2017 use** | Feature schema reference only |
| **Live validation** | None |

---

## Evaluation Results

> Metrics below are from the 2,240-row synthetic holdout in `models/lstm_metrics.json`, not real-network or CICIDS-2017 evaluation.

| Metric | Value |
|--------|-------|
| **Accuracy** | 69.375% |
| **Macro F1** | 0.663494 |
| **Mean FPR** | 2.3558% (synthetic evaluation only) |
| **Inference Time** | 0.1293 ms/flow (reported by artifact generation; hardware-specific) |

### Limitations
- The packaged model repeats synthetic rows across the time axis; it does not learn behavior across real consecutive flows.
- The dashboard does not use this artifact for interactive predictions.
- No real-world validation; do not use for operational detection, blocking, or SOC performance claims.

---

## Explainability

**Dashboard note:** the current dashboard does not load this artifact for interactive prediction or explanation.

```python
# Background sample (100 representative training flows)
background = X_train_reshaped[:100]  # shape: (100, 5, 78)
explainer = shap.DeepExplainer(model, background)

# Explain a batch
shap_values = explainer.shap_values(X_test_reshaped[:10])  # list of arrays per class
# Aggregate across time steps for per-feature attribution
shap_per_feature = np.mean(np.abs(shap_values[predicted_class]), axis=1)  # (n_samples, 78)
```

**Important:** SHAP values are averaged across the 5 time steps for visualization. The waterfall chart shows mean feature contribution across the temporal window.

The bootstrap training workflow does not produce validated temporal explanations for live flow sequences.

---

## Ethical Considerations & Bias

- The synthetic metrics do not establish sensitivity, precision, or false-positive behavior on any operational network.
- Train and independently validate a genuinely sequential model before considering any operational use.

---

## Loading the Model

```python
import tarfile, os
import tensorflow as tf

# Extract from tar.gz
with tarfile.open('models/lstm_model.tar.gz', 'r:gz') as tar:
    tar.extractall('models/')

# Load Keras model
model = tf.keras.models.load_model('models/lstm_model.h5')
```

> **Note:** The model is stored as `.tar.gz` to reduce repository size. Extract before loading.

---

## Caveats & Recommendations

- Deploy alongside RF or XGBoost — LSTM is best as a **second-opinion model** for slow-rate attack classes specifically
- Offline research artifact only; it is not part of the live sensor classifier or vote path
- Retrain every 3–6 months given higher sensitivity to concept drift
- Do not use the packaged model for operational alerting or automated blocking.

---

*Model card follows [Mitchell et al. (2019)](https://arxiv.org/abs/1810.03993) model card framework.*
