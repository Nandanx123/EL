"""Optional attack-family classifier for completed CICFlowMeter records.

The bundled demo classifiers are deliberately not used here. A live classifier
is enabled only by a separately trained artifact and manifest produced by
scripts/train_live_classifier.py from user-supplied labeled flow CSVs.
"""
from __future__ import annotations

import json
import math
from pathlib import Path



_CAPTURE_KEYS = {
    "Destination Port": "dst_port",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "tot_fwd_pkts",
    "Total Backward Packets": "tot_bwd_pkts",
    "Total Length of Fwd Packets": "totlen_fwd_pkts",
    "Total Length of Bwd Packets": "totlen_bwd_pkts",
    "Fwd Packet Length Max": "fwd_pkt_len_max",
    "Fwd Packet Length Min": "fwd_pkt_len_min",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Fwd Packet Length Std": "fwd_pkt_len_std",
    "Bwd Packet Length Max": "bwd_pkt_len_max",
    "Bwd Packet Length Min": "bwd_pkt_len_min",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Bwd Packet Length Std": "bwd_pkt_len_std",
    "Flow Bytes/s": "flow_byts_s",
    "Flow Packets/s": "flow_pkts_s",
    "Flow IAT Mean": "flow_iat_mean",
    "Flow IAT Std": "flow_iat_std",
    "Flow IAT Max": "flow_iat_max",
    "Flow IAT Min": "flow_iat_min",
    "Fwd IAT Total": "fwd_iat_tot",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Fwd IAT Std": "fwd_iat_std",
    "Fwd IAT Max": "fwd_iat_max",
    "Fwd IAT Min": "fwd_iat_min",
    "Bwd IAT Total": "bwd_iat_tot",
    "Bwd IAT Mean": "bwd_iat_mean",
    "Bwd IAT Std": "bwd_iat_std",
    "Bwd IAT Max": "bwd_iat_max",
    "Bwd IAT Min": "bwd_iat_min",
    "Fwd PSH Flags": "fwd_psh_flags",
    "Bwd PSH Flags": "bwd_psh_flags",
    "Fwd URG Flags": "fwd_urg_flags",
    "Bwd URG Flags": "bwd_urg_flags",
    "Fwd Header Length": "fwd_header_len",
    "Bwd Header Length": "bwd_header_len",
    "Fwd Packets/s": "fwd_pkts_s",
    "Bwd Packets/s": "bwd_pkts_s",
    "Min Packet Length": "pkt_len_min",
    "Max Packet Length": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Packet Length Variance": "pkt_len_var",
    "FIN Flag Count": "fin_flag_cnt",
    "SYN Flag Count": "syn_flag_cnt",
    "RST Flag Count": "rst_flag_cnt",
    "PSH Flag Count": "psh_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt",
    "URG Flag Count": "urg_flag_cnt",
    "ECE Flag Count": "ece_flag_cnt",
    "Down/Up Ratio": "down_up_ratio",
    "Average Packet Size": "pkt_size_avg",
    "Avg Fwd Segment Size": "fwd_seg_size_avg",
    "Avg Bwd Segment Size": "bwd_seg_size_avg",
    "Subflow Fwd Packets": "subflow_fwd_pkts",
    "Subflow Fwd Bytes": "subflow_fwd_byts",
    "Subflow Bwd Packets": "subflow_bwd_pkts",
    "Subflow Bwd Bytes": "subflow_bwd_byts",
    "Init_Win_bytes_forward": "init_fwd_win_byts",
    "Init_Win_bytes_backward": "init_bwd_win_byts",
    "act_data_pkt_fwd": "fwd_act_data_pkts",
    "min_seg_size_forward": "fwd_seg_size_min",
    "Active Mean": "active_mean",
    "Active Std": "active_std",
    "Active Max": "active_max",
    "Active Min": "active_min",
    "Idle Mean": "idle_mean",
    "Idle Std": "idle_std",
    "Idle Max": "idle_max",
    "Idle Min": "idle_min",
    "Fwd Avg Bytes/Bulk": "fwd_byts_b_avg",
    "Fwd Avg Packets/Bulk": "fwd_pkts_b_avg",
    "Fwd Avg Bulk Rate": "fwd_blk_rate_avg",
    "Bwd Avg Bytes/Bulk": "bwd_byts_b_avg",
    "Bwd Avg Packets/Bulk": "bwd_pkts_b_avg",
    "Bwd Avg Bulk Rate": "bwd_blk_rate_avg",
}
_UNAVAILABLE_FEATURES = {"Inbound", "CWE Flag Count", "Fwd Header Length.1"}


def fuse_behavior_evidence(model_result: dict | None, indicators: list[str]) -> dict:
    """Attach indicators while keeping unvalidated heuristics out of the verdict.

    The supplied-data benchmark found the current transparent flow rules too
    noisy or insensitive to promote to attack labels. They remain visible to
    analysts until independently validated rules are available.
    """
    result = dict(model_result or {"verdict": "Unclassified", "attack_probability": None})
    result.setdefault("verdict", "Unclassified")
    result.setdefault("attack_probability", None)
    result["classifier_verdict"] = result.get("verdict", "Unclassified")
    evidence = [str(item)[:300] for item in indicators[:20]]
    result["behavior_evidence"] = evidence
    result.setdefault("decision_source", "machine-learning" if result.get("model_state") == "trained-on-labeled-data" else "unclassified")
    if result.get("verdict") == "Likely attack" and evidence:
        result["decision_source"] = "machine-learning + behavior indicators"
    if evidence:
        current = result.get("decision_evidence", {})
        result["decision_evidence"] = {
            **(current if isinstance(current, dict) else {}),
            "supporting_indicators": evidence,
            "interpretation": "Behavior indicators are contextual evidence only; they do not independently assign an attack label or alert.",
        }
    return result

def _norm(value: object) -> str:
    return "".join(ch.lower() for ch in str(value).strip().lstrip("\ufeff") if ch.isalnum())


def live_feature_names(project_root: str | Path, available_columns=None) -> list[str]:
    """Return the project's feature schema that CICFlowMeter can supply."""
    path = Path(project_root) / "data" / "processed" / "feature_names.json"
    names = json.loads(path.read_text(encoding="utf-8"))
    result = [name for name in names if name not in _UNAVAILABLE_FEATURES and name in _CAPTURE_KEYS]
    if available_columns is not None:
        available = {_norm(name) for name in available_columns}
        result = [name for name in result if _norm(name) in available]
        if _norm("Destination Port") in available:
            result.insert(0, "Destination Port")
    return result


def _row_values(record: dict) -> dict[str, object]:
    return {_norm(key): value for key, value in record.items()}


def values_for_features(record: dict, feature_names: list[str]) -> list[float]:
    values = _row_values(record)
    result = []
    for name in feature_names:
        # Training CSVs use CICIDS feature headers (for example
        # "Destination Port"), while CICFlowMeter uses snake_case ("dst_port").
        # Accept both schemas so offline validation rows and live sensor rows
        # reach the same feature vector.
        sources = (_norm(name), _norm(_CAPTURE_KEYS[name]))
        value = next((values[key] for key in sources if key in values), None)
        if value is None or str(value).strip() == "":
            raise ValueError(f"Live flow is missing required model feature: {name}")
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Live model feature {name} is not numeric") from exc
        if not math.isfinite(number):
            raise ValueError(f"Live model feature {name} is not finite")
        result.append(number)
    return result


class LiveFlowClassifier:
    """Load an offline-trained live artifact; never fall back to demo weights."""

    def __init__(self, project_root: str | Path, model_dir: str | Path | None = None):
        self.root = Path(project_root).resolve()
        live_dir = Path(model_dir).resolve() if model_dir else self.root / "models" / "live"
        self.model_path = live_dir / "live_classifier.joblib"
        self.manifest_path = live_dir / "manifest.json"
        if not self.model_path.exists():
            self.model_path = live_dir / "binary_classifier.joblib"  # backward compatibility
        self.model = None
        self.features: list[str] = []
        self.manifest: dict = {}
        self.class_names: dict[int, str] = {}
        self.benign_class: int | None = None
        self.attack_threshold = 0.5
        self.class_confidence_threshold = 0.0
        self.novelty_detector = None
        self.novelty_threshold: float | None = None
        self.explainer = None
        self.explanation_error = ""
        self.novelty_error = ""
        self.error = ""
        self._load()

    def _load(self) -> None:
        if not self.model_path.exists() or not self.manifest_path.exists():
            return
        try:
            manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            if manifest.get("artifact_schema") != 1 or manifest.get("training_data_acknowledged") is not True:
                raise ValueError("Live classifier manifest is missing required provenance metadata.")
            if manifest.get("classifier_type") not in {"multiclass_live_flow", "binary_live_flow_attack_vs_benign"}:
                raise ValueError("Unsupported live classifier type.")
            features = manifest.get("features")
            if not isinstance(features, list) or not features or any(name not in _CAPTURE_KEYS for name in features):
                raise ValueError("Live classifier feature schema is invalid or unsupported.")
            import joblib

            model = joblib.load(self.model_path)
            if not hasattr(model, "predict_proba"):
                raise ValueError("Live classifier must provide calibrated probability scores.")
            class_names = {int(key): str(value) for key, value in manifest.get("labels", {}).items()}
            classes = [int(value) for value in getattr(model, "classes_", [])]
            if not classes or set(classes) != set(class_names):
                raise ValueError("Model classes do not match the manifest label map.")
            benign = next((key for key, value in class_names.items() if value.strip().lower() in {"benign", "normal", "normal traffic"}), None)
            if benign is None:
                raise ValueError("Live classifier has no benign/normal class.")
            threshold = float(manifest.get("attack_threshold", 0.5))
            if not 0.0 <= threshold <= 1.0:
                raise ValueError("Live classifier threshold is outside [0, 1].")
            self.model, self.features, self.manifest = model, features, manifest
            self.class_names, self.benign_class, self.attack_threshold = class_names, benign, threshold
            class_confidence_threshold = float(manifest.get("class_confidence_threshold", 0.0))
            if not 0.0 <= class_confidence_threshold <= 1.0:
                raise ValueError("Class confidence threshold is outside [0, 1].")
            self.class_confidence_threshold = class_confidence_threshold
            novelty_file = self.model_path.parent / "novelty_detector.joblib"
            novelty_threshold = manifest.get("novelty_threshold")
            if novelty_file.exists() and novelty_threshold is not None:
                try:
                    detector = joblib.load(novelty_file)
                    if hasattr(detector, "score_samples"):
                        self.novelty_detector = detector
                        self.novelty_threshold = float(novelty_threshold)
                except Exception as exc:
                    self.novelty_error = f"{type(exc).__name__}: {exc}"
            self._load_explainer()
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"

    def _load_explainer(self) -> None:
        try:
            import shap

            estimator = self.model[-1] if hasattr(self.model, "steps") else self.model
            if not (hasattr(estimator, "estimators_") or hasattr(estimator, "get_booster")):
                self.explanation_error = "The trained estimator is not supported by the live TreeSHAP explainer."
                return
            self.explainer = shap.TreeExplainer(estimator)
        except Exception as exc:
            self.explanation_error = f"{type(exc).__name__}: {exc}"

    def status(self) -> dict:
        if self.model is not None:
            evaluation = self.manifest.get("independent_capture_evaluation", {})
            validation_status = evaluation.get("status", "not-run") if isinstance(evaluation, dict) else "not-run"
            validated = validation_status == "passed"
            benchmark = self.manifest.get("multiclass_validation_metrics", {})
            return {
                "available": True,
                "state": "research-model-ready" if validated else "research-model-not-validated",
                "classifier_type": self.manifest.get("classifier_type"),
                "classes": [self.class_names[key] for key in sorted(self.class_names)],
                "dataset": self.manifest.get("dataset", "user-supplied labeled flow data"),
                "validation_status": validation_status,
                "independent_of_training_files": evaluation.get("independent_of_training_files") if isinstance(evaluation, dict) else None,
                "benchmark_accuracy": benchmark.get("accuracy") if isinstance(benchmark, dict) else None,
                "benchmark_macro_f1": benchmark.get("macro_f1") if isinstance(benchmark, dict) else None,
                "validation_mode": self.manifest.get("validation_mode", "unknown"),
                "validation_note": self.manifest.get("deployment_status", "Independent capture evaluation has not been recorded."),
                "novelty_detection": self.novelty_detector is not None,
                "novelty_status": self.novelty_error or ("ready" if self.novelty_detector is not None else "unavailable"),
                "explanations": self.explainer is not None,
                "explanation_status": self.explanation_error or ("ready" if self.explainer is not None else "unavailable"),
                "validation_split": self.manifest.get("validation_split", "unknown"),
                "note": "Research signal only. Dataset transfer does not establish network performance; novelty means benign-profile deviation, not a confirmed attack.",
            }
        reason = self.error or "No live model trained from labeled flow data is installed."
        return {
            "available": False,
            "state": "heuristics-only",
            "note": reason + " Live flows remain unclassified; flow-pattern indicators are context only and do not create alerts.",
        }

    def classify(self, record: dict) -> dict:
        if self.model is None:
            return {"verdict": "Unclassified", "attack_probability": None, "model_state": "unavailable"}
        try:
            import pandas as pd

            vector = values_for_features(record, self.features)
            model_input = pd.DataFrame([vector], columns=self.features, dtype=float)
            probabilities = self.model.predict_proba(model_input)[0]
            classes = [int(value) for value in self.model.classes_]
            probability_by_class = {code: float(probabilities[index]) for index, code in enumerate(classes)}
            benign_probability = probability_by_class[self.benign_class]
            attack_probability = max(0.0, min(1.0, 1.0 - benign_probability))
            attack_classes = [code for code in classes if code != self.benign_class]
            top_attack_class = max(attack_classes, key=lambda code: probability_by_class[code]) if attack_classes else self.benign_class
            top_attack_confidence = probability_by_class[top_attack_class]
            class_probabilities = [
                {"class": self.class_names[code], "probability": round(probability_by_class[code], 6)}
                for code in sorted(probability_by_class, key=probability_by_class.get, reverse=True)
            ]
            is_attack = attack_probability >= self.attack_threshold
            novelty_score = None
            is_novel = False
            novelty_strength = 0.0
            if self.novelty_detector is not None and self.novelty_threshold is not None:
                novelty_score = float(-self.novelty_detector.score_samples(model_input)[0])
                is_novel = novelty_score >= self.novelty_threshold
                novelty_strength = max(0.0, min(1.0, novelty_score / max(self.novelty_threshold, 1e-12) - 1.0))
            if is_attack:
                if top_attack_confidence >= self.class_confidence_threshold:
                    verdict = "Likely attack"
                    predicted_class = self.class_names[top_attack_class]
                    confidence = top_attack_confidence
                elif is_novel:
                    verdict = "Unknown anomaly"
                    predicted_class = "Unknown anomaly (review)"
                    confidence = max(0.0, min(1.0, novelty_strength))
                else:
                    verdict = "Unclassified"
                    predicted_class = ""
                    confidence = top_attack_confidence
            elif is_novel:
                verdict = "Unknown anomaly"
                predicted_class = "Unknown anomaly (review)"
                confidence = max(0.0, min(1.0, novelty_strength))
            elif benign_probability >= self.class_confidence_threshold:
                verdict = "Likely benign"
                predicted_class = self.class_names[self.benign_class]
                confidence = benign_probability
            else:
                verdict = "Unclassified"
                predicted_class = ""
                confidence = max(benign_probability, top_attack_confidence)
            result = {
                "verdict": verdict,
                "attack_type": predicted_class,
                "attack_probability": round(attack_probability, 6),
                "classification_confidence": round(confidence, 6),
                "class_probabilities": class_probabilities,
                "model_threshold": round(self.attack_threshold, 6),
                "class_confidence_threshold": round(self.class_confidence_threshold, 6),
                "model_state": "trained-on-labeled-data",
                "novelty_score": round(novelty_score, 8) if novelty_score is not None else None,
                "novelty_threshold": round(self.novelty_threshold, 8) if self.novelty_threshold is not None else None,
                "novelty_strength": round(novelty_strength, 6),
                "decision_evidence": {
                    "attack_probability_met_threshold": bool(is_attack),
                    "attack_threshold": round(self.attack_threshold, 6),
                    "top_attack_class": self.class_names[top_attack_class],
                    "top_attack_class_confidence": round(top_attack_confidence, 6),
                    "class_confidence_threshold": round(self.class_confidence_threshold, 6),
                    "benign_probability": round(benign_probability, 6),
                    "benign_profile_deviation": bool(is_novel),
                    "novelty_threshold": round(self.novelty_threshold, 8) if self.novelty_threshold is not None else None,
                },
                "novelty_evidence": self._explain_novelty(model_input) if is_novel else [],
                "explanation": self._explain(model_input, predicted_class, top_attack_class, classes)
                if verdict in {"Likely attack", "Likely benign"} else [],
            }
            if verdict == "Unknown anomaly":
                result["model_state"] = "open-set-review"
                result["review_note"] = "Outside the learned benign profile; this does not confirm a specific attack."
            if self.explanation_error:
                result["explanation_status"] = "unavailable: " + self.explanation_error[:240]
            return result
        except Exception as exc:
            return {
                "verdict": "Unclassified",
                "attack_probability": None,
                "model_state": "feature-error",
                "model_error": f"{type(exc).__name__}: {exc}",
            }

    def _explain(self, model_input, predicted_class: str, top_attack_class: int, classes: list[int]) -> list[dict]:
        if self.explainer is None or not predicted_class:
            return []
        try:
            scaled = self.model[:-1].transform(model_input) if hasattr(self.model, "steps") else model_input
            values = self.explainer.shap_values(scaled)
            class_index = classes.index(top_attack_class) if predicted_class != self.class_names.get(self.benign_class) else classes.index(self.benign_class)
            if isinstance(values, list):
                contributions = values[class_index][0]
            else:
                array = values
                if getattr(array, "ndim", 0) == 3:
                    contributions = array[0, :, class_index]
                else:
                    contributions = array[0]
            entries = []
            for name, value, contribution in zip(self.features, model_input.iloc[0].tolist(), contributions):
                signed = float(contribution)
                entries.append({"feature": name, "value": round(float(value), 6), "contribution": round(signed, 8),
                                "direction": "supports this class" if signed >= 0 else "opposes this class"})
            return sorted(entries, key=lambda row: abs(row["contribution"]), reverse=True)[:6]
        except Exception as exc:
            self.explanation_error = f"{type(exc).__name__}: {exc}"
            return []

    def _explain_novelty(self, model_input) -> list[dict]:
        reference = self.manifest.get("benign_feature_reference", {})
        if not isinstance(reference, dict):
            return []
        deviations = []
        for name, value in zip(self.features, model_input.iloc[0].tolist()):
            stats = reference.get(name, {})
            try:
                median = float(stats["median"])
                iqr = abs(float(stats["iqr"]))
                scale = max(iqr / 1.349, abs(median) * 1e-9, 1e-9)
                robust_z = (float(value) - median) / scale
                deviations.append({
                    "feature": name,
                    "value": round(float(value), 6),
                    "benign_median": round(median, 6),
                    "robust_deviation": round(robust_z, 3),
                    "direction": "above benign profile" if robust_z >= 0 else "below benign profile",
                })
            except (TypeError, ValueError, KeyError, OverflowError):
                continue
        return sorted(deviations, key=lambda row: abs(row["robust_deviation"]), reverse=True)[:6]
