"""Evaluate the deployed live classifier on labeled flows it did not train on.

By default, files used for training and exact feature vectors seen during fit or
calibration are excluded. The output distinguishes known-family classification
from open-set review and is not a claim of production readiness.
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path
from collections import Counter, defaultdict

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.train_live_classifier import _canonical_label, _find_column, _label_column, _norm  # noqa: E402
from src.utils.live_classifier import LiveFlowClassifier, _CAPTURE_KEYS  # noqa: E402
from src.utils.risk import score_flow  # noqa: E402


def _candidate_files(data_path: Path, training_files: set[str]) -> list[Path]:
    paths = [data_path] if data_path.is_file() else sorted(data_path.rglob("*.csv"))
    excluded = {"live", "runtime", "samples", "processed"}
    return [path for path in paths if path.is_file()
            and not any(part.casefold() in excluded for part in path.parts)
            and not any(tag in path.stem.casefold() for tag in ("synthetic", "sample", "demo"))
            and path.name not in training_files]


def _sample_file(path: Path, features: list[str], cap: int, seed: int,
                 trained_groups: set[str]) -> tuple[pd.DataFrame, int, int]:
    columns = list(pd.read_csv(path, nrows=0).columns)
    label_col = _label_column(columns)
    if not label_col:
        raise ValueError(f"{path.name}: missing Label/Class/Attack Type column")
    feature_cols = [_find_column(columns, feature) for feature in features]
    missing = [name for name, col in zip(features, feature_cols) if col is None]
    if missing:
        raise ValueError(f"{path.name}: missing live features: {', '.join(missing[:8])}")
    meta_names = {
        "source": ("Source IP", "Src IP", "src_ip"),
        "destination": ("Destination IP", "Dst IP", "dst_ip"),
        "timestamp": ("Timestamp", "Flow Start Time", "time"),
        "source_port": ("Source Port", "Src Port", "src_port"),
        "destination_port": ("Destination Port", "Dst Port", "dst_port"),
        "protocol": ("Protocol",),
    }
    meta_cols = {key: next((col for col in (_find_column(columns, n) for n in names) if col), None)
                 for key, names in meta_names.items()}
    usecols = list(dict.fromkeys([label_col, *feature_cols, *(col for col in meta_cols.values() if col)]))
    reservoirs: dict[str, pd.DataFrame] = {}
    overlap_rows = usable_rows = 0
    for chunk_no, chunk in enumerate(pd.read_csv(path, usecols=usecols, chunksize=50_000, low_memory=False)):
        targets = chunk[label_col].map(_canonical_label)
        frame = chunk[feature_cols].copy()
        frame.columns = features
        frame = frame.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
        valid = frame.notna().all(axis=1) & targets.notna()
        frame = frame.loc[valid].astype("float64").copy()
        targets = targets.loc[valid]
        if frame.empty:
            continue
        group_ids = pd.util.hash_pandas_object(frame[features].astype("float64"), index=False).astype("uint64").astype(str)
        overlap = group_ids.isin(trained_groups)
        overlap_rows += int(overlap.sum())
        frame = frame.loc[~overlap].copy()
        targets = targets.loc[~overlap]
        group_ids = group_ids.loc[~overlap]
        usable_rows += len(frame)
        frame["target"] = targets.to_numpy()
        frame["group_id"] = group_ids.to_numpy()
        frame["source_file"] = path.name
        for name, col in meta_cols.items():
            frame[name] = chunk.loc[frame.index, col].to_numpy() if col else ""
        for label in frame["target"].unique():
            candidates = frame.loc[frame["target"] == label]
            combined = pd.concat([reservoirs.get(label, candidates.iloc[0:0]), candidates], ignore_index=True)
            if len(combined) > cap:
                combined = combined.sample(n=cap, random_state=seed + chunk_no + sum(map(ord, label)))
            reservoirs[label] = combined
    sampled = pd.concat(list(reservoirs.values()), ignore_index=True) if reservoirs else pd.DataFrame()
    return sampled, overlap_rows, usable_rows


def _record(row: pd.Series, features: list[str]) -> dict:
    result = {_CAPTURE_KEYS[name]: row[name] for name in features}
    for key in ("source", "destination", "source_port", "destination_port", "protocol", "timestamp"):
        value = row.get(key, "")
        if pd.notna(value) and str(value):
            destination_key = {"source": "src_ip", "destination": "dst_ip", "source_port": "src_port",
                               "destination_port": "dst_port", "protocol": "Protocol", "timestamp": "Timestamp"}[key]
            result[destination_key] = str(value)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True, help="Independent labeled CSV file or folder of daily capture CSVs")
    parser.add_argument("--model-dir", type=Path, default=ROOT / "models" / "live")
    parser.add_argument("--max-rows-per-class-per-file", type=int, default=2_000,
                        help="Deterministic cap for bounded-memory evaluation; use 10000 for deeper analysis")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    parser.add_argument("--allow-training-overlap", action="store_true",
                        help="Allow file-level overlap for debugging only; report is marked non-independent")
    args = parser.parse_args()
    if args.max_rows_per_class_per_file < 1:
        parser.error("--max-rows-per-class-per-file must be positive")
    classifier = LiveFlowClassifier(ROOT, model_dir=args.model_dir)
    if classifier.model is None:
        parser.error("No valid models/live live classifier is installed.")
    manifest = classifier.manifest
    training_files = set(manifest.get("training_files", []))
    candidate_files = _candidate_files(args.data_dir, set() if args.allow_training_overlap else training_files)
    if not candidate_files:
        parser.error("No files remain that are independent of the classifier's training files. Use separate capture files or --allow-training-overlap for diagnostics only.")
    trained_group_path = args.model_dir / "training_feature_groups.json.gz"
    trained_groups: set[str] = set()
    if trained_group_path.exists():
        with gzip.open(trained_group_path, "rt", encoding="utf-8") as handle:
            trained_groups = set(json.load(handle))
    elif not args.allow_training_overlap:
        parser.error("Missing training_feature_groups.json.gz; retrain with the current trainer before independent evaluation.")

    sampled_frames = []
    overlap_rows = usable_rows = 0
    for index, path in enumerate(candidate_files):
        print(f"Reading evaluation flows: {path.name}", flush=True)
        sampled, overlaps, usable = _sample_file(path, classifier.features, args.max_rows_per_class_per_file,
                                                 7300 + index, trained_groups)
        overlap_rows += overlaps
        usable_rows += usable
        if not sampled.empty:
            sampled_frames.append(sampled)
    if not sampled_frames:
        parser.error("No non-overlapping finite evaluation flows were found.")
    data = pd.concat(sampled_frames, ignore_index=True)
    known_classes = set(classifier.class_names.values())
    # Batch inference keeps a multi-capture audit practical; explanations are
    # generated interactively by the dashboard, not for each audit row.
    probabilities = classifier.model.predict_proba(data[classifier.features])
    class_codes = [int(value) for value in classifier.model.classes_]
    benign_index = class_codes.index(int(classifier.benign_class))
    attack_indices = [index for index, code in enumerate(class_codes) if code != int(classifier.benign_class)]
    attack_scores = 1.0 - probabilities[:, benign_index]
    top_indices = np.asarray(attack_indices)[np.argmax(probabilities[:, attack_indices], axis=1)]
    top_confidence = probabilities[np.arange(len(data)), top_indices]
    if classifier.novelty_detector is not None and classifier.novelty_threshold is not None:
        novelty_scores = -classifier.novelty_detector.score_samples(data[classifier.features])
    else:
        novelty_scores = np.full(len(data), -np.inf)
    predictions: list[str] = []
    verdicts: list[str] = []
    risk_rows: list[dict] = []
    unknown_rows: list[tuple[str, str]] = []
    for index, (_, row) in enumerate(data.iterrows()):
        record = _record(row, classifier.features)
        attack_probability = float(attack_scores[index])
        benign_probability = float(probabilities[index, benign_index])
        is_attack = attack_probability >= classifier.attack_threshold
        is_novel = novelty_scores[index] >= float(classifier.novelty_threshold or np.inf)
        class_code = class_codes[int(top_indices[index])]
        class_probability = float(top_confidence[index])
        if is_attack and class_probability >= classifier.class_confidence_threshold:
            verdict = "Likely attack"
            attack_type = classifier.class_names[class_code]
        elif is_attack and is_novel:
            verdict, attack_type = "Unknown anomaly", "Unknown anomaly (review)"
        elif is_novel:
            verdict, attack_type = "Unknown anomaly", "Unknown anomaly (review)"
        elif benign_probability >= classifier.class_confidence_threshold:
            verdict, attack_type = "Likely benign", classifier.class_names[int(classifier.benign_class)]
        else:
            verdict, attack_type = "Unclassified", ""
        predicted = attack_type if verdict in {"Likely attack", "Likely benign"} else "REVIEW"
        actual = str(row["target"])
        if actual not in known_classes and actual != "BENIGN":
            unknown_rows.append((actual, verdict))
        predictions.append(predicted)
        verdicts.append(verdict)
        result = {"verdict": verdict, "attack_type": attack_type,
                  "attack_probability": attack_probability,
                  "novelty_strength": max(0.0, min(1.0, float(novelty_scores[index] / max(classifier.novelty_threshold or np.inf, 1e-12) - 1.0))) if np.isfinite(novelty_scores[index]) else 0.0,
                  "novelty_score": float(novelty_scores[index]) if np.isfinite(novelty_scores[index]) else 0.0}
        scored = score_flow(record, result, [])
        risk_rows.append({"actual": actual, "score": scored["risk_score"], "level": scored["risk_level"]})

    data["prediction"] = predictions
    data["verdict"] = verdicts
    evaluated_known = data["target"].isin(known_classes)
    known = data.loc[evaluated_known]
    labels = sorted(known_classes | {"REVIEW"})
    known_metrics = {}
    if not known.empty:
        known_metrics = {
            "accuracy_including_review_abstentions": float(accuracy_score(known["target"], known["prediction"])),
            "macro_f1_including_review_abstentions": float(f1_score(known["target"], known["prediction"], labels=labels, average="macro", zero_division=0)),
            "confusion_matrix_labels": labels,
            "confusion_matrix": confusion_matrix(known["target"], known["prediction"], labels=labels).tolist(),
            "per_class": classification_report(known["target"], known["prediction"], labels=labels,
                                                output_dict=True, zero_division=0),
            "rows": int(len(known)),
        }
    benign = data["target"].eq("BENIGN")
    attack = ~benign
    raised_review = data["verdict"].isin(["Likely attack", "Unknown anomaly"])
    binary_metrics = {
        "benign_false_alert_rate": float(raised_review[benign].mean()) if benign.any() else None,
        "known_attack_alert_rate": float(raised_review[attack & evaluated_known].mean()) if (attack & evaluated_known).any() else None,
        "unknown_attack_review_rate": float(raised_review[~evaluated_known & attack].mean()) if (~evaluated_known & attack).any() else None,
        "unknown_attack_forced_known_family_rate": float(data.loc[~evaluated_known & attack, "verdict"].eq("Likely attack").mean()) if (~evaluated_known & attack).any() else None,
    }
    risk_summary = {}
    risk_df = pd.DataFrame(risk_rows)
    for label, group in risk_df.groupby("actual"):
        risk_summary[str(label)] = {
            "mean_triage_score": round(float(group["score"].mean()), 2),
            "high_or_critical_share": float(group["level"].isin(["High", "Critical"]).mean()),
            "rows": int(len(group)),
        }
    report = {
        "independent_of_training_files": not bool(set(path.name for path in candidate_files) & training_files),
        "training_files": sorted(training_files),
        "evaluation_files": [path.name for path in candidate_files],
        "exact_training_feature_overlaps_removed": overlap_rows,
        "finite_nonoverlap_rows_before_sampling": usable_rows,
        "sampled_evaluation_rows": int(len(data)),
        "known_family_classification": known_metrics,
        "binary_alert_metrics": binary_metrics,
        "unseen_attack_families": dict(Counter(label for label, _ in unknown_rows)),
        "risk_triage_by_label": risk_summary,
        "interpretation": "Research evaluation only. File separation and duplicate removal reduce leakage; dataset transfer does not establish real-network performance. Unseen-family review and risk triage are signals, not proof of attacks or calibrated business impact.",
    }
    # A visible acceptance gate prevents an internally strong random split from
    # being mistaken for a capture-generalizing model. These are project demo
    # criteria, not universal SOC or regulatory thresholds.
    gate_criteria = {
        "minimum_known_attack_alert_rate": 0.50,
        "maximum_benign_false_alert_rate": 0.05,
        "basis": "Project research gate only; not an industry-standard production threshold.",
    }
    gate_passed = bool(
        report["independent_of_training_files"]
        and binary_metrics["known_attack_alert_rate"] is not None
        and binary_metrics["benign_false_alert_rate"] is not None
        and binary_metrics["known_attack_alert_rate"] >= gate_criteria["minimum_known_attack_alert_rate"]
        and binary_metrics["benign_false_alert_rate"] <= gate_criteria["maximum_benign_false_alert_rate"]
    )
    gate_status = ("not_independent" if not report["independent_of_training_files"]
                   else "passed" if gate_passed else "failed")
    report["capture_generalization_gate"] = {
        "status": gate_status,
        "criteria": gate_criteria,
        "note": "Passing is necessary for this project demo, not sufficient evidence of production readiness.",
    }
    manifest_path = args.model_dir / "manifest.json"
    if manifest_path.exists():
        installed_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        installed_manifest["independent_capture_evaluation"] = {
            "status": gate_status,
            "independent_of_training_files": report["independent_of_training_files"],
            "evaluation_files": report["evaluation_files"],
            "sampled_evaluation_rows": report["sampled_evaluation_rows"],
            "known_attack_alert_rate": binary_metrics["known_attack_alert_rate"],
            "benign_false_alert_rate": binary_metrics["benign_false_alert_rate"],
            "criteria": gate_criteria,
            "report_file": str(args.output.name) if args.output else "not saved",
        }
        installed_manifest["deployment_status"] = (
            "research-only; independent capture gate passed, but authorized target-network validation is still required"
            if gate_passed else
            "not validated for operational alerting; grouped evaluation reused training capture files and is not independent"
            if not report["independent_of_training_files"] else
            "not validated for operational alerting; independent capture generalization gate failed"
        )
        manifest_path.write_text(json.dumps(installed_manifest, indent=2) + "\n", encoding="utf-8")
    output = json.dumps(report, indent=2)
    print(output)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output + "\n", encoding="utf-8")
        print(f"Report written: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
