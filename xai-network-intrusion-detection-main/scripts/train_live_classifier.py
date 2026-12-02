"""Train a multiclass live-flow classifier from labeled CICIDS-style CSVs.

The output is an optional research artifact for the host sensor, not a claim
of production-grade detection. Validate it on representative target-network
traffic before operational reliance.
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import LabelEncoder, MinMaxScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.utils.live_classifier import live_feature_names  # noqa: E402

BENIGN_LABELS = {"benign", "benign traffic", "normal", "normal traffic", "0"}


def _norm(value: object) -> str:
    return "".join(ch.lower() for ch in str(value).strip().lstrip("\ufeff") if ch.isalnum())


def _canonical_label(value: object) -> str:
    label = " ".join(str(value).strip().split())
    normalized = _norm(label)
    if normalized in {"", "nan", "none", "null", "unknown", "na"}:
        return ""
    if label.casefold() in BENIGN_LABELS or normalized in {"benign", "normaltraffic", "normal"}:
        return "BENIGN"
    if "portscan" in normalized or "portscanning" in normalized:
        return "Port Scanning"
    if "ddos" in normalized or normalized.startswith("dos"):
        return "DDoS/DoS"
    if "webattack" in normalized or "sqlinjection" in normalized or normalized == "xss":
        return "Web Attacks"
    if "patator" in normalized or "bruteforce" in normalized or normalized == "brute":
        return "Brute Force"
    # CICIDS has sparse families such as Heartbleed; retain them in an explicit attack class.
    return "Other Attack"


def _find_column(columns, candidate: str) -> str | None:
    wanted = _norm(candidate)
    return next((str(column) for column in columns if _norm(column) == wanted), None)


def _label_column(columns) -> str | None:
    return next((_find_column(columns, name) for name in ("Label", "Class", "Attack Type") if _find_column(columns, name)), None)


def _sample_file(path: Path, features: list[str], cap: int, seed: int) -> pd.DataFrame:
    header = list(pd.read_csv(path, nrows=0).columns)
    label_col = _label_column(header)
    if not label_col:
        raise ValueError(f"{path.name}: no Label/Class/Attack Type column was found.")
    feature_cols = [_find_column(header, name) for name in features]
    missing = [name for name, column in zip(features, feature_cols) if column is None]
    if missing:
        raise ValueError(f"{path.name}: missing model features: {', '.join(missing[:12])}")
    reservoirs: dict[str, pd.DataFrame] = {}
    for chunk_number, chunk in enumerate(pd.read_csv(path, usecols=list(dict.fromkeys([label_col, *feature_cols])), chunksize=50_000, low_memory=False)):
        labels = chunk[label_col].map(_canonical_label)
        valid = labels.ne("") & ~labels.str.casefold().isin({"nan", "none"})
        frame = chunk.loc[valid, feature_cols].copy()
        frame.columns = features
        frame = frame.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
        frame["target"] = labels.loc[valid].to_numpy()
        frame["source_file"] = str(path.resolve())
        frame = frame.dropna(subset=features)
        for class_name in frame["target"].unique():
            candidates = frame.loc[frame["target"] == class_name]
            combined = pd.concat([reservoirs.get(class_name, candidates.iloc[0:0]), candidates], ignore_index=True)
            if len(combined) > cap:
                combined = combined.sample(n=cap, random_state=seed + chunk_number + sum(map(ord, class_name)))
            reservoirs[class_name] = combined
    return pd.concat(list(reservoirs.values()), ignore_index=True) if reservoirs else pd.DataFrame(columns=[*features, "target", "source_file"])


def _add_group_ids(data: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    """Keep identical feature vectors in one partition to reduce duplicate leakage."""
    result = data.copy()
    result["group_id"] = pd.util.hash_pandas_object(result[features].astype("float64"), index=False).astype("uint64").astype(str)
    return result


def _group_holdout(data: pd.DataFrame, *, test_size: float, seed: int,
                   fit_classes: set[int], validation_min_rows: int = 50) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Choose a deterministic group holdout with every class in fit and both labels represented in holdout."""
    groups = data["group_id"].to_numpy()
    labels = data["target_code"].to_numpy()
    benign = int(data.loc[data["target"] == "BENIGN", "target_code"].iloc[0])
    best = None
    splitter = GroupShuffleSplit(n_splits=200, test_size=test_size, random_state=seed)
    for fit_idx, hold_idx in splitter.split(data, labels, groups):
        fit, hold = data.iloc[fit_idx], data.iloc[hold_idx]
        fit_seen = set(fit["target_code"].astype(int))
        hold_seen = set(hold["target_code"].astype(int))
        if not fit_classes.issubset(fit_seen) or benign not in hold_seen or len(hold) < validation_min_rows:
            continue
        attack_rows = int((hold["target_code"] != benign).sum())
        benign_rows = int((hold["target_code"] == benign).sum())
        if attack_rows < validation_min_rows or benign_rows < validation_min_rows:
            continue
        coverage = len(hold_seen & fit_classes)
        balance = min(benign_rows, attack_rows)
        score = (coverage, balance, -abs(len(hold) / len(data) - test_size))
        if best is None or score > best[0]:
            best = (score, fit, hold)
    if best is None:
        raise ValueError("Could not form leakage-reduced grouped partitions with enough benign and attack rows. Add more labeled flows or reduce duplicate-heavy sampling; no random-row fallback is used.")
    return best[1], best[2]


def _source_file_holdout(data: pd.DataFrame, *, test_size: float, seed: int,
                         fit_classes: set[int], validation_min_rows: int = 50) -> tuple[pd.DataFrame, pd.DataFrame, list[str]]:
    """Prefer a file/day holdout so traffic from the same capture cannot span partitions."""
    group_count = data["source_file"].nunique()
    if group_count < 2:
        raise ValueError("A separate capture file is required for file-level validation.")
    groups = data["source_file"].to_numpy()
    labels = data["target_code"].to_numpy()
    benign = int(data.loc[data["target"] == "BENIGN", "target_code"].iloc[0])
    best = None
    splitter = GroupShuffleSplit(n_splits=300, test_size=test_size, random_state=seed)
    for fit_idx, hold_idx in splitter.split(data, labels, groups):
        fit, hold = data.iloc[fit_idx], data.iloc[hold_idx]
        if not fit_classes.issubset(set(fit["target_code"].astype(int))):
            continue
        # Repeated feature vectors can exist in different CSV files; purge them from the held-out side.
        fit_groups = set(fit["group_id"])
        hold = hold.loc[~hold["group_id"].isin(fit_groups)]
        hold_seen = set(hold["target_code"].astype(int))
        if benign not in hold_seen or len(hold) < validation_min_rows:
            continue
        benign_rows = int((hold["target_code"] == benign).sum())
        attack_rows = int((hold["target_code"] != benign).sum())
        if benign_rows < validation_min_rows or attack_rows < validation_min_rows:
            continue
        coverage = len(hold_seen & fit_classes)
        balance = min(benign_rows, attack_rows)
        ratio = len(hold) / len(data)
        score = (coverage, balance, -abs(ratio - test_size))
        if best is None or score > best[0]:
            best = (score, fit, hold)
    if best is None:
        raise ValueError("No held-out capture file kept every training class represented and supplied enough benign and attack flows.")
    held_files = sorted(best[2]["source_file"].unique().tolist())
    return best[1], best[2], held_files


def _open_set_file_holdout(data: pd.DataFrame, validation_min_rows: int = 50):
    """Hold out complete captures; single-capture families stay unknown to the model."""
    benign_code = int(data.loc[data["target"] == "BENIGN", "target_code"].iloc[0])
    support = data.groupby("target")["source_file"].nunique()
    trainable_names = set(support[support >= 2].index.astype(str)) | {"BENIGN"}
    trainable_codes = set(data.loc[data["target"].isin(trainable_names), "target_code"].astype(int))
    if len(trainable_codes) < 2:
        raise ValueError("No attack family occurs in at least two capture files.")
    files = set(data["source_file"].astype(str))
    # Always reserve captures that contain families seen nowhere else. They are
    # meaningful open-set checks, but must not leak into supervised fitting.
    single_capture_names = set(support[support == 1].index.astype(str)) - {"BENIGN"}
    held_files = set(data.loc[data["target"].isin(single_capture_names), "source_file"].astype(str))
    if not held_files:
        raise ValueError("No single-capture attack family is available for open-set evaluation.")

    # Add complete files that test known families while leaving at least one
    # training capture for every trainable family.
    while True:
        development_files = files - held_files
        development = data.loc[data["source_file"].astype(str).isin(development_files)
                                & data["target"].isin(trainable_names)]
        remaining_support = development.groupby("target")["source_file"].nunique()
        if not trainable_names.issubset(set(remaining_support.index.astype(str))):
            raise ValueError("Reserved open-set captures leave a trainable family without a training capture.")
        possible = []
        for source_file in sorted(development_files):
            candidate = data.loc[data["source_file"].astype(str) == source_file]
            candidate_attack = candidate.loc[candidate["target"] != "BENIGN"]
            if candidate_attack.empty or not set(candidate_attack["target"].astype(str)) & trainable_names:
                continue
            left = development.loc[development["source_file"].astype(str) != source_file]
            left_support = left.groupby("target")["source_file"].nunique()
            if not trainable_names.issubset(set(left_support.index.astype(str))):
                continue
            left_counts = left["target"].value_counts()
            if any(int(left_counts.get(name, 0)) < 100 for name in trainable_names):
                continue
            coverage = len(set(candidate_attack["target"].astype(str)) & trainable_names)
            possible.append(((coverage, len(candidate_attack)), source_file))
        if not possible:
            break
        _, chosen = max(possible)
        held_files.add(chosen)

    development_files = files - held_files
    development = data.loc[data["source_file"].astype(str).isin(development_files)
                            & data["target"].isin(trainable_names)].copy()
    counts = development["target"].value_counts()
    if not trainable_codes.issubset(set(development["target_code"].astype(int))) or any(
        int(counts.get(name, 0)) < 100 for name in trainable_names
    ):
        raise ValueError("Not enough capture-independent training support for each repeated family.")
    held = data.loc[data["source_file"].astype(str).isin(held_files)].copy()
    development_groups = set(development["group_id"].astype(str))
    held = held.loc[~held["group_id"].astype(str).isin(development_groups)]
    benign_rows = int((held["target_code"] == benign_code).sum())
    attack_rows = int((held["target_code"] != benign_code).sum())
    if benign_rows < validation_min_rows or attack_rows < validation_min_rows:
        raise ValueError("Held-out captures lack enough non-overlapping benign or attack flows.")
    return development, held, sorted(held_files), trainable_codes


def _choose_threshold(y_true: np.ndarray, scores: np.ndarray, max_fpr: float) -> tuple[float, dict]:
    candidates = sorted(set(float(x) for x in scores), reverse=True)
    candidates.insert(0, 1.000001)
    best = None
    for threshold in candidates:
        predictions = (scores >= threshold).astype(np.int8)
        tn, fp, fn, tp = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
        fpr = fp / max(fp + tn, 1)
        if fpr <= max_fpr:
            candidate = (tp / max(tp + fn, 1), -fpr, threshold, (tn, fp, fn, tp))
            if best is None or candidate[:3] > best[:3]:
                best = candidate
    if best is None:
        threshold, (tn, fp, fn, tp) = 1.000001, tuple(confusion_matrix(y_true, np.zeros_like(y_true), labels=[0, 1]).ravel())
    else:
        _, _, threshold, (tn, fp, fn, tp) = best
    predictions = (scores >= threshold).astype(np.int8)
    metrics = {
        "accuracy": float(accuracy_score(y_true, predictions)),
        "precision_attack": float(precision_score(y_true, predictions, zero_division=0)),
        "recall_attack": float(recall_score(y_true, predictions, zero_division=0)),
        "f1_attack": float(f1_score(y_true, predictions, zero_division=0)),
        "false_positive_rate": float(fp / max(fp + tn, 1)),
        "true_negative_rate": float(tn / max(tn + fp, 1)),
        "confusion_matrix_tn_fp_fn_tp": [int(tn), int(fp), int(fn), int(tp)],
        "rows": int(len(y_true)),
    }
    return float(threshold), metrics


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data" / "raw", help="Folder or single labeled CICIDS-style CSV file")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "models" / "live")
    parser.add_argument("--max-rows-per-class-per-file", type=int, default=3_000,
                        help="Bound training memory; each label is sampled per file up to this many rows")
    parser.add_argument("--max-validation-fpr", type=float, default=0.01)
    parser.add_argument("--validation-mode", choices=("grouped", "capture"), default="grouped",
                        help="grouped trains/tests all supplied families while keeping identical feature vectors together; capture reserves whole files and can leave single-file families open-set")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--confirm-labeled-data", action="store_true", help="Confirm CSVs contain authentic labeled flow data, not generated demo samples")
    args = parser.parse_args()
    if not args.confirm_labeled_data:
        parser.error("Pass --confirm-labeled-data only after confirming the CSVs contain authentic labeled flow records.")
    if args.max_rows_per_class_per_file < 100 or not 0 < args.max_validation_fpr < 0.5:
        parser.error("Use at least 100 sampled rows per class and an FPR target between 0 and 0.5.")
    if args.data_dir.is_file():
        files = [args.data_dir]
    else:
        excluded_parts = {"live", "runtime", "samples", "processed"}
        files = sorted(path for path in args.data_dir.rglob("*.csv") if path.is_file()
                       and not any(part.lower() in excluded_parts for part in path.parts)
                       and not any(term in path.stem.lower() for term in ("synthetic", "sample", "demo")))
    if not files:
        parser.error(f"No CSV files found under {args.data_dir}. Put labeled CICIDS CSV files there first.")
    headers = [list(pd.read_csv(path, nrows=0).columns) for path in files]
    for path, columns in zip(files, headers):
        if not _label_column(columns):
            parser.error(f"{path.name}: no Label, Class, or Attack Type column was found.")
    common = set(_norm(name) for name in headers[0])
    for columns in headers[1:]:
        common.intersection_update(_norm(name) for name in columns)
    features = live_feature_names(ROOT, common)
    if len(features) < 20:
        parser.error(f"Only {len(features)} live-compatible model features are shared; at least 20 are required.")
    frames = []
    for index, path in enumerate(files):
        print(f"Reading labeled flows: {path}", flush=True)
        sampled = _sample_file(path, features, args.max_rows_per_class_per_file, args.seed + index * 10_000)
        if not sampled.empty:
            frames.append(sampled)
    if not frames:
        parser.error("The CSV files contained no usable finite numeric flows.")
    data = pd.concat(frames, ignore_index=True)
    data = _add_group_ids(data, features)
    counts = data["target"].value_counts()
    if "BENIGN" not in counts or len(counts) < 2:
        parser.error("Training requires BENIGN/NORMAL rows and at least one attack family.")
    if int(counts.min()) < 100:
        parser.error("Each class needs at least 100 usable sampled flows for grouped fit/calibration/test partitions.")
    encoder = LabelEncoder().fit(data["target"])
    data["target_code"] = encoder.transform(data["target"])
    benign_code = int(encoder.transform(["BENIGN"])[0])
    expected_classes = set(data["target_code"].astype(int))
    heldout_files: list[str] = []
    if args.validation_mode == "capture" and data["source_file"].nunique() > 1:
        try:
            development, test, heldout_files, expected_classes = _open_set_file_holdout(data, validation_min_rows=50)
            split_method = "held-out full capture file for final test; single-capture attack families withheld from training as open-set cases; exact-feature-vector grouped fit/calibration split"
        except ValueError as exc:
            print(f"Open-set file-level validation unavailable: {exc}", flush=True)
            try:
                development, test = _group_holdout(data, test_size=0.20, seed=args.seed,
                                                   fit_classes=expected_classes, validation_min_rows=50)
            except ValueError as fallback_exc:
                parser.error(str(fallback_exc))
            split_method = "exact-feature-vector grouped fit/calibration/test; input files lacked a usable held-out capture"
    else:
        development, test = _group_holdout(data, test_size=0.20, seed=args.seed,
                                           fit_classes=expected_classes, validation_min_rows=50)
        scope = "capture files may be shared across partitions; no temporal/site holdout"
        split_method = f"exact-feature-vector grouped fit/calibration/test; {scope}"
    try:
        fit, calibration = _group_holdout(development, test_size=0.18, seed=args.seed + 1,
                                          fit_classes=expected_classes, validation_min_rows=50)
    except ValueError as exc:
        parser.error(str(exc))
    split_method += "; approximate rows fit/calibration/test=" + "/".join(
        str(round(100 * len(part) / len(data), 1)) for part in (fit, calibration, test)
    )
    classifier = make_pipeline(MinMaxScaler(), RandomForestClassifier(
        n_estimators=180, max_depth=24, min_samples_leaf=2,
        class_weight="balanced_subsample", n_jobs=-1, random_state=args.seed,
    ))
    classifier.fit(fit[features], fit["target_code"].astype(np.int32))
    estimator = classifier[-1]
    calibration_probabilities = classifier.predict_proba(calibration[features])
    classes = [int(code) for code in estimator.classes_]
    benign_index = classes.index(benign_code)
    calibration_attack_scores = 1.0 - calibration_probabilities[:, benign_index]
    calibration_attack_truth = (calibration["target_code"].to_numpy() != benign_code).astype(np.int8)
    threshold, calibration_binary_metrics = _choose_threshold(calibration_attack_truth, calibration_attack_scores, args.max_validation_fpr)

    # Novelty is a benign-profile deviation score, surfaced as a review signal, not an attack verdict.
    novelty = make_pipeline(MinMaxScaler(), IsolationForest(
        n_estimators=160, contamination="auto", random_state=args.seed, n_jobs=-1,
    ))
    fit_benign = fit.loc[fit["target_code"] == benign_code, features]
    calibration_benign = calibration.loc[calibration["target_code"] == benign_code, features]
    if len(fit_benign) < 100 or len(calibration_benign) < 50:
        parser.error("Need at least 100 benign fit rows and 50 benign calibration rows for novelty screening.")
    novelty.fit(fit_benign)
    calibration_novelty_scores = -novelty.score_samples(calibration_benign)
    novelty_threshold = float(np.quantile(calibration_novelty_scores, 1.0 - args.max_validation_fpr))
    test_novelty_scores = -novelty.score_samples(test[features])
    test_novelty_flags = test_novelty_scores >= novelty_threshold
    test_benign_mask = test["target_code"].to_numpy() == benign_code
    novelty_test_metrics = {
        "benign_false_positive_rate": float(test_novelty_flags[test_benign_mask].mean()) if test_benign_mask.any() else None,
        "attack_review_rate": float(test_novelty_flags[~test_benign_mask].mean()) if (~test_benign_mask).any() else None,
        "threshold": novelty_threshold,
        "rows": int(len(test_novelty_flags)),
        "note": "Deviation from benign profile; attack_review_rate is not attack-classification recall.",
    }
    benign_reference = {}
    for feature in features:
        values = fit_benign[feature].to_numpy(dtype=float)
        benign_reference[feature] = {
            "median": float(np.median(values)),
            "iqr": float(np.quantile(values, 0.75) - np.quantile(values, 0.25)),
        }

    # All final metrics are measured once on the untouched grouped test partition.
    probabilities = classifier.predict_proba(test[features])
    attack_scores = 1.0 - probabilities[:, benign_index]
    attack_truth = (test["target_code"].to_numpy() != benign_code).astype(np.int8)
    _, binary_metrics = _choose_threshold(attack_truth, attack_scores, 1.0)
    binary_predictions = (attack_scores >= threshold).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(attack_truth, binary_predictions, labels=[0, 1]).ravel()
    binary_metrics.update({
        "accuracy": float(accuracy_score(attack_truth, binary_predictions)),
        "precision_attack": float(precision_score(attack_truth, binary_predictions, zero_division=0)),
        "recall_attack": float(recall_score(attack_truth, binary_predictions, zero_division=0)),
        "f1_attack": float(f1_score(attack_truth, binary_predictions, zero_division=0)),
        "false_positive_rate": float(fp / max(fp + tn, 1)),
        "true_negative_rate": float(tn / max(tn + fp, 1)),
        "confusion_matrix_tn_fp_fn_tp": [int(tn), int(fp), int(fn), int(tp)],
        "rows": int(len(attack_truth)),
    })
    predictions = estimator.classes_[np.argmax(probabilities, axis=1)]
    report = classification_report(test["target_code"], predictions, labels=classes,
                                   target_names=[encoder.inverse_transform([code])[0] for code in classes],
                                   output_dict=True, zero_division=0)
    per_class = {name: {metric: float(values[metric]) for metric in ("precision", "recall", "f1-score", "support")}
                 for name, values in report.items() if isinstance(values, dict) and "precision" in values}
    # Preserve the untouched test partition for metrics, then deploy on all
    # development rows (fit + calibration) so calibration does not waste data.
    classifier.fit(development[features], development["target_code"].astype(np.int32))
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(classifier, output_dir / "live_classifier.joblib", compress=3)
    joblib.dump(classifier, output_dir / "binary_classifier.joblib", compress=3)
    training_groups_path = output_dir / "training_feature_groups.json.gz"
    training_groups = sorted(set(pd.concat([fit, calibration])["group_id"].astype(str)))
    with gzip.open(training_groups_path, "wt", encoding="utf-8") as handle:
        json.dump(training_groups, handle)
    manifest = {
        "artifact_schema": 1,
        "classifier_type": "multiclass_live_flow",
        "training_data_acknowledged": True,
        "dataset": "User-supplied labeled CICIDS flow CSVs",
        "training_files": sorted({Path(name).name for name in pd.concat([fit, calibration])["source_file"]}),
        "all_input_files": [path.name for path in files],
        "heldout_test_files": [Path(name).name for name in heldout_files],
        "open_set_test_labels": sorted(set(test["target"].astype(str)) - set(encoder.inverse_transform(sorted(expected_classes)))),
        "label_semantics": "Known CICIDS families are grouped into Brute Force, DDoS/DoS, Port Scanning, and Web Attacks; residual non-benign families map to Other Attack; benign aliases map to BENIGN.",
        "features": features,
        "labels": {str(int(code)): str(encoder.inverse_transform([int(code)])[0]) for code in classes},
        "benign_label": "BENIGN",
        "training_rows": {name: int(value) for name, value in fit["target"].value_counts().items()},
        "fit_and_calibration_feature_groups": len(training_groups),
        "calibration_rows": {name: int(value) for name, value in calibration["target"].value_counts().items()},
        "validation_rows": {name: int(value) for name, value in test["target"].value_counts().items()},
        "validation_split": split_method,
        "validation_grouping": ("Exact duplicate feature vectors stay together. In grouped mode, capture files may occur in both partitions, so this is not temporal, independent-capture, or cross-site validation."
                                if args.validation_mode == "grouped" else
                                "Whole source capture file(s) are held out where possible; repeated exact feature vectors are purged from the held-out side. This does not establish cross-site validation."),
        "validation_mode": args.validation_mode,
        "requested_max_validation_fpr": args.max_validation_fpr,
        "attack_threshold": threshold,
        "class_confidence_threshold": 0.35,
        "calibration_binary_metrics": calibration_binary_metrics,
        "novelty_threshold": novelty_threshold,
        "benign_feature_reference": benign_reference,
        "novelty_calibration": {"method": "benign calibration score quantile", "target_false_positive_rate": args.max_validation_fpr,
                                "benign_calibration_rows": int(len(calibration_benign))},
        "novelty_test_metrics": novelty_test_metrics,
        "binary_attack_validation_metrics": binary_metrics,
        "multiclass_validation_metrics": {
            "accuracy": float(accuracy_score(test["target_code"], predictions)),
            "macro_f1": float(f1_score(test["target_code"], predictions, average="macro", zero_division=0)),
            "per_class": per_class,
        },
        "deployment_status": "research-only; grouped benchmark validation is not independent capture validation; evaluate on an authorized, separate target network before operational use",
    }
    joblib.dump(novelty, output_dir / "novelty_detector.joblib", compress=3)
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"artifact": str(output_dir), "classes": manifest["labels"], "threshold": threshold,
                      "binary_attack_validation": binary_metrics, "multiclass_validation": manifest["multiclass_validation_metrics"],
                      "calibration_binary": calibration_binary_metrics, "novelty_test": novelty_test_metrics,
                      "split": split_method}, indent=2))
    print("Grouped validation is not temporal or cross-site validation. Novelty means deviation from benign training profile, not confirmed attack.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
