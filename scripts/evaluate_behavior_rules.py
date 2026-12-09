"""Evaluate transparent stateful flow rules against labeled CICIDS-style files.

The evaluation processes each capture in timestamp order and reports separate
family precision/recall plus benign review rate. It is benchmark evidence only.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.train_live_classifier import _canonical_label, _find_column, _label_column  # noqa: E402
from src.utils.live_capture import LiveBehaviorMonitor  # noqa: E402


def _files(path: Path) -> list[Path]:
    return [path] if path.is_file() else sorted(path.rglob("*.csv"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data" / "raw" / "cicids2017_day_flows")
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "behavior_rule_evaluation.json")
    parser.add_argument("--max-rows-per-file", type=int, default=0,
                        help="Optional cap for a quick check; zero evaluates every input row")
    args = parser.parse_args()
    files = _files(args.data_dir)
    if not files:
        parser.error(f"No labeled CSV files found under {args.data_dir}")

    supports: Counter = Counter()
    true_positives: Counter = Counter()
    rule_alerts: Counter = Counter()
    alerts_on_benign: Counter = Counter()
    total_rows = 0
    fields = {
        "source": ("Source IP", "Src IP", "src_ip"),
        "destination": ("Destination IP", "Dst IP", "dst_ip"),
        "destination_port": ("Destination Port", "Dst Port", "dst_port"),
        "protocol": ("Protocol",),
        "timestamp": ("Timestamp", "Flow Start Time", "time"),
        "packet_rate": ("Flow Packets/s", "flow_pkts_s"),
        "byte_rate": ("Flow Bytes/s", "flow_byts_s"),
        "syn_flags": ("SYN Flag Count", "SYN Flag Cnt", "syn_flag_cnt"),
        "forward_packets": ("Total Fwd Packets", "Tot Fwd Pkts", "tot_fwd_pkts"),
        "backward_packets": ("Total Backward Packets", "Tot Bwd Pkts", "tot_bwd_pkts"),
    }
    family_markers = {
        "Port Scanning": ("port-scan-like",),
        "Brute Force": ("brute-force-like",),
        "DDoS/DoS": ("ddos-like fan-in",),
    }

    for path in files:
        header = list(pd.read_csv(path, nrows=0).columns)
        label_col = _label_column(header)
        if not label_col:
            print(f"Skip {path.name}: no label field", flush=True)
            continue
        columns = {name: next((col for col in (_find_column(header, option) for option in options) if col), None)
                   for name, options in fields.items()}
        usecols = list(dict.fromkeys([label_col, *(value for value in columns.values() if value)]))
        monitor = LiveBehaviorMonitor()
        seen = 0
        print(f"Evaluating chronological flows: {path.name}", flush=True)
        for chunk in pd.read_csv(path, usecols=usecols, chunksize=50_000, low_memory=False):
            for row in chunk.to_dict(orient="records"):
                if args.max_rows_per_file and seen >= args.max_rows_per_file:
                    break
                seen += 1
                total_rows += 1
                actual = _canonical_label(row.get(label_col)) or "UNLABELED"
                supports[actual] += 1
                record = {col: row.get(col) for col in columns.values() if col}
                indicators = monitor.evaluate(record)
                predicted = next((family for family, markers in family_markers.items()
                                  if any(marker in " ".join(indicators).casefold() for marker in markers)), "")
                if predicted:
                    rule_alerts[predicted] += 1
                    if actual == predicted:
                        true_positives[predicted] += 1
                    elif actual == "BENIGN":
                        alerts_on_benign[predicted] += 1
                if actual == "BENIGN":
                    for item in indicators:
                        lowered = item.casefold()
                        if "http(s) flow burst" in lowered:
                            alerts_on_benign["Web flow burst"] += 1
                        elif "high packet rate" in lowered:
                            alerts_on_benign["High packet rate"] += 1
                        elif "high byte rate" in lowered:
                            alerts_on_benign["High byte rate"] += 1
            if args.max_rows_per_file and seen >= args.max_rows_per_file:
                break

    metrics = {}
    for family in family_markers:
        predicted = int(rule_alerts[family])
        actual = int(supports[family])
        tp = int(true_positives[family])
        metrics[family] = {
            "support": actual, "rule_signals": predicted, "same_flow_label_matches": tp,
            "same_flow_label_match_fraction": tp / predicted if predicted else None,
            "same_flow_attack_label_coverage": tp / actual if actual else None,
            "benign_trigger_flows": int(alerts_on_benign[family]),
        }
    benign = int(supports["BENIGN"])
    report = {
        "rows_evaluated": total_rows,
        "files": [path.name for path in files],
        "flows_by_label": dict(supports),
        "rule_metrics": metrics,
        "benign_context_indicators_by_type": {name: int(alerts_on_benign[name]) for name in ("Web flow burst", "High packet rate", "High byte rate")},
        "benign_rows": benign,
        "benign_context_indicator_rate": sum(alerts_on_benign[name] for name in ("Web flow burst", "High packet rate", "High byte rate")) / benign if benign else None,
        "interpretation": "Chronological CICIDS benchmark, not independent target-network validation. Signal counts are per emitted flow-row trigger; same-flow label matches are conservative and are not event-level precision/recall. These heuristics are context-only in the product and cannot independently set an attack verdict or create an alert. Flow metadata cannot confirm login failure, exploit payloads, or compromise.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"Report written: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
