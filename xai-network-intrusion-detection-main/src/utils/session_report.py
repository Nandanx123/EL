"""Build an honest, portable export for one SentinelX live-capture session."""
from __future__ import annotations

import io
import json
import math
import time
import zipfile
from datetime import datetime, timezone
from html import escape
from typing import Any

import pandas as pd


def _number(value: object) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _count(frame: pd.DataFrame, column: str, value: str) -> int:
    if frame.empty or column not in frame:
        return 0
    return int(frame[column].fillna("").astype(str).str.casefold().eq(value.casefold()).sum())


def _safe_mean(frame: pd.DataFrame, column: str) -> float | None:
    if frame.empty or column not in frame:
        return None
    values = pd.to_numeric(frame[column], errors="coerce").dropna()
    return float(values.mean()) if not values.empty else None


def _display(value: object, suffix: str = "") -> str:
    if isinstance(value, float):
        return f"{value:.2f}{suffix}"
    return str(value)


def _markdown_table(frame: pd.DataFrame) -> str:
    """Render a tiny Markdown table without the optional tabulate package."""
    if frame.empty:
        return "No completed flow records."
    columns = [str(column) for column in frame.columns]
    lines = ["| " + " | ".join(columns) + " |", "|" + "|".join("---" for _ in columns) + "|"]
    for row in frame.fillna("").astype(str).itertuples(index=False, name=None):
        lines.append("| " + " | ".join(value.replace("|", "\\|") for value in row) + " |")
    return "\n".join(lines)


def _svg_bar_chart(title: str, rows: list[tuple[str, int]], colors: dict[str, str] | None = None) -> str:
    """Create a portable SVG bar chart without browser or image dependencies."""
    colors = colors or {}
    chart_rows = rows[:8] or [("No data", 0)]
    width, left, top, row_height = 920, 240, 66, 42
    height = top + len(chart_rows) * row_height + 34
    maximum = max((count for _, count in chart_rows), default=1) or 1
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#07120b"/>',
        f'<text x="24" y="34" fill="#d9ffe4" font-family="Segoe UI,Arial" font-size="20" font-weight="700">{escape(title)}</text>',
        '<line x1="240" y1="48" x2="890" y2="48" stroke="#24442f" stroke-width="1"/>',
    ]
    for index, (label, count) in enumerate(chart_rows):
        y = top + index * row_height
        visible_label = str(label)[:34] + ("…" if len(str(label)) > 34 else "")
        bar_width = int(620 * max(0, count) / maximum)
        color = colors.get(str(label), "#62ff8b")
        parts.extend([
            f'<text x="24" y="{y + 19}" fill="#c7d9cd" font-family="Segoe UI,Arial" font-size="15">{escape(visible_label)}</text>',
            f'<rect x="240" y="{y}" width="{bar_width}" height="24" rx="4" fill="{color}"/>',
            f'<text x="{250 + bar_width}" y="{y + 18}" fill="#effff3" font-family="Segoe UI,Arial" font-size="15" font-weight="700">{int(count):,}</text>',
        ])
    parts.append("</svg>")
    return "\n".join(parts)


def build_live_session_export(
    snapshot: dict[str, Any], classifier_status: dict[str, Any] | None = None,
    generated_at: float | None = None,
) -> dict[str, Any]:
    """Return ZIP bytes plus displayable metrics for a captured live session.

    Accuracy requires trusted ground-truth labels. Live network flows generally
    do not have those labels, so the report deliberately separates live output
    confidence from any offline validation metric published with the model.
    """
    generated_at = generated_at or time.time()
    classifier_status = classifier_status or {}
    status = dict(snapshot.get("status") or {})
    flows = list(snapshot.get("flows") or [])
    incidents = list(snapshot.get("incidents") or [])
    flow_frame = pd.DataFrame(flows)
    incident_frame = pd.DataFrame(incidents)
    if not flow_frame.empty:
        flow_frame = flow_frame.sort_values("captured_epoch", kind="stable") if "captured_epoch" in flow_frame else flow_frame

    started_at = _number(status.get("started_at"))
    ended_at = _number(status.get("updated_at")) or generated_at
    duration_seconds = max(0.0, ended_at - started_at) if started_at else None
    unique_sources = int(flow_frame["source"].replace("", pd.NA).nunique()) if "source" in flow_frame else 0
    unique_destinations = int(flow_frame["destination"].replace("", pd.NA).nunique()) if "destination" in flow_frame else 0
    review_signals = _count(flow_frame, "status", "needs review")
    high_risk = _count(flow_frame, "risk_level", "high")
    critical_risk = _count(flow_frame, "risk_level", "critical")
    avg_risk = _safe_mean(flow_frame, "risk_score")
    avg_confidence = _safe_mean(flow_frame, "classifier_confidence")
    avg_attack_probability = _safe_mean(flow_frame, "attack_probability")
    benchmark_accuracy = _number(classifier_status.get("benchmark_accuracy"))
    benchmark_macro_f1 = _number(classifier_status.get("benchmark_macro_f1"))

    metrics = [
        {"Metric": "Session capture state", "Value": str(status.get("state", "unknown")).title(), "Interpretation": "Sensor state when the report was generated."},
        {"Metric": "Packets observed", "Value": int(status.get("packets") or 0), "Interpretation": "Packets visible to this host's selected network interface."},
        {"Metric": "Completed flows reported by sensor", "Value": int(status.get("flows_total") or 0), "Interpretation": "Total completed flows counted during this capture session."},
        {"Metric": "Completed flows exported", "Value": len(flow_frame), "Interpretation": "Connection summaries available at export time."},
        {"Metric": "Session duration", "Value": _display(duration_seconds / 60, " minutes") if duration_seconds is not None else "Unavailable", "Interpretation": "From capture start to most recent sensor update."},
        {"Metric": "Unique source endpoints", "Value": unique_sources, "Interpretation": "Distinct source IPs in the exported flow records."},
        {"Metric": "Unique destination endpoints", "Value": unique_destinations, "Interpretation": "Distinct destination IPs in the exported flow records."},
        {"Metric": "Flows requiring review", "Value": review_signals, "Interpretation": "Flows marked Likely attack or Unknown anomaly for analyst review."},
        {"Metric": "High-risk flows", "Value": high_risk, "Interpretation": "Risk-prioritised flows; not proof of an attack."},
        {"Metric": "Critical-risk flows", "Value": critical_risk, "Interpretation": "Highest-priority triage flows; investigate before taking action."},
        {"Metric": "Correlated incidents", "Value": int(status.get("correlated_incidents") or 0), "Interpretation": "Groups of related review signals in the correlation window."},
        {"Metric": "Mean risk score", "Value": _display(avg_risk) if avg_risk is not None else "Unavailable", "Interpretation": "Average SentinelX triage score on a 0–100 scale."},
        {"Metric": "Mean model confidence", "Value": _display(avg_confidence * 100, "%") if avg_confidence is not None else "Unavailable", "Interpretation": "Average classifier confidence; it is not measured live accuracy."},
        {"Metric": "Mean attack probability", "Value": _display(avg_attack_probability * 100, "%") if avg_attack_probability is not None else "Unavailable", "Interpretation": "Average model attack probability; it is not a verified incident rate."},
        {"Metric": "Live-capture accuracy", "Value": "Not measurable without labelled ground truth", "Interpretation": "Captured traffic has no confirmed benign/attack labels, so claiming live accuracy would be misleading."},
        {"Metric": "Published offline validation accuracy", "Value": _display(benchmark_accuracy * 100, "%") if benchmark_accuracy is not None else "Not available", "Interpretation": "Model-artifact evaluation only; it does not prove accuracy on this live network."},
        {"Metric": "Published offline validation macro-F1", "Value": _display(benchmark_macro_f1) if benchmark_macro_f1 is not None else "Not available", "Interpretation": "Balanced offline class metric; it does not prove live accuracy."},
    ]
    metric_frame = pd.DataFrame(metrics)
    verdicts = (flow_frame.get("model_verdict", pd.Series(dtype=str)).fillna("Unclassified").astype(str).value_counts().rename_axis("Model verdict").reset_index(name="Flows"))
    risks = (flow_frame.get("risk_level", pd.Series(dtype=str)).fillna("Unscored").astype(str).value_counts().rename_axis("Risk level").reset_index(name="Flows"))
    destinations = (flow_frame.get("destination", pd.Series(dtype=str)).fillna("Unknown").replace("", "Unknown").astype(str).value_counts().head(8).rename_axis("Destination").reset_index(name="Flows"))
    risk_colors = {"Critical": "#ef476f", "High": "#ff7f50", "Medium": "#f4c95d", "Low": "#42c7b4", "Unscored": "#718078"}
    visuals = {
        "visuals/risk_priority.svg": _svg_bar_chart("Risk-priority distribution", list(risks.itertuples(index=False, name=None)), risk_colors),
        "visuals/model_verdicts.svg": _svg_bar_chart("Model-verdict distribution", list(verdicts.itertuples(index=False, name=None))),
        "visuals/top_destinations.svg": _svg_bar_chart("Most active destinations", list(destinations.itertuples(index=False, name=None)), {"Unknown": "#718078"}),
    }
    metadata = {
        "report_generated_utc": datetime.fromtimestamp(generated_at, tz=timezone.utc).isoformat(),
        "capture_started_utc": datetime.fromtimestamp(started_at, tz=timezone.utc).isoformat() if started_at else None,
        "capture_last_updated_utc": datetime.fromtimestamp(ended_at, tz=timezone.utc).isoformat(),
        "interface": status.get("interface", ""),
        "sensor_status": status,
        "classifier_status": classifier_status,
        "limitations": [
            "Live traffic has no trusted ground-truth labels; live accuracy, recall, false-positive rate, and confusion matrix cannot be calculated from this export.",
            "Model confidence and attack probability are model outputs, not proof that a flow is malicious.",
            "Flow capture is host-visible traffic only and may not show traffic from other devices on the network.",
        ],
    }
    report_lines = [
        "# SentinelX Live-Capture Session Report",
        "",
        f"Generated (UTC): {metadata['report_generated_utc']}",
        f"Interface: {metadata['interface'] or 'Not recorded'}",
        f"Capture state: {str(status.get('state', 'unknown')).title()}",
        "",
        "## Executive summary",
        f"The sensor counted {int(status.get('flows_total') or 0):,} completed flow(s); this export contains {len(flow_frame):,} flow record(s) currently retained by the session feed, {review_signals:,} flow(s) requiring analyst review, and {int(status.get('correlated_incidents') or 0):,} correlated incident group(s).",
        "",
        "## Performance and accuracy note",
        "Live capture does not include confirmed ground-truth labels. Therefore SentinelX cannot truthfully calculate live accuracy, recall, false-positive rate, or a confusion matrix from this session. The report provides model confidence and any model-artifact validation metrics separately; neither proves performance on this network.",
        "",
        "## Session metrics",
        "",
        "| Metric | Value | Interpretation |",
        "|---|---:|---|",
    ]
    report_lines.extend(f"| {row['Metric']} | {row['Value']} | {row['Interpretation']} |" for row in metrics)
    report_lines.extend(["", "## Model verdict distribution", "", _markdown_table(verdicts)])
    report_lines.extend(["", "## Risk-priority distribution", "", _markdown_table(risks)])
    report_lines.extend([
        "", "## Visual summary", "",
        "Open `session_visual_dashboard.html` from the ZIP to view risk, verdict, and destination charts, or use the SVG files in `visuals/` directly in documents and slides.",
        "", "## Export contents", "",
        "- `session_flows.csv`: per-flow captured metadata, verdicts, risk, and explainability fields.",
        "- `session_incidents.csv`: correlation output for related review signals.",
        "- `session_metrics.csv`: session and model-performance metrics.",
        "- `session_summary.json`: machine-readable summary and limitations.",
        "- The live session feed retains up to 10,000 recent flow records; export promptly after a long session if the sensor count is greater than the exported-record count.",
        "", "## Handling note", "",
        "Flow exports can contain internal IP addresses and traffic metadata. Store and share them only under the applicable lab or organisation policy.",
    ])

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("sentinelx_session_report.md", "\n".join(report_lines) + "\n")
        archive.writestr("session_flows.csv", flow_frame.to_csv(index=False))
        archive.writestr("session_incidents.csv", incident_frame.to_csv(index=False))
        archive.writestr("session_metrics.csv", metric_frame.to_csv(index=False))
        archive.writestr("session_summary.json", json.dumps(metadata, indent=2, default=str))
        for path, svg in visuals.items():
            archive.writestr(path, svg)
        archive.writestr(
            "session_visual_dashboard.html",
            """<!doctype html><html><head><meta charset=\"utf-8\"><title>SentinelX Session Visuals</title>"
            "<style>body{margin:32px;background:#07120b;color:#d9ffe4;font:16px Segoe UI,Arial,sans-serif}h1{color:#62ff8b}img{display:block;width:min(920px,100%);margin:22px 0;border:1px solid #24442f;border-radius:10px}</style>"
            "</head><body><h1>SentinelX — Session Visual Summary</h1>"
            "<p>Visual triage summary. Model outputs are analyst evidence, not confirmed attacks.</p>"
            "<img src=\"visuals/risk_priority.svg\" alt=\"Risk-priority distribution\">"
            "<img src=\"visuals/model_verdicts.svg\" alt=\"Model-verdict distribution\">"
            "<img src=\"visuals/top_destinations.svg\" alt=\"Most active destinations\">"
            "</body></html>""",
        )
    return {
        "zip_bytes": buffer.getvalue(),
        "metrics": metric_frame,
        "flow_count": len(flow_frame),
        "generated_at": generated_at,
    }
