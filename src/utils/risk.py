"""Configurable, evidence-bearing triage score for observed network flows."""
from __future__ import annotations

import json
import math
import os
from functools import lru_cache
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_POLICY = {
    "family_baselines": {"ddos": 72, "dos": 72, "web attack": 72, "brute": 62, "scan": 45, "recon": 45, "default": 52},
    "unknown_anomaly_baseline": 48,
    "minimum_review_score": 35,
    "indicator_weights": {"port_scan": 18, "packet_rate": 14, "byte_rate": 10, "auth_burst": 20, "ddos_fan_in": 24, "web_flow_burst": 12},
    "priority_thresholds": {"medium": 35, "high": 65, "critical": 85},
    "asset_criticality_base_multiplier": 0.8,
    "asset_criticality_step_multiplier": 0.1,
    "internet_facing_bonus": 8,
    "correlation_repeat_points": 5,
    "correlation_new_source_bonus": 8,
    "correlation_new_sensor_bonus": 5,
    "correlation_new_family_bonus": 4,
}


def _load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


@lru_cache(maxsize=4)
def _read_config(path: str, modified: int) -> dict:
    del modified
    return _load_json(Path(path))


def _config(name: str) -> dict:
    env_name = "SENTINELX_" + name.upper().replace(".JSON", "")
    configured = os.getenv(env_name, "").strip()
    path = Path(configured).resolve() if configured else _ROOT / "config" / name
    try:
        modified = path.stat().st_mtime_ns
    except OSError:
        modified = 0
    return _read_config(str(path), modified)


def asset_inventory() -> dict:
    config = _config("asset_inventory.json")
    assets = config.get("assets", config)
    return assets if isinstance(assets, dict) else {}


def risk_policy() -> dict:
    override = _config("risk_policy.json")
    merged = {**_DEFAULT_POLICY, **override}
    for key in ("family_baselines", "indicator_weights", "priority_thresholds"):
        update = override.get(key, {})
        merged[key] = {**_DEFAULT_POLICY[key], **(update if isinstance(update, dict) else {})}
    return merged


def _number(value: object, default: float = 0.0) -> float:
    try:
        result = float(value)
        return result if math.isfinite(result) else default
    except (TypeError, ValueError):
        return default


def _priority(score: float, thresholds: dict) -> str:
    if score >= _number(thresholds.get("critical"), 85):
        return "Critical"
    if score >= _number(thresholds.get("high"), 65):
        return "High"
    if score >= _number(thresholds.get("medium"), 35):
        return "Medium"
    return "Low"


def priority_for_score(score: float, policy: dict | None = None) -> str:
    """Map an incident score to the configured priority band."""
    policy = policy or risk_policy()
    return _priority(float(score), policy["priority_thresholds"])


def priority_for_flow(flow: dict) -> str:
    """Resolve the display band from its score; never invent Low for missing data."""
    score = flow.get("risk_score")
    try:
        score_value = float(score)
    except (TypeError, ValueError):
        score_value = math.nan
    if math.isfinite(score_value):
        return priority_for_score(score_value)
    saved = str(flow.get("risk_level") or "").strip().casefold()
    return {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}.get(saved, "Unscored")


def score_flow(record: dict, model_result: dict, indicators: list[str],
               inventory: dict | None = None, policy: dict | None = None) -> dict:
    """Return a triage score plus the evidence and asset context behind it."""
    policy = policy or risk_policy()
    inventory = inventory if inventory is not None else asset_inventory()
    verdict = str(model_result.get("verdict", "Unclassified"))
    attack_type = str(model_result.get("attack_type", ""))
    probability = max(0.0, min(1.0, _number(model_result.get("attack_probability"))))
    decision_source = str(model_result.get("decision_source", "machine-learning"))
    rule_strength = max(0.0, min(1.0, _number(model_result.get("rule_strength"))))
    family = attack_type.casefold()
    baselines = policy["family_baselines"]
    if verdict == "Likely attack":
        base = next((_number(value) for key, value in baselines.items() if key != "default" and key.casefold() in family), _number(baselines.get("default"), 52))
        decision_confidence = rule_strength if decision_source == "behavior rule" else probability
        confidence_multiplier = 0.55 + 0.45 * decision_confidence
        score = base * confidence_multiplier
    elif verdict == "Unknown anomaly":
        base = _number(policy.get("unknown_anomaly_baseline"), 48)
        anomaly_strength = rule_strength if decision_source == "behavior rule" else max(0.0, min(1.0, _number(model_result.get("novelty_strength"))))
        confidence_multiplier = 0.65 + 0.35 * anomaly_strength
        score = base * confidence_multiplier
    else:
        base = min(34.0, 12.0 * len(indicators))
        confidence_multiplier = 1.0
        score = base

    factors: list[str] = []
    breakdown = {"family_or_anomaly_baseline": round(base, 1), "confidence_multiplier": round(confidence_multiplier, 3),
                 "decision_source": decision_source}
    if verdict == "Likely attack":
        factors.append(f"Family baseline: {base:.0f}/100 ({attack_type or 'attack'})")
        if decision_source == "behavior rule":
            factors.append(f"Transparent behavior-rule strength: {rule_strength:.0%}")
            breakdown["behavior_rule_strength"] = round(rule_strength, 3)
        else:
            factors.append(f"Classifier attack probability: {probability:.0%}")
    elif verdict == "Unknown anomaly":
        if decision_source == "behavior rule":
            factors.append(str((model_result.get("decision_evidence") or {}).get("summary", "Flow behavior crossed a review rule."))[:180])
            breakdown["behavior_rule_strength"] = round(rule_strength, 3)
        else:
            factors.append(f"Benign-profile anomaly score exceeded its calibrated cutoff ({_number(model_result.get('novelty_score')):.4f})")
        if decision_source != "behavior rule":
            breakdown["novelty_strength"] = round(_number(model_result.get("novelty_strength")), 3)

    weights = policy["indicator_weights"]
    indicator_points = 0.0
    for indicator in indicators:
        text = str(indicator)
        factors.append(text[:180])
        low = text.casefold()
        if "fan-out" in low or "port-scan" in low:
            indicator_points += _number(weights.get("port_scan"), 18)
        elif "brute-force-like" in low:
            indicator_points += _number(weights.get("auth_burst"), 20)
        elif "ddos-like fan-in" in low:
            indicator_points += _number(weights.get("ddos_fan_in"), 24)
        elif "http(s) flow burst" in low:
            indicator_points += _number(weights.get("web_flow_burst"), 12)
        elif "packet rate" in low:
            indicator_points += _number(weights.get("packet_rate"), 14)
        elif "byte rate" in low:
            indicator_points += _number(weights.get("byte_rate"), 10)
    score += indicator_points
    breakdown["behavioral_signal_points"] = round(indicator_points, 1)

    destination = str(record.get("dst_ip", record.get("Destination IP", ""))).strip()
    asset = inventory.get(destination, {}) if destination else {}
    if not isinstance(asset, dict):
        asset = {}
    criticality = max(1, min(5, int(_number(asset.get("criticality"), 3))))
    multiplier = _number(policy.get("asset_criticality_base_multiplier"), 0.8) + (
        criticality - 1
    ) * _number(policy.get("asset_criticality_step_multiplier"), 0.1)
    score *= multiplier
    exposure_points = _number(policy.get("internet_facing_bonus"), 8) if asset.get("internet_facing") else 0.0
    score += exposure_points
    breakdown["asset_criticality_multiplier"] = round(multiplier, 2)
    breakdown["internet_exposure_points"] = round(exposure_points, 1)
    asset_name = str(asset.get("name", ""))[:100]
    if asset:
        factors.append(f"Destination asset: {asset_name or destination} (criticality {criticality}/5)")
        if asset.get("internet_facing"):
            factors.append("Destination asset is marked internet-facing")

    minimum_review_score = max(
        _number(policy["priority_thresholds"].get("medium"), 35),
        _number(policy.get("minimum_review_score"), 35),
    )
    review_floor_applied = verdict in {"Likely attack", "Unknown anomaly"} and score < minimum_review_score
    if review_floor_applied:
        score = minimum_review_score
        factors.append(f"Minimum review priority applied: {minimum_review_score:.0f}/100")
        breakdown["minimum_review_floor"] = minimum_review_score
    else:
        breakdown["minimum_review_floor"] = None

    score = round(max(0.0, min(100.0, score)), 1)
    return {
        "risk_score": score,
        "risk_level": _priority(score, policy["priority_thresholds"]),
        "risk_factors": list(dict.fromkeys(factors))[:8],
        "risk_breakdown": breakdown,
        "asset_name": asset_name,
        "asset_criticality": criticality if asset else None,
    }
