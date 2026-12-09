"""Regression coverage for risk score bands and flow display priorities."""

import pytest

from src.utils.risk import priority_for_flow, priority_for_score, score_flow


@pytest.mark.parametrize(
    ("score", "expected"),
    [(0, "Low"), (34.9, "Low"), (35, "Medium"), (64.9, "Medium"),
     (65, "High"), (84.9, "High"), (85, "Critical"), (100, "Critical")],
)
def test_configured_priority_bands(score, expected):
    assert priority_for_score(score) == expected


def test_flow_display_uses_score_when_saved_level_conflicts():
    assert priority_for_flow({"risk_score": 85, "risk_level": "Low"}) == "Critical"
    assert priority_for_flow({"risk_score": 65, "risk_level": "Critical"}) == "High"


def test_flow_without_score_is_not_mislabeled_low():
    assert priority_for_flow({}) == "Unscored"
    assert priority_for_flow({"risk_level": "High"}) == "High"


def test_critical_asset_context_can_reach_critical_priority():
    result = score_flow(
        {"dst_ip": "10.0.0.5"},
        {"verdict": "Likely attack", "attack_type": "DDoS/DoS", "attack_probability": 1.0},
        [],
        inventory={"10.0.0.5": {"name": "edge", "criticality": 5, "internet_facing": True}},
    )
    assert result["risk_score"] >= 85
    assert result["risk_level"] == "Critical"
