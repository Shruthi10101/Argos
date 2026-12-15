import pytest

from agents.risk_agent import run_risk_agent
from tests.conftest import load_sample


@pytest.mark.parametrize(
    "sample, severity, score",
    [
        ("brute_force_attack.txt", "Critical", 10.0),
        ("insider_threat.txt", "Critical", 9.0),
        ("malware_beacon.txt", "Critical", 8.5),
    ],
)
def test_sample_scenarios_score_as_critical(sample, severity, score):
    risk = run_risk_agent(load_sample(sample), {}, {})
    assert risk["severity"] == severity
    assert risk["score"] == score


def test_benign_logs_are_low_risk():
    risk = run_risk_agent("2026-06-28 09:00:00 LOGIN_SUCCESS user=alice", {}, {})
    assert risk["severity"] == "Low"
    assert risk["score"] == 2.0


@pytest.mark.parametrize(
    "logs, severity",
    [
        ("failed_login ids_alert", "Medium"),               # 2 + 1 + 1.5 = 4.5
        ("failed_login ids_alert severity=high", "High"),   # 6.0
    ],
)
def test_severity_thresholds(logs, severity):
    assert run_risk_agent(logs, {}, {})["severity"] == severity


def test_score_is_capped_and_confidence_bounded(brute_force_logs):
    risk = run_risk_agent(brute_force_logs * 3, {}, {})
    assert risk["score"] <= 10.0
    assert 0 <= risk["confidence"] <= 95
