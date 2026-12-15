"""Scenario evaluation for the MITRE ATT&CK mapper.

Each sample scenario has the set of techniques an analyst would expect.
If you change the knowledge base, this tells you exactly what got better or worse.
"""
import pytest

from knowledge.mitre import map_to_mitre
from tests.conftest import load_sample

EXPECTED = {
    "brute_force_attack.txt": {"T1110", "T1078", "T1003.008", "T1041"},
    "insider_threat.txt": {"T1005", "T1052"},
    "malware_beacon.txt": {"T1071"},
}


@pytest.mark.parametrize("sample, expected", EXPECTED.items())
def test_scenario_maps_to_expected_techniques(sample, expected):
    found = {t["technique_id"] for t in map_to_mitre(load_sample(sample))}
    assert found == expected


def test_normal_login_does_not_map_to_valid_accounts():
    logs = "2026-06-28 09:00:00 LOGIN_SUCCESS user=alice ip=10.0.0.5"
    assert map_to_mitre(logs) == []


def test_firewall_ssh_block_alone_is_not_brute_force():
    logs = "2026-06-28 09:00:00 FIREWALL_BLOCK src=1.2.3.4 dst=10.0.0.12 port=22 protocol=SSH"
    assert map_to_mitre(logs) == []


def test_matching_is_case_insensitive():
    ids = {t["technique_id"] for t in map_to_mitre("failed_login USER=x")}
    assert "T1110" in ids


def test_results_have_required_fields():
    for technique in map_to_mitre(load_sample("brute_force_attack.txt")):
        assert set(technique) == {"technique_id", "name", "tactic", "reason"}
