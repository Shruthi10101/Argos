from agents.triage_agent import run_triage_agent


def test_extracts_ips_users_and_timeline(brute_force_logs):
    result = run_triage_agent(brute_force_logs)

    assert result["ips"] == ["10.0.0.12", "185.220.101.45", "91.234.33.20"]
    assert result["users"] == ["admin"]
    assert len(result["timeline"]) == 6
    assert result["timeline"][0]["timestamp"] == "2026-06-28 02:14:22"
    assert result["timeline"][0]["event"].startswith("FAILED_LOGIN")
    assert result["summary"] == "Identified 6 events, 3 IP addresses, and 1 user accounts."


def test_indicators_cover_every_ip_and_user(brute_force_logs):
    indicators = run_triage_agent(brute_force_logs)["indicators"]
    types = [i["type"] for i in indicators]

    assert types.count("IP Address") == 3
    assert types.count("User Account") == 1


def test_lines_without_timestamps_are_skipped():
    result = run_triage_agent("no timestamp here user=bob\n")

    assert result["timeline"] == []
    assert result["users"] == ["bob"]
