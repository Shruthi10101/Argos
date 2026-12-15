from agents.remediation_agent import MAX_ACTIONS, parse_actions
from agents.report_agent import split_report
from tests.conftest import FAKE_REMEDIATION


def test_parse_actions_strips_bullets_numbers_and_headings():
    actions = parse_actions(FAKE_REMEDIATION)

    assert actions == [
        "Disable the compromised admin account",
        "Block IP 185.220.101.45 at the firewall",
        "Remove unauthorized SSH keys",
        "Reimage the affected host",
        "Enforce MFA on admin accounts",
        "Rotate all exposed credentials",
    ]


def test_parse_actions_caps_length():
    text = "\n".join(f"- Action {i}" for i in range(20))
    assert len(parse_actions(text)) == MAX_ACTIONS


def test_split_report_separates_sections():
    executive, technical = split_report(
        "Executive Summary:\nLeadership text.\nTechnical Summary:\nAnalyst text."
    )
    assert executive == "Leadership text."
    assert technical == "Analyst text."


def test_split_report_falls_back_when_unlabeled():
    executive, technical = split_report("Just one paragraph.")
    assert executive == technical == "Just one paragraph."
