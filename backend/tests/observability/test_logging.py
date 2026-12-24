"""Structured logging: reserved field names, secret redaction, trace correlation."""

from __future__ import annotations

import ast
import json
import logging
from pathlib import Path

from argos_observability.logs import JsonFormatter

BACKEND = Path(__file__).resolve().parents[2]
PHASE3 = [
    "packages/argos-messaging",
    "packages/argos-storage",
    "packages/argos-observability",
    "services/pipeline",
    "services/api",
]
RESERVED = set(vars(logging.LogRecord("n", 0, "p", 0, "m", None, None))) | {"message", "asctime"}


def test_no_log_call_uses_a_reserved_record_attribute() -> None:
    """``extra={"created": ...}`` raises KeyError at the log call (it crashed ``init`` once)."""
    offenders = []
    for root in PHASE3:
        for path in (BACKEND / root).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                if not isinstance(node, ast.Call):
                    continue
                for keyword in node.keywords:
                    if keyword.arg == "extra" and isinstance(keyword.value, ast.Dict):
                        offenders += [
                            f"{path.relative_to(BACKEND)}:{node.lineno}: {key.value}"
                            for key in keyword.value.keys
                            if isinstance(key, ast.Constant) and key.value in RESERVED
                        ]
    assert offenders == []


def test_json_lines_carry_fields_and_never_exception_text() -> None:
    formatter = JsonFormatter("detection")
    try:
        raise ValueError("password=hunter2 in a message")
    except ValueError:
        import sys

        record = logging.LogRecord(
            "argos", logging.ERROR, __file__, 1, "batch failed", None, sys.exc_info()
        )
    record.topic = "events.normalized"
    line = json.loads(formatter.format(record))
    assert line["service"] == "detection" and line["topic"] == "events.normalized"
    assert line["message"] == "batch failed"
    assert "hunter2" not in json.dumps(line)
