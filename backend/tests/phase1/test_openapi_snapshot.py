"""The committed OpenAPI snapshot (input to the frontend's generated types) must be current."""

import json
from pathlib import Path

import main

SNAPSHOT = Path(__file__).resolve().parents[3] / "frontend" / "openapi.json"


def test_openapi_snapshot_is_current():
    expected = json.loads(json.dumps(main.app.openapi(), sort_keys=True))
    assert json.loads(SNAPSHOT.read_text()) == expected, (
        "frontend/openapi.json is stale: run `uv run python scripts/export_openapi.py` in backend/ "
        "and `npm run gen:api` in frontend/"
    )
