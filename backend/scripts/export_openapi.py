"""Write the API's OpenAPI schema to frontend/openapi.json (the source for generated TS types).

Usage, from backend/:  uv run python scripts/export_openapi.py
tests/phase1/test_openapi_snapshot.py fails when the committed file is out of date.
"""

import json
import os
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
TARGET = BACKEND.parent / "frontend" / "openapi.json"


def render() -> str:
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"  # the schema never depends on secrets
    sys.path.insert(0, str(BACKEND))
    import main  # noqa: PLC0415 - must follow the environment setup above

    return json.dumps(main.app.openapi(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    TARGET.write_text(render())
    print(f"wrote {TARGET.relative_to(BACKEND.parent)}")
