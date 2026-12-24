"""Settings shared by the Python examples. Run `make seed` first; it creates the demo API key."""

import os
from pathlib import Path

ENDPOINT = os.environ.get("AGENTGUARD_URL", "http://localhost:8000")


def api_key() -> str:
    if key := os.environ.get("AGENTGUARD_API_KEY"):
        return key
    path = Path(__file__).resolve().parents[1] / "var" / "demo-api-key"
    if not path.exists():
        raise SystemExit("Set AGENTGUARD_API_KEY, or run `make seed` to create a demo key")
    return path.read_text().strip()
