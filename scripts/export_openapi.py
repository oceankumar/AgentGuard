"""Write the gateway's OpenAPI document, the source of the TypeScript types."""

import json
from pathlib import Path

from agentguard_gateway.main import create_app

out = Path(__file__).resolve().parents[1] / "packages" / "shared-types" / "openapi.json"
out.write_text(json.dumps(create_app().openapi(), indent=1, sort_keys=True) + "\n")
print(f"wrote {out}")
