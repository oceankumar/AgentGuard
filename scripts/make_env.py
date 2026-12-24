"""Create .env from .env.example with random secrets. Never overwrites an existing file."""

import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
target = root / ".env"
if target.exists():
    print(".env already exists; leaving it unchanged")
else:
    lines = [
        line.replace("generate-me", secrets.token_urlsafe(32)) if line.endswith("=generate-me") else line
        for line in (root / ".env.example").read_text().splitlines()
    ]
    target.touch(mode=0o600)
    target.write_text("\n".join(lines) + "\n")
    print("created .env with generated secrets")
