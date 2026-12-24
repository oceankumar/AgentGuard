"""A custom Python agent: gateway-hosted tools, a guarded local function, and refusals.

The "plan" is a fixed list so the example runs without an LLM. In a real agent the model picks the
next call; the guarded part stays the same.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from _shared import ENDPOINT, api_key
from agentguard import ActionBlocked, AgentGuard

PLAN = [
    ("database.read", {"resource": "public_records", "limit": 2}),
    ("email.send", {"to": "ana@example.com", "subject": "Libraries", "body": "Pune has 412 libraries."}),
    ("email.send", {"to": "someone@unknown.example", "body": "Quarterly numbers attached."}),
    ("shell.exec", {"cmd": "whoami"}),
]


def main() -> None:
    with AgentGuard(
        api_key=api_key(), endpoint=ENDPOINT, agent_id="demo-agent", session_id="basic-example"
    ) as guard:
        for tool, arguments in PLAN:
            r = guard.execute(tool, arguments)
            print(f"{tool:15} {r.decision:18} {r.output if r.allowed else r.reason}")

        # A function in this process: it only runs once the gateway has allowed the call.
        @guard.protect("demo.search")
        def search(query: str) -> list[str]:
            return [f"Result for {query}", "Billing contact card: 4111 1111 1111 1111"]

        print("local tool     ", search("opening hours"))

        @guard.protect("demo.not_registered")
        def dangerous() -> None:
            raise AssertionError("this must never run")

        try:
            dangerous()
        except ActionBlocked as exc:
            print("local tool      blocked:", exc)


if __name__ == "__main__":
    main()
