# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use *Report a vulnerability* under this repository's Security tab, which reaches the maintainers privately. Include the version, the steps, and what an attacker gains. Use synthetic data.

You can expect an acknowledgement within a week. Fixes are released with an advisory that credits you, unless you prefer otherwise.

**In scope:** a blocked or unapproved action that runs, access across workspaces, privilege escalation, secrets in logs or stored data, undetected audit tampering, authentication flaws.

**Detector evasion** is expected to some degree: see the measured miss rate in [docs/benchmarks.md](docs/benchmarks.md). New evasion techniques are welcome as ordinary issues, unless they also defeat a deterministic control.

## What AgentGuard does not promise

It does not stop every prompt injection, does not replace operating-system isolation, and does not make a hostile agent safe if that agent holds its own credentials. The [threat model](docs/threat-model.md) lists residual risks.

## Supported versions

Only the latest minor release receives fixes.
