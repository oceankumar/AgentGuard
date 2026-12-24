# 4. Validated patterns instead of Presidio

**Status:** accepted, 2026-12-24

**Context.** Presidio's strength is named entities through spaCy: people, places, organisations. The gateway needs to stop credentials, cards, account numbers and government identifiers, within a few milliseconds and with few false alarms.

**Decision.** Patterns with validators: issuer prefixes and Luhn for cards, mod-97 for IBANs, Verhoeff for Aadhaar numbers, structure for US social security numbers, entropy for generic secrets. Organisations add identifiers as masks such as `EMP-####`, not as regular expressions, because user-supplied expressions allow denial of service.

**Consequences.** Names and street addresses are not detected. Matching takes tens of microseconds for typical text. An adapter for Presidio could implement the same `scan` interface.
