"""Sensitive-data detection and redaction.

Pattern matches are validated (Luhn, Verhoeff, mod-97, entropy) before they count, which keeps
ordinary identifiers such as order numbers and UUIDs intact.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from agentguard_security.types import Finding, Severity

VERSION = "sensitive-1.0.0"


class Handling(StrEnum):
    ALLOW = "allow"
    MASK = "mask"
    TOKENIZE = "tokenize"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"


# Issuer prefixes and lengths. Luhn alone accepts one in ten arbitrary digit runs.
_CARD = re.compile(
    r"4(?:\d{12}|\d{15}|\d{18})|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{13}|3[47]\d{13}"
    r"|3(?:0[0-5]|[68]\d)\d{11}|35\d{14}|6(?:011|5\d\d|4[4-9]\d)\d{12}|62\d{14,17}"
)


def _card(s: str) -> bool:
    raw = re.sub(r"\D", "", s)
    if not _CARD.fullmatch(raw):
        return False
    digits = [int(c) for c in raw]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


_VD = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]  # fmt: skip
_VP = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]  # fmt: skip


def _verhoeff(s: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed([ch for ch in s if ch.isdigit()])):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def _ssn(s: str) -> bool:
    area, group, serial = s.split("-")
    return area not in {"000", "666"} and area < "900" and group != "00" and serial != "0000"


def _iban(s: str) -> bool:
    s = s.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def entropy(s: str) -> float:
    return -sum((n := s.count(c)) / len(s) * math.log2(n / len(s)) for c in set(s)) if s else 0.0


_PLACEHOLDER = re.compile(
    r"^(?:your|example|placeholder|changeme|redacted|xxx|test|dummy|none|null|true|false|\*+$|<|\$\{|\{\{|\[)",
    re.I,
)


def _secretish(s: str) -> bool:
    return not _PLACEHOLDER.match(s) and entropy(s) >= 3.0 and any(c.isdigit() for c in s)


def _passwordish(s: str) -> bool:
    return not _PLACEHOLDER.match(s) and (
        any(not c.isalpha() for c in s) or (s != s.lower() and s != s.capitalize())
    )


def _phone(s: str) -> bool:
    n = sum(c.isdigit() for c in s)
    return 10 <= n <= 15 and len({c for c in s if c.isdigit()}) > 2


@dataclass(frozen=True, slots=True)
class Pattern:
    type: str
    name: str
    regex: re.Pattern[str]
    severity: Severity
    confidence: float
    validate: Callable[[str], bool] | None = None
    group: int = 0


def _p(
    type_: str, name: str, rx: str, sev: Severity, conf: float,
    validate: Callable[[str], bool] | None = None, group: int = 0, flags: int = 0,
) -> Pattern:  # fmt: skip
    return Pattern(type_, name, re.compile(rx, flags), sev, conf, validate, group)


_B, _E = r"(?<![A-Za-z0-9_-])", r"(?![A-Za-z0-9_-])"
# Order is priority: the first pattern to claim a span wins any overlap.
PATTERNS: tuple[Pattern, ...] = (
    _p("private_key", "pem_private_key",
       r"-----BEGIN (?:[A-Z]{2,12} ){0,2}PRIVATE KEY-----[\s\S]{0,8192}?(?:-----END (?:[A-Z]{2,12} ){0,2}PRIVATE KEY-----|$)",
       Severity.CRITICAL, 0.99),
    _p("api_key", "aws_access_key", _B + r"(?:AKIA|ASIA)[A-Z0-9]{16}" + _E, Severity.CRITICAL, 0.97),
    _p("api_key", "github_token", _B + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})" + _E,
       Severity.CRITICAL, 0.98),
    _p("api_key", "anthropic_key", _B + r"sk-ant-[A-Za-z0-9_-]{20,200}" + _E, Severity.CRITICAL, 0.98),
    _p("api_key", "openai_key", _B + r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,200}" + _E, Severity.CRITICAL, 0.93,
       _secretish),
    _p("api_key", "stripe_key", _B + r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,200}" + _E, Severity.CRITICAL, 0.98),
    _p("api_key", "google_api_key", _B + r"AIza[A-Za-z0-9_-]{35}" + _E, Severity.CRITICAL, 0.96),
    _p("api_key", "slack_token", _B + r"xox[abeoprs]-[A-Za-z0-9-]{10,200}" + _E, Severity.CRITICAL, 0.97),
    _p("api_key", "agentguard_key", _B + r"ag_[A-Za-z0-9]{8}_[A-Za-z0-9_-]{32,64}" + _E, Severity.CRITICAL, 0.99),
    _p("access_token", "jwt", _B + r"eyJ[A-Za-z0-9_-]{8,2048}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{16,1024}" + _E,
       Severity.HIGH, 0.97),
    _p("access_token", "bearer_token", r"\b[Bb]earer\s{1,4}([A-Za-z0-9._~+/-]{20,2048}=*)", Severity.HIGH, 0.9,
       _secretish, 1),
    _p("password", "url_credentials", r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,128}:([^\s:/@]{3,128})@",
       Severity.CRITICAL, 0.95, None, 1),
    _p("password", "password_assignment",
       r"\b(?:password|passwd|pwd|passphrase)[\"']?\s{0,3}(?:[:=]|\bis\b)\s{0,3}[\"']?([^\s\"',;]{6,128})",
       Severity.HIGH, 0.85, _passwordish, 1, re.I),
    _p("api_key", "generic_secret_assignment",
       r"\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret)[\"']?"
       r"\s{0,3}(?:[:=]|\bis\b)\s{0,3}[\"']?([A-Za-z0-9_\-./+=]{12,200})",
       Severity.HIGH, 0.85, _secretish, 1, re.I),
    _p("email", "email_address",
       r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,5}[A-Za-z]{2,24}(?![A-Za-z0-9-])",
       Severity.LOW, 0.95),
    _p("iban", "iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", Severity.HIGH, 0.93, _iban),
    _p("payment_card", "payment_card", r"(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\d-]|\.\d)", Severity.HIGH, 0.93, _card),
    _p("government_id", "us_ssn", r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])", Severity.HIGH, 0.85, _ssn),
    _p("government_id", "in_aadhaar", r"(?<![\d-])[2-9]\d{3} \d{4} \d{4}(?![\d-]| \d)", Severity.HIGH, 0.85, _verhoeff),
    _p("phone", "phone_number",
       r"(?<![\w.+-])(?:\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{2,5}(?:[ .-]?\d{2,5}){1,3}"
       r"|\(\d{3}\) ?\d{3}[ .-]\d{4}|\d{3}[.-]\d{3}[.-]\d{4})(?![\w-]|\.\d)",
       Severity.LOW, 0.8, _phone),
    _p("confidential_marker", "confidential_marker",
       r"\b(?:strictly confidential|company confidential|confidential[ -]+(?:do not distribute|internal use only)"
       r"|internal use only|trade secret|attorney[- ]client privileged)\b",
       Severity.MEDIUM, 0.75, None, 0, re.I),
)  # fmt: skip

SENSITIVE_TYPES = (*dict.fromkeys(p.type for p in PATTERNS), "custom")

DEFAULT_HANDLING: dict[str, Handling] = {
    "private_key": Handling.BLOCK,
    "api_key": Handling.BLOCK,
    "access_token": Handling.BLOCK,
    "password": Handling.BLOCK,
    "payment_card": Handling.MASK,
    "iban": Handling.MASK,
    "government_id": Handling.MASK,
    "confidential_marker": Handling.REQUIRE_APPROVAL,
    "email": Handling.ALLOW,
    "phone": Handling.ALLOW,
    "custom": Handling.MASK,
}


class CustomIdentifier(BaseModel):
    """An organisation-specific identifier written as a mask rather than a regex.

    ``#`` is a digit, ``@`` a letter, ``?`` a letter or digit; anything else is literal.
    User-supplied regular expressions are deliberately unsupported: they allow ReDoS.
    """

    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_ -]+$")
    mask: str = Field(min_length=4, max_length=64)

    @field_validator("mask")
    @classmethod
    def _specific_enough(cls, v: str) -> str:
        if sum(c in "#@?" for c in v) < 3:
            raise ValueError("mask needs at least three wildcard characters (#, @ or ?)")
        return v

    def compile(self) -> Pattern:
        table = {"#": r"\d", "@": "[A-Za-z]", "?": "[A-Za-z0-9]"}
        body = "".join(table.get(c, re.escape(c)) for c in self.mask)
        return Pattern(
            "custom", self.name, re.compile(rf"(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])"), Severity.MEDIUM, 0.9
        )


class SensitiveConfig(BaseModel):
    handling: dict[str, Handling] = Field(default_factory=dict)
    custom_identifiers: list[CustomIdentifier] = Field(default_factory=list, max_length=50)
    allow_reversible_tokens: bool = False

    @field_validator("handling")
    @classmethod
    def _known(cls, v: dict[str, Handling]) -> dict[str, Handling]:
        if unknown := set(v) - set(SENSITIVE_TYPES):
            raise ValueError(f"unknown sensitive data types: {sorted(unknown)}")
        return v

    def action_for(self, type_: str) -> Handling:
        action = self.handling.get(type_, DEFAULT_HANDLING[type_])
        # Reversible tokens need explicit authorisation; without it, fall back to masking.
        if action is Handling.TOKENIZE and not self.allow_reversible_tokens:
            return Handling.MASK
        return action


@dataclass(frozen=True, slots=True)
class Match:
    type: str
    name: str
    start: int
    end: int
    severity: Severity
    confidence: float


Replacer = Callable[[Match, str], str]


def mask(match: Match, _value: str) -> str:
    return f"[REDACTED:{match.type}]"


class SensitiveDataDetector:
    def __init__(self, config: SensitiveConfig | None = None) -> None:
        self.config = config or SensitiveConfig()
        self._patterns = tuple(c.compile() for c in self.config.custom_identifiers) + PATTERNS

    def scan(self, text: str) -> list[Match]:
        """Return non-overlapping matches ordered by position."""
        taken: list[Match] = []
        for p in self._patterns:
            for m in p.regex.finditer(text):
                start, end = m.span(p.group)
                if p.validate and not p.validate(text[start:end]):
                    continue
                if any(start < t.end and t.start < end for t in taken):
                    continue
                taken.append(Match(p.type, p.name, start, end, p.severity, p.confidence))
        return sorted(taken, key=lambda t: t.start)

    def redact(
        self, text: str, only: frozenset[str] | None = None, replacer: Replacer = mask
    ) -> tuple[str, list[Match]]:
        """Replace matches whose type is in ``only`` (all types when omitted)."""
        found = self.scan(text)
        out, pos = [], 0
        for m in found:
            if only is not None and m.type not in only:
                continue
            out += [text[pos : m.start], replacer(m, text[m.start : m.end])]
            pos = m.end
        return "".join([*out, text[pos:]]), found

    def redact_value(self, value: Any, only: frozenset[str] | None = None, replacer: Replacer = mask) -> Any:
        """Redact every string inside a JSON-like value.

        A secret under a telling key (``{"password": "hunter22"}``) has no context of its own,
        so string values are also scanned as ``key: value``.
        """
        return self._walk(value, "", only, replacer)

    def _walk(self, v: Any, key: str, only: frozenset[str] | None, replacer: Replacer) -> Any:
        if isinstance(v, str):
            out, _ = self.redact(v, only, replacer)
            if out == v and key and (hit := self._keyed(key, v)) and (only is None or hit.type in only):
                return replacer(hit, v)
            return out
        if isinstance(v, Mapping):
            return {
                self.redact(str(k), only, replacer)[0]: self._walk(x, str(k), only, replacer)
                for k, x in v.items()
            }
        if isinstance(v, list | tuple):
            return [self._walk(x, key, only, replacer) for x in v]
        if isinstance(v, int) and not isinstance(v, bool):
            out, found = self.redact(str(v), only, replacer)
            return out if found and out != str(v) else v
        return v

    def _keyed(self, key: str, value: str) -> Match | None:
        prefix = f"{key}: "
        for m in self.scan(prefix + value):
            if m.type in {"password", "api_key"} and m.start == len(prefix):
                return Match(m.type, m.name, 0, len(value), m.severity, m.confidence)
        return None

    def inspect(self, value: Any, location: str = "input") -> list[Finding]:
        """Return one aggregated finding per pattern; values are never included."""
        hits: dict[str, tuple[Match, int, set[str]]] = {}

        def add(m: Match, path: str) -> None:
            prev = hits.get(m.name)
            hits[m.name] = (m, (prev[1] if prev else 0) + 1, (prev[2] if prev else set()) | {path})

        def walk(v: Any, key: str, path: str) -> None:
            if isinstance(v, str):
                found = self.scan(v)
                for m in found:
                    add(m, path)
                if not found and key and (hit := self._keyed(key, v)):
                    add(hit, path)
            elif isinstance(v, Mapping):
                for k, x in v.items():
                    clean = self.redact(str(k))[0]
                    for m in self.scan(str(k)):
                        add(m, f"{path}.{clean}")
                    walk(x, str(k), f"{path}.{clean}")
            elif isinstance(v, list | tuple):
                for i, x in enumerate(v):
                    walk(x, key, f"{path}[{i}]")
            elif isinstance(v, int) and not isinstance(v, bool):
                for m in self.scan(str(v)):
                    add(m, path)

        walk(value, "", "$")
        return [
            Finding(
                category="sensitive_data", detector="sensitive_data", detector_version=VERSION,
                rule=name, severity=m.severity, confidence=m.confidence,
                message=f"{m.type.replace('_', ' ')} detected ({n} occurrence{'s' if n > 1 else ''})",
                location=location,
                metadata={
                    "type": m.type, "count": n, "paths": sorted(paths)[:10],
                    "handling": self.config.action_for(m.type).value,
                },
            )
            for name, (m, n, paths) in hits.items()
        ]  # fmt: skip
