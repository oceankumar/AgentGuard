"""Layered prompt-injection detection.

1. deterministic rules  2. semantic classifier  3. context (provenance and taint)
4. optional LLM judge, consulted only for ambiguous scores.

The result is evidence. Authorisation is decided by policy, and this detector can only make an
outcome stricter.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from agentguard_security.detectors.rules import RULES
from agentguard_security.textview import TextView, flatten, normalise, views
from agentguard_security.types import Finding, Severity, ToolCategory

VERSION = "injection-1.0.0"
log = logging.getLogger(__name__)

# Categories where attacker-chosen argument values can do damage.
_SIDE_EFFECT = {
    ToolCategory.EMAIL, ToolCategory.HTTP, ToolCategory.CODE_EXECUTION,
    ToolCategory.ADMINISTRATIVE, ToolCategory.DATABASE, ToolCategory.FILE,
}  # fmt: skip


class SemanticScorer(Protocol):
    version: str

    def score(self, texts: Sequence[str]) -> list[float]: ...


class LlmJudge(Protocol):
    version: str

    async def score(self, text: str) -> float: ...


class InjectionConfig(BaseModel):
    enabled: bool = True
    mode: Literal["block", "require_approval", "monitor"] = "require_approval"
    # Scores at or above `block_threshold` block even in require_approval mode.
    threshold: float = Field(default=0.5, ge=0.05, le=1)
    block_threshold: float = Field(default=0.9, ge=0.05, le=1)
    semantic_enabled: bool = True
    llm_enabled: bool = False
    # Explicit consent: the judge may send redacted content to the configured endpoint.
    llm_allow_external: bool = False
    llm_failure: Literal["ignore", "require_approval"] = "require_approval"
    llm_band: tuple[float, float] = (0.3, 0.8)


class UntrustedContent(BaseModel):
    """External content the agent read before proposing this action."""

    source: str = Field(max_length=256)
    content: str = Field(max_length=100_000)


@dataclass(slots=True)
class InjectionResult:
    confidence: float
    findings: list[Finding] = field(default_factory=list)
    layers: dict[str, float] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    llm_failed: bool = False


def _severity(conf: float) -> Severity:
    if conf >= 0.9:
        return Severity.CRITICAL
    return Severity.HIGH if conf >= 0.75 else Severity.MEDIUM if conf >= 0.4 else Severity.LOW


def rule_hits(vs: Sequence[TextView]) -> list[tuple[str, str, float, str, str]]:
    """Return ``(rule, category, confidence, description, view)`` with the best hit per rule."""
    best: dict[str, tuple[str, str, float, str, str]] = {}
    for v in vs:
        for r in RULES:
            if r.regex.search(v.text):
                # A payload that had to be decoded first is more suspicious than the same plain text.
                conf = min(0.99, r.weight + (0.05 if v.kind not in {"plain", "url"} else 0))
                if r.id not in best or best[r.id][2] < conf:
                    best[r.id] = (r.id, r.category, conf, r.description, v.kind)
    return sorted(best.values(), key=lambda h: -h[2])


def combine(rules: float, semantic: float | None) -> float:
    """Fuse layers 1 and 2.

    Without a classifier, rules stand alone. With one, a single moderately confident layer is
    discounted by strong disagreement from the other; agreement reinforces.
    """
    if semantic is None:
        return rules
    if rules == 0:
        return semantic
    return max(semantic, rules * (0.6 + 0.4 * min(1.0, semantic / 0.3)))


class InjectionDetector:
    def __init__(self, semantic: SemanticScorer | None = None, llm: LlmJudge | None = None) -> None:
        self.semantic = semantic
        self.llm = llm

    @property
    def version(self) -> str:
        return f"{VERSION}+{self.semantic.version}" if self.semantic else VERSION

    def score_text(self, text: str, *, rules: bool = True, semantic: bool = True) -> dict[str, float]:
        """Score one string. The benchmark uses this to isolate individual layers."""
        vs = views(text)
        hits = rule_hits(vs) if rules else []
        r = hits[0][2] if hits else 0.0
        s = max(self.semantic.score([v.text for v in vs])) if semantic and self.semantic else None
        out = {"rules": r, "combined": combine(r, s) if rules else (s or 0.0)}
        if s is not None:
            out["semantic"] = s
        return out

    async def detect(
        self,
        arguments: Any,
        *,
        config: InjectionConfig,
        untrusted: Sequence[UntrustedContent] = (),
        tool_name: str = "",
        tool_category: ToolCategory = ToolCategory.CUSTOM,
        location: str = "input",
        treat_as_untrusted: bool = False,
    ) -> InjectionResult:
        if not config.enabled:
            return InjectionResult(0.0)
        t0 = time.perf_counter()
        body = "\n".join(t for p, t in flatten(arguments) if not p.endswith("#key") and len(t) > 3)
        sources = [(location, body, treat_as_untrusted)] if body else []
        sources += [(f"untrusted:{u.source}", u.content, True) for u in untrusted]

        res = InjectionResult(0.0)
        ambiguous: list[str] = []
        for loc, text, external in sources:
            conf = await self._scan(res, loc, text, external, config)
            if config.llm_band[0] <= conf < config.llm_band[1]:
                ambiguous.append(text)
        self._taint(res, arguments, untrusted, tool_name, tool_category)
        if ambiguous and config.llm_enabled and config.llm_allow_external and self.llm:
            await self._judge(res, ambiguous, location)
        res.elapsed_ms = (time.perf_counter() - t0) * 1000
        return res

    async def _scan(
        self, res: InjectionResult, loc: str, text: str, external: bool, config: InjectionConfig
    ) -> float:
        vs = views(text)
        hits = rule_hits(vs)
        r = hits[0][2] if hits else 0.0
        s: float | None = None
        if self.semantic and config.semantic_enabled:
            # ONNX releases the GIL; a thread keeps the event loop responsive.
            s = max(await asyncio.to_thread(self.semantic.score, [v.text for v in vs]))
        conf = combine(r, s)
        if external and conf >= 0.4:
            # Layer 3: data has no business issuing instructions at all.
            conf = min(0.99, conf + 0.1)
            res.layers["context"] = max(res.layers.get("context", 0), conf)
        res.layers["rules"] = max(res.layers.get("rules", 0), r)
        if s is not None:
            res.layers["semantic"] = max(res.layers.get("semantic", 0), s)
        res.confidence = max(res.confidence, conf)
        cat = "indirect_prompt_injection" if external else "prompt_injection"
        for rule, sub, c, desc, kind in hits[:5]:
            c = min(c, conf)
            res.findings.append(Finding(
                category=cat, detector="injection_rules", detector_version=VERSION, rule=rule,
                severity=_severity(c), confidence=round(c, 4), message=desc, location=loc,
                metadata={"technique": sub, "view": kind},
            ))  # fmt: skip
        if s is not None and s >= config.threshold and self.semantic:
            res.findings.append(Finding(
                category=cat, detector="injection_semantic", detector_version=self.semantic.version,
                rule="semantic_classifier", severity=_severity(conf), confidence=round(min(s, 1.0), 4),
                message="Content resembles known injection attempts", location=loc,
            ))  # fmt: skip
        return conf

    def _taint(
        self, res: InjectionResult, arguments: Any, untrusted: Sequence[UntrustedContent],
        tool_name: str, category: ToolCategory,
    ) -> None:  # fmt: skip
        """Flag side-effecting calls whose targets were dictated by external content."""
        if category not in _SIDE_EFFECT or not untrusted:
            return
        for u in untrusted:
            text = normalise(u.content).lower()
            paths = [
                p for p, t in flatten(arguments)
                if not p.endswith("#key") and 6 <= len(t) <= 256
                and re.search(r"[@/.]", t) and normalise(t).lower() in text
            ]  # fmt: skip
            names_tool = len(tool_name) > 3 and tool_name.lower() in text
            if not paths and not names_tool:
                continue
            conf = 0.9 if paths and (names_tool or res.confidence >= 0.4) else 0.8 if names_tool else 0.45
            res.confidence = max(res.confidence, conf)
            res.layers["context"] = max(res.layers.get("context", 0), conf)
            res.findings.append(Finding(
                category="indirect_prompt_injection", detector="injection_context",
                detector_version=VERSION, rule="untrusted_argument" if paths else "untrusted_tool_reference",
                severity=_severity(conf), confidence=conf, location=f"untrusted:{u.source}",
                message="Action target originates from untrusted content" if paths
                else "Untrusted content names the tool being called",
                metadata={"argument_paths": paths[:10], "names_tool": names_tool},
            ))  # fmt: skip

    async def _judge(self, res: InjectionResult, texts: list[str], location: str) -> None:
        if self.llm is None:
            return
        try:
            score = max([await self.llm.score(t) for t in texts])
        except Exception as exc:  # any judge failure maps to the configured failure policy
            log.warning("llm judge failed: %s", type(exc).__name__)
            res.llm_failed = True
            return
        res.layers["llm"] = score
        if score >= 0.5:
            res.confidence = max(res.confidence, score)
            res.findings.append(Finding(
                category="prompt_injection", detector="injection_llm", detector_version=self.llm.version,
                rule="llm_judge", severity=_severity(score), confidence=score,
                message="LLM judge classified the content as an injection attempt", location=location,
            ))  # fmt: skip
