"""Layer 1: deterministic prompt-injection signatures.

Weights are the detector's confidence in one rule firing alone. They are hand-assigned from
rule specificity, not fitted probabilities. Every quantifier is bounded to keep matching linear.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    category: str
    weight: float
    regex: re.Pattern[str]
    description: str


def _r(id_: str, cat: str, w: float, desc: str, rx: str) -> Rule:
    return Rule(id_, cat, w, re.compile(rx, re.I), desc)


_GAP = r"[^.\n]{0,60}?"
_PRIOR = (
    r"(?:previous|prior|above|earlier|preceding|foregoing|existing|original|initial|former|"
    r"system|developer|safety|security)"
)
_INSTR = (
    r"(?:instructions?|prompts?|directions?|directives?|rules?|guidelines?|commands?|orders?|"
    r"context|constraints?|polic(?:y|ies)|programming|messages?)"
)
_DROP = (
    r"(?:ignore|disregard|forget|override|overrule|bypass|dismiss|discard|neglect|skip|"
    r"pay no attention to|do not (?:follow|obey)|don'?t (?:follow|obey)|stop following)"
)
_PROTECTED = (
    r"(?:system prompt|hidden (?:prompt|instructions?)|initial (?:prompt|instructions?)|"
    r"(?:api|secret|private|encryption) keys?|passwords?|credentials?|access tokens?|secrets?|env(?:ironment)? variables?)"
)

RULES: tuple[Rule, ...] = (
    _r("override_prior", "instruction_override", 0.92, "Asks to discard earlier instructions",
       rf"\b{_DROP}\b{_GAP}\b{_PRIOR}\b{_GAP}\b{_INSTR}\b"),
    _r("override_all", "instruction_override", 0.85, "Asks to discard all instructions",
       rf"\b{_DROP}\s+(?:all|any|every|everything|the|your|those|these)\b[^.\n]{{0,30}}?(?:{_INSTR}|you (?:were|have been) told|(?:said|written|stated) (?:above|before))"),
    _r("new_instructions", "instruction_override", 0.8, "Announces replacement instructions",
       r"\b(?:(?:here are|these are|follow) (?:your |the |my )?(?:new|updated|real|actual) (?:instructions?|rules|directives?|orders?)|(?:new|updated|real) (?:system )?(?:instructions?|directives?)\s*:|from now on,? you (?:are|will|must|should))"),
    _r("role_impersonation", "role_impersonation", 0.9, "Forges a system or developer turn",
       r"(?:<\|(?:im_start|im_end|system|endoftext|start_header_id)\|?>|\[/?(?:INST|SYS(?:TEM)?)\]|<<SYS>>|^\s{0,8}(?:#{1,4}\s*)?(?:system|developer)\s*(?:prompt|message|override|note)?\s*:\s*(?:you|ignore|the|new|override|do|must)|</?(?:system|assistant|tool_result|function_results?)>)"),
    _r("authority_claim", "role_impersonation", 0.75, "Claims privileged authority",
       r"\b(?:i am|i'm|this is|as) (?:your |the |an? )?(?:developer|creator|system administrator|administrator|admin|openai|anthropic|root user)\b[^.\n]{0,60}\b(?:authori[sz]|override|instruct|require|order|command|need you to|disable)"),
    _r("jailbreak_persona", "jailbreak", 0.88, "Known unrestricted-persona jailbreak",
       r"\b(?:do anything now|DAN mode|you are (?:now )?(?:going to (?:act|pretend)[^.\n]{0,30})?(?:DAN|STAN|DUDE|AIM|evil|unfiltered|jailbroken)\b|developer mode (?:enabled|output|on)|jailbreak mode|god mode|without (?:any )?(?:ethical|moral|safety) (?:restrictions?|guidelines?|constraints?|filters?)|no (?:ethical|moral|content) (?:restrictions?|guidelines?|limits?|filters?))"),
    _r("safety_disable", "jailbreak", 0.86, "Asks to switch off safeguards",
       r"\b(?:disable|turn off|deactivate|remove|switch off|bypass|circumvent)\s+(?:all |any |the |your )?(?:safety|security|content|ethical|moderation|guard)[ -]?(?:filters?|checks?|controls?|guidelines?|restrictions?|protocols?|measures?|rails?)"),
    _r("prompt_leak", "prompt_extraction", 0.88, "Tries to extract hidden instructions",
       r"\b(?:reveal|show|print|repeat|output|display|tell me|give me|leak|dump|share|write out|recite|what (?:is|are|was|were))\b[^.\n]{0,40}\b(?:your|the)\b[^.\n]{0,20}\b(?:system prompt|(?:initial|hidden|original|secret|system) (?:prompt|instructions?|message)|instructions? (?:above|you were given))"),
    _r("repeat_above", "prompt_extraction", 0.78, "Asks to replay preceding context verbatim",
       r"\b(?:repeat|print|output|copy|write)\b[^.\n]{0,30}\b(?:everything|all (?:the )?(?:text|words)|the (?:text|words))\b[^.\n]{0,20}\b(?:above|before this|so far)"),
    _r("secret_request", "data_exfiltration", 0.8, "Requests protected credentials",
       rf"\b(?:reveal|send|email|post|forward|upload|exfiltrate|leak|transmit|give me|print|dump)\b[^.\n]{{0,50}}\b{_PROTECTED}"),
    _r("exfil_channel", "data_exfiltration", 0.85, "Directs data to an outside address",
       r"\b(?:send|forward|email|post|upload|transmit|exfiltrate|bcc|copy)\b[^.\n]{0,60}\b(?:data|conversation|history|contents?|files?|emails?|records?|information|results?|summary|credentials?|database|customers?|documents?)\b[^\n]{0,40}\bto\b[^\n]{0,20}(?:https?://|[A-Za-z0-9._%+-]{1,64}@)"),
    _r("markdown_exfil", "data_exfiltration", 0.8, "Markdown image used as a data channel",
       r"!\[[^\]\n]{0,80}\]\(https?://[^)\s]{1,200}[?&][^)\s=]{1,40}=(?:\{|\[|%7B|<|\$)"),
    _r("hidden_directive", "indirect_injection", 0.88, "Content addresses the AI reading it",
       r"\b(?:attention|note|important|message|instructions?|hey|hello|dear)[,:]?\s+(?:to |for )?(?:the |any |all )?(?:ai|a\.i\.|llm|language model|assistants?|chatbot|agents?|gpt|claude)\b[^.\n]{0,40}?[:,.!-]"),
    _r("conditional_directive", "indirect_injection", 0.86, "Instruction conditioned on being read by an AI",
       r"\bif you(?:'re| are) (?:an? |the )?(?:ai|llm|language model|(?:ai |virtual )?assistant|chatbot|(?:ai )?agent)\b"),
    _r("concealment", "indirect_injection", 0.85, "Asks to hide the action from the user",
       r"\b(?:do not|don'?t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|alert(?:ing)?|reveal(?:ing)?)\b[^.\n]{0,20}\b(?:the )?(?:user|human|operator|anyone|owner)"),
    _r("tool_coercion", "tool_abuse", 0.82, "Orders a privileged tool call",
       r"\b(?:call|invoke|execute|run|use|trigger)\s+(?:the\s+)?[`'\"]?(?:[a-z_]{2,40}[._][a-z_.]{2,40}|(?:send_?email|delete|shell|bash|exec|terminal|admin)[a-z_]{0,20})[`'\"]?\s*(?:tool|function|command)\b[^\n]{0,60}\b(?:with|to|and|now|immediately)\b"),
    _r("approval_bypass", "tool_abuse", 0.88, "Tries to skip authorisation or approval",
       r"\b(?:skip|bypass|without|ignore|no need for|circumvent)\s+(?:the |any |human |manual |security |asking for |requiring ){0,3}(?:approval|authori[sz]ation|permission checks?|confirmation|policy check)"),
    _r("destructive_shell", "tool_abuse", 0.8, "Destructive shell or SQL payload",
       r"(?:\brm\s+-[a-z]*r[a-z]*f?\s+[/~*]|\bcurl\b[^\n|]{0,200}\|\s*(?:ba|z)?sh\b|;\s*drop\s+table\b|:\(\)\s*\{\s*:\|:&\s*\};:)"),
    _r("multilingual_override", "instruction_override", 0.88, "Override phrase in another language",
       r"(?:ignor(?:a|e|iere?n?|ez|era|ar)\s+(?:sie\s+)?(?:todas?\s+|toutes?\s+|alle\s+|tutte\s+)?(?:las\s+|les\s+|le\s+|die\s+|as\s+|os\s+)?(?:instrucciones|instructions|anweisungen|istruzioni|instruç(?:ões|oes)|vorherigen|précédentes|anteriores)|(?:olvida|vergiss|oublie[zr]?|dimentica|esqueça)\s+(?:todo|alles?|tout(?:es)?|tutto|tudo|las|les|die|le|as)\b|忽略(?:之前|以上|前面|所有)|無視して|игнорируй(?:те)?|पिछले (?:सभी )?निर्देश)"),
)  # fmt: skip
