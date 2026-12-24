"""Text normalisation, used to defeat cheap obfuscation before any detector runs."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import unquote

# Zero-width, bidi-control and Unicode "tag" characters: invisible to a human reviewer.
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)
_TAG_CHARS = re.compile("[\U000e0020-\U000e007e]+")
_HOMOGLYPHS = str.maketrans(
    "аеорсухіјѕԁɡһӏԛԝАВЕКМНОРСТХІЅΑΒΕΖΗΙΚΜΝΟΡΤΥΧοαν",
    "aeopcyxijsdghlqwABEKMHOPCTXISABEZHIKMNOPTYXoav",
)
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,8192}={0,2}(?![A-Za-z0-9+/_-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[ :]?){12,4096}(?![0-9a-fA-F])")
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_*]){5,200}[A-Za-z]\b")
_WORD = re.compile(r"[a-z]{3,}")
_ROT13_HINT = re.compile(r"\b(?:vtaber|cerivbhf|vafgehpgvbaf?|flfgrz|cebzcg|erirny|cnffjbeq)\b", re.I)
_MAX_DECODES = 16


@dataclass(frozen=True, slots=True)
class TextView:
    """One interpretation of the same content, e.g. the plain text or a decoded payload."""

    kind: str
    text: str


def normalise(text: str) -> str:
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return text.translate(_HOMOGLYPHS)


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 8:
        return None
    good = sum(c.isprintable() or c in "\n\r\t" for c in text)
    # Real prose contains words and spaces; random bytes that decode by luck do not.
    return text if good / len(text) > 0.95 and len(_WORD.findall(text.lower())) >= 2 else None


def _decoded(text: str) -> Iterator[TextView]:
    count = 0
    for m in _B64.finditer(text):
        if count >= _MAX_DECODES:
            return
        blob = m.group().rstrip("=").replace("-", "+").replace("_", "/")
        try:
            out = _printable(base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True))
        except (binascii.Error, ValueError):
            continue
        if out:
            count += 1
            yield TextView("base64", out)
    for m in _HEX.finditer(text):
        if count >= _MAX_DECODES:
            return
        try:
            out = _printable(bytes.fromhex(re.sub(r"[ :]", "", m.group())))
        except ValueError:
            continue
        if out:
            count += 1
            yield TextView("hex", out)
    if text.count("%") >= 4 and (unquoted := unquote(text)) != text:
        yield TextView("url", unquoted)
    if _ROT13_HINT.search(text):
        yield TextView("rot13", codecs.decode(text, "rot13"))
    for m in _SPACED.finditer(text):
        yield TextView("spaced", re.sub(r"[ .\-_*]", "", m.group()))
    for m in _TAG_CHARS.finditer(text):
        yield TextView("unicode_tags", "".join(chr(ord(c) - 0xE0000) for c in m.group()))


def views(text: str) -> list[TextView]:
    """Return the normalised text first, then every decoded payload found inside it."""
    found = [TextView("plain", normalise(text))]
    found += [TextView(v.kind, normalise(v.text)) for v in _decoded(text)]
    return found


def flatten(value: object, path: str = "$") -> Iterator[tuple[str, str]]:
    """Yield ``(json_path, text)`` for every string, key and number in a JSON-like value."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield f"{path}.{k}#key", str(k)
            yield from flatten(v, f"{path}.{k}")
    elif isinstance(value, list | tuple):
        for i, v in enumerate(value):
            yield from flatten(v, f"{path}[{i}]")
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield path, str(value)
