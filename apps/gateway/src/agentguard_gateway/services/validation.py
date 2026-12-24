"""Tool schemas and argument checks."""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from agentguard_security.textview import flatten
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry

# `pattern` runs on Python's backtracking engine, so a schema could stall the gateway.
_BANNED = {"pattern", "patternProperties", "$dynamicRef"}


def _walk(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def check_schema(schema: dict[str, Any], *, is_input: bool = True) -> dict[str, Any]:
    """Validate a JSON Schema and close it to undeclared arguments. Raises ``ValueError``."""
    if len(json.dumps(schema)) > 32_768:
        raise ValueError("schema is larger than 32 KB")
    if is_input and schema.get("type") != "object":
        raise ValueError("input schema must have type 'object'")
    for node in _walk(schema):
        if used := _BANNED & node.keys():
            raise ValueError(
                f"schema keyword {sorted(used)[0]!r} is not supported; use a policy 'matches' condition"
            )
        ref = node.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#"):
            raise ValueError("remote $ref is not supported")
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ValueError(f"invalid JSON Schema: {exc.message}") from exc
    return {"additionalProperties": False, **schema} if is_input else schema


@lru_cache(maxsize=1024)
def _validator(schema: str) -> Draft202012Validator:
    # An empty registry means nothing is ever fetched over the network.
    return Draft202012Validator(json.loads(schema), registry=Registry())


def validate(schema: dict[str, Any], value: Any) -> list[str]:
    """Return messages naming the failing path and rule, never the offending value."""
    errors = _validator(json.dumps(schema, sort_keys=True)).iter_errors(value)
    out = []
    for e in errors:
        path = "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in e.absolute_path)
        detail = (
            f" {e.validator_value}"
            if e.validator in {"type", "maximum", "minimum", "maxLength", "required", "enum"}
            else ""
        )
        out.append(f"{path} fails '{e.validator}'{detail}")
        if len(out) == 10:
            break
    return out


def destinations(arguments: Any) -> list[str]:
    """Hosts that the arguments point at: URLs anywhere, and email recipients' domains."""
    hosts: set[str] = set()
    for path, text in flatten(arguments):
        if path.endswith("#key"):
            continue
        for word in text.replace(",", " ").replace(";", " ").split():
            if "://" in word:
                try:
                    if host := urlsplit(word.strip("<>\"'()")).hostname:
                        hosts.add(host.lower())
                except ValueError:
                    hosts.add("invalid")
            elif word.count("@") == 1 and "." in word.rsplit("@", 1)[1]:
                hosts.add(word.rsplit("@", 1)[1].strip("<>\"'().").lower())
    return sorted(hosts)
