"""Credentials, keyed digests and reversible-token encryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet

from agentguard_gateway.config import get_settings

_hasher = PasswordHasher()
# Verified against when an account does not exist, so response time does not reveal it.
_DUMMY = _hasher.hash(secrets.token_hex(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    try:
        return _hasher.verify(stored or _DUMMY, password) and stored is not None
    except (VerificationError, InvalidHashError):
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def digest(token: str) -> str:
    """Hash for high-entropy random tokens. Never use this for passwords."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_api_key() -> tuple[str, str]:
    """Return ``(full_key, public_prefix)``."""
    prefix = "".join(secrets.choice("abcdefghijkmnpqrstuvwxyz23456789") for _ in range(8))
    return f"ag_{prefix}_{secrets.token_urlsafe(32)}", prefix


def _subkey(purpose: str) -> bytes:
    root = get_settings().secret_key.get_secret_value().encode()
    return hmac.new(root, purpose.encode(), hashlib.sha256).digest()


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def keyed_digest(purpose: str, value: Any) -> str:
    """HMAC, not a bare hash: low-entropy arguments must not be guessable from the database."""
    return hmac.new(_subkey(purpose), canonical(value).encode(), hashlib.sha256).hexdigest()


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def _fernet() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(_subkey("reversible-tokens")))


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    return _fernet().decrypt(value.encode()).decode()
