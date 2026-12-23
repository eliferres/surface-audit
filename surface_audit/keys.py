"""Telling a public database key from one that bypasses row security. No signature is checked."""

from __future__ import annotations

import base64
import json
from typing import Any


def jwt_claims(token: str) -> dict[str, Any] | None:
    """Return the payload of a JSON Web Token, or None when the text is not one."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padding = "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + padding))
    except (ValueError, RecursionError):
        return None
    return claims if isinstance(claims, dict) else None


def is_service_role(token: str) -> bool:
    """Whether the token is a JWT whose role reads and writes every row."""
    claims = jwt_claims(token)
    return claims is not None and claims.get("role") == "service_role"


def bypass_reason(key: str) -> str | None:
    """Say how a key bypasses row security, or return None for a public one.

    Supabase has two formats: the older JWT keys carry a role claim, the newer ones a sb_secret_ or
    sb_publishable_ prefix.
    """
    if is_service_role(key):
        return "carries the service_role claim"
    if key.startswith("sb_secret_"):
        return "is a Supabase secret key (sb_secret_)"
    return None
