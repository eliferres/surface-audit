"""Small builders shared by the tests."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from email.message import Message
from pathlib import Path
from typing import Any

from surface_audit import Surface

ROOT = Path(__file__).resolve().parent.parent


def headers(*pairs: tuple[str, str], **values: str) -> Message:
    """A header block; Content_Security_Policy="x" becomes Content-Security-Policy: x."""
    message = Message()
    for name, value in (*pairs, *values.items()):
        message[name.replace("_", "-")] = value
    return message


def surface(**fields: Any) -> Surface:
    empty: dict[str, Any] = {
        "name": "site",
        "urls": [],
        "skip": [],
        "http_url": None,
        "postgrest_url": None,
        "anon_key": None,
        "tables": [],
        "public_tables": [],
        "must_refuse": [],
        "built_dir": None,
        "repo_dir": None,
    }
    return Surface(**{**empty, **fields})


def _b64(data: object) -> str:
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_jwt(role: str) -> str:
    """A token with the given role claim. Nothing verifies the signature."""
    head = _b64({"alg": "HS256", "typ": "JWT"})
    body = _b64({"iss": "example", "role": role, "exp": 4102444800})
    return f"{head}.{body}.{_b64(b'test-signature-not-real')}"


def run_tool(folder: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the command line in folder, as a user would."""
    return subprocess.run(
        [sys.executable, "-m", "surface_audit", *args],
        cwd=folder,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
