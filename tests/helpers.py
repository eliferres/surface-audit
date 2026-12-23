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

NOT_WEB_ADDRESSES = (
    "http:foo",
    "https:foo",
    "https://",
    "https:///x",
    "http://:80/",
    "http://[invalid",
    "///x",
)


def headers(*pairs: tuple[str, str]) -> Message:
    """A header block, in which a name may come twice."""
    message = Message()
    for name, value in pairs:
        message[name] = value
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


def run_tool(
    folder: Path, *args: str, stdout: int = subprocess.PIPE, **variables: str
) -> subprocess.CompletedProcess[str]:
    """Run the command line in folder, as a user would, with these environment variables set."""
    return subprocess.run(
        [sys.executable, "-m", "surface_audit", *args],
        cwd=folder,
        env={**os.environ, "PYTHONPATH": str(ROOT), **variables},
        stdout=stdout,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
