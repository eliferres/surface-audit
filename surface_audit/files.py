"""The file rules: secrets in the built site (S1) and env or key files tracked by git (G1)."""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
import subprocess
from collections.abc import Container, Iterator
from typing import BinaryIO

from .config import Surface
from .keys import is_service_role
from .rules import ERROR, FAIL, PASS, Row, Verdict, counted

CHUNK = 1024 * 1024  # bytes read at a time, so a ten-megabyte bundle never sits in memory whole
OVERLAP = 8192  # carried into the next chunk; longer than any shape below, so none is cut in two

SERVICE_ROLE_JWT = "service-role JWT"

# Prefixes are written with a character class ([-], [po], [_]) so this file does not match itself.
# Each pattern opens with its literal prefix and checks the byte before it afterwards: the regex
# engine then jumps from prefix to prefix instead of testing every byte, over ten times faster.
SHAPES = {
    SERVICE_ROLE_JWT: re.compile(
        rb"eyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{0,1000}"
    ),
    "Anthropic API key": re.compile(rb"sk[-]ant[-][A-Za-z0-9_-]{20,200}"),
    "Stripe live secret key": re.compile(rb"sk_live[_](?<![A-Za-z0-9]sk_live_)[A-Za-z0-9]{20,200}"),
    "AWS access key id": re.compile(rb"AKIA(?<![A-Za-z0-9]AKIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    "GitHub token": re.compile(rb"gh[po]_(?<![A-Za-z0-9]gh[po]_)[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    "private key": re.compile(rb"-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY-----"),
    "Supabase secret key": re.compile(
        rb"sb_secret[_](?<![A-Za-z0-9]sb_secret_)[A-Za-z0-9_-]{16,200}"
    ),
}

ENV_TEMPLATES = (".env.example", ".env.sample")
KEY_ENDINGS = (".pem", ".key", ".p12", ".pfx")

# Set by git around a hook: left in place, they would make git list another repository's files.
HOOK_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX")


def _windows(file: BinaryIO) -> Iterator[tuple[int, bytes, range]]:
    """Yield the file in overlapping windows: (offset in the file, bytes, match starts it owns).

    A match that starts inside the overlap belongs to the next window, where it is read whole, so a
    secret across a chunk edge is found exactly once.
    """
    window, offset, first = b"", 0, 0
    while True:
        chunk = file.read(CHUNK)
        window += chunk
        end = max(first, len(window) - OVERLAP) if chunk else len(window)
        yield offset, window, range(first, end)
        if not chunk:
            return
        keep = max(0, end - 1)  # one byte more, for the shapes that check the byte before them
        window, offset, first = window[keep:], offset + keep, end - keep


def _is_secret(shape: str, text: bytes, allowed: Container[str]) -> bool:
    if hashlib.sha256(text).hexdigest() in allowed:
        return False
    # Any other JWT, such as the public anon key, is meant to be public.
    return shape != SERVICE_ROLE_JWT or is_service_role(text.decode("ascii"))


def scan_file(path: str, allowed: Container[str]) -> list[tuple[int, str]]:
    """Return (byte offset, shape) for every secret shape in the file."""
    if not stat.S_ISREG(os.stat(path).st_mode):  # a pipe or a device may never end
        raise OSError(errno.EINVAL, "not a regular file", path)
    with open(path, "rb") as file:
        return sorted(
            (offset + match.start(), shape)
            for offset, window, owned in _windows(file)
            for shape, pattern in SHAPES.items()
            for match in pattern.finditer(window, owned.start)
            if match.start() in owned and _is_secret(shape, match.group(), allowed)
        )


def _files(root: str) -> tuple[list[str], list[OSError]]:
    """List every file under root in a stable order, and every folder that could not be listed.

    A linked folder is followed, because its files are served like the others.
    """
    files: list[str] = []
    unlisted: list[OSError] = []
    seen = set()
    for folder, subfolders, names in os.walk(root, onerror=unlisted.append, followlinks=True):
        real = os.path.realpath(folder)
        if real in seen:  # a second way to a folder already listed, perhaps a loop
            subfolders.clear()
            continue
        seen.add(real)
        subfolders.sort()
        files += [os.path.join(folder, name) for name in sorted(names)]
    return files, unlisted


def _unreadable(error: OSError) -> Verdict:
    """Grade a file or folder that could not be read: an error, never a pass."""
    return Verdict(ERROR, f"cannot read: {error.strerror}", "what cannot be read cannot be cleared")


def _grade_file(path: str, shown: str, allowed: Container[str]) -> list[Verdict]:
    """Return one verdict for each secret in the file; a clean file has none."""
    try:
        hits = scan_file(path, allowed)
    except OSError as error:
        return [_unreadable(error)]
    where = f"in {shown}, a file the browser can download"
    return [Verdict(FAIL, f"{shape} at byte {at}", f"{shape} {where}") for at, shape in hits]


def secret_rows(surface: Surface) -> list[Row]:
    """S1: every file under built_dir; the configured anon key is allow-listed by its SHA-256."""
    root = surface.built_dir
    if root is None:
        return []
    key = surface.anon_key
    allowed = {hashlib.sha256(key.encode()).hexdigest()} if key else set()
    files, unlisted = _files(root)
    graded = [(error.filename, _unreadable(error)) for error in unlisted]
    for path in files:
        shown = os.path.relpath(path, root).replace(os.sep, "/")
        graded += [(path, verdict) for verdict in _grade_file(path, shown, allowed)]
    if graded:
        return [verdict.row(surface.name, "S1", f"read {path}") for path, verdict in graded]
    why = "no service-role token, Supabase secret key, provider key or private key"
    request = f"read {counted(len(files), 'file')} under {root}"
    return [Verdict(PASS, "no secret shape", why).row(surface.name, "S1", request)]


def tracked_secret(path: str) -> str | None:
    """Say why a tracked path should not be in git, or return None."""
    name = os.path.basename(path).lower()
    if name == ".env" or (name.startswith(".env.") and name not in ENV_TEMPLATES):
        return "an environment file"
    if name.endswith(KEY_ENDINGS):
        return "a key or certificate file"
    return None


class GitError(Exception):
    """Git gave no file list."""


def _tracked_files(root: str) -> list[str]:
    environment = {name: v for name, v in os.environ.items() if name not in HOOK_VARIABLES}
    command = ["git", "-C", root, "ls-files", "-z"]
    try:
        done = subprocess.run(
            command, capture_output=True, check=False, env=environment, timeout=60
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GitError(f"git did not run: {error}") from error
    if done.returncode != 0:
        message = done.stderr.decode("utf-8", "replace").strip()
        raise GitError(message.split("\n")[0] or "git failed")
    return [path for path in done.stdout.decode("utf-8", "replace").split("\0") if path]


def _grade_tracked(paths: list[str]) -> list[Verdict]:
    found = [
        Verdict(FAIL, f"tracked: {path}", f"{why} is committed to git")
        for path in paths
        if (why := tracked_secret(path))
    ]
    clean = "no .env, .pem, .key, .p12 or .pfx file is tracked"
    return found or [Verdict(PASS, counted(len(paths), "tracked file"), clean)]


def tracked_rows(surface: Surface) -> list[Row]:
    """G1: what git ls-files lists in repo_dir."""
    root = surface.repo_dir
    if root is None:
        return []
    try:
        verdicts = _grade_tracked(_tracked_files(root))
    except GitError as error:
        verdicts = [Verdict(ERROR, str(error), "no file list, so no verdict")]
    return [verdict.row(surface.name, "G1", f"git ls-files in {root}") for verdict in verdicts]
