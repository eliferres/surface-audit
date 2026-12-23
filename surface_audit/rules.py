"""The rule set, and the records every check produces."""

from __future__ import annotations

from typing import NamedTuple

PASS = "pass"
WARN = "warn"
FAIL = "fail"
ERROR = "error"  # no answer, so no verdict
SKIP = "skip"  # turned off in the config

# id -> (what it checks, what passes). The README's rule table is tested against this.
RULES = {
    "H1": (
        "Strict-Transport-Security",
        "max-age of at least 15552000 (180 days); below 31536000 is a warning",
    ),
    "H2": (
        "Content-Security-Policy",
        "present; a policy that lets injected script run is a warning",
    ),
    "H3": (
        "Framing",
        "frame-ancestors naming 'none', 'self' or origins, or X-Frame-Options DENY or SAMEORIGIN",
    ),
    "H4": ("X-Content-Type-Options", "nosniff"),
    "H5": ("Referrer-Policy", "present; a warning when missing"),
    "H6": ("Permissions-Policy", "present; a warning when missing"),
    "H7": ("HTTPS redirect", "a plain http:// request to the host is redirected to https://"),
    "T1": ("Table list", "the REST service describes its tables, or the config lists them"),
    "T2": ("Anonymous reads", "each table answers no rows to the public key with no session"),
    "R1": ("Refusal", "each must_refuse URL answers 401 or 403 with no session"),
    "S1": (
        "Secrets in built files",
        "no service-role token, Supabase secret key, provider key or private key in a file a "
        "browser can download",
    ),
    "G1": (
        "Tracked env and key files",
        "git tracks no .env file and no .pem, .key, .p12 or .pfx file",
    ),
}

HEADER_RULES = tuple(rule for rule in RULES if rule.startswith("H"))


class Row(NamedTuple):
    """One rule's verdict on one surface: what was asked and the answer that decided it."""

    surface: str
    rule: str
    result: str  # pass, warn, fail, error or skip
    request: str  # the exact request, e.g. "GET https://example.com/", or the file read
    answer: str  # the status and the header value, or its absence
    detail: str  # one plain sentence on why this result


class Verdict(NamedTuple):
    """What one answer says about one rule, before it is tied to a surface and a request."""

    result: str
    answer: str
    detail: str

    def row(self, surface: str, rule: str, request: str) -> Row:
        """Return the report row for this verdict."""
        return Row(surface, rule, self.result, request, self.answer, self.detail)


SKIPPED = Verdict(SKIP, "", "skipped by the config")


def unreachable(reason: object) -> Verdict:
    """Grade a request that got no answer: an error, never a pass."""
    return Verdict(ERROR, f"unreachable ({reason})", "no answer, so no verdict")


def counted(number: int, noun: str) -> str:
    """Return the number with its noun: "1 row", "2 rows"."""
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"
