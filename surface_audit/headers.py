"""The header rules (H1 to H6): pure functions from a response's headers to a verdict."""

from __future__ import annotations

import re
from email.message import Message
from typing import NamedTuple

from .rules import FAIL, PASS, WARN, Verdict

HSTS_MIN = 15_552_000  # 180 days: the shortest max-age worth having
HSTS_GOOD = 31_536_000  # one year: the HSTS preload list's minimum

HSTS = "Strict-Transport-Security"
CSP = "Content-Security-Policy"

_MAX_AGE = re.compile(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', re.IGNORECASE)

# A frame-ancestors source that matches any site: *, a bare scheme such as https:, a wildcard host.
_ANY_FRAMER = re.compile(r"\*|[a-z][a-z0-9+.-]*:|([a-z][a-z0-9+.-]*://)?\*(:[0-9*]+)?(/.*)?")
# The same for script sources, where data: carries a script of its own and blob: names no site.
_ANY_SCRIPT = re.compile(r"\*|https?:|data:|(https?://)?\*(:[0-9*]+)?(/.*)?")


class Directive(NamedTuple):
    """One directive of a Content-Security-Policy, in lower case."""

    name: str
    sources: list[str]


def _joined(headers: Message, name: str) -> str | None:
    """Return every value of a header as one line, or None when it is absent."""
    values = headers.get_all(name)
    return ", ".join(value.strip() for value in values) if values else None


def _items(value: str | None) -> list[str]:
    return [item.strip().lower() for item in value.split(",")] if value else []


def header_line(name: str, value: str | None) -> str:
    """Show a header as the report does: its value, or that it is absent."""
    return f"no {name.lower()} header" if value is None else f"{name.lower()}: {value}"


def h1_hsts(headers: Message) -> Verdict:
    """H1: browsers are told to use https only, for long enough to matter."""
    line = header_line(HSTS, _joined(headers, HSTS))
    values = headers.get_all(HSTS)
    if not values:
        return Verdict(FAIL, line, "no HSTS header, so a browser may still try plain http first")
    match = _MAX_AGE.search(values[0])  # browsers read the first of several and ignore the rest
    if not match:
        return Verdict(FAIL, line, "HSTS header has no readable max-age")
    age = int(match.group(1))
    if age < HSTS_MIN:
        return Verdict(FAIL, line, f"max-age {age} is below {HSTS_MIN} (180 days)")
    if age < HSTS_GOOD:
        return Verdict(WARN, line, f"max-age {age} is below {HSTS_GOOD} (one year)")
    return Verdict(PASS, line, f"max-age {age}")


def csp_policies(headers: Message) -> list[dict[str, list[str]]]:
    """Return each policy sent as {directive: [sources]}; the first of a repeated directive wins."""
    policies = []
    for policy in _items(_joined(headers, CSP)):  # a comma separates policies sent in one header
        directives: dict[str, list[str]] = {}
        for name, *sources in filter(None, map(str.split, policy.split(";"))):
            directives.setdefault(name, sources)
        policies.append(directives)
    return policies


def _directives(headers: Message, *names: str) -> list[Directive]:
    """From each policy, take the first of these directives it sets; a policy may set none."""
    chosen = []
    for policy in csp_policies(headers):
        name = next((name for name in names if name in policy), None)
        if name is not None:
            chosen.append(Directive(name, policy[name]))
    return chosen


def _any_script(directive: Directive) -> list[str]:
    """List the sources that let any site supply a script."""
    if "'strict-dynamic'" in directive.sources:  # browsers then ignore every host and scheme
        return []
    return [
        f"{directive.name} {source}"
        for source in directive.sources
        if _ANY_SCRIPT.fullmatch(source)
    ]


def _script_weaknesses(scripts: list[Directive], defaults: list[Directive]) -> list[str]:
    """List what every policy allows: a browser obeys them all, so one strict policy is enough."""
    unsafe = ("'unsafe-eval'", "'unsafe-inline'")
    weak = {word for word in unsafe if all(word in directive.sources for directive in scripts)}
    opened = [_any_script(directive) for directive in scripts]
    if all(opened):
        weak.update(*opened)
    if defaults and all("*" in directive.sources for directive in defaults):
        weak.add("default-src *")
    return sorted(weak)


def h2_csp(headers: Message) -> Verdict:
    """H2: a policy is enforced, and it does not leave scripts open."""
    value = _joined(headers, CSP)
    line = header_line(CSP, value)
    if value is None and f"{CSP}-Report-Only" in headers:
        return Verdict(FAIL, line, f"only {CSP}-Report-Only is set, which blocks nothing")
    if value is None:
        return Verdict(FAIL, line, f"no {CSP} header")
    scripts = _directives(headers, "script-src", "default-src")
    if not scripts:
        return Verdict(
            WARN, line, "no script-src or default-src, so injected script is not stopped"
        )
    weak = _script_weaknesses(scripts, _directives(headers, "default-src"))
    if weak:
        return Verdict(WARN, line, f"the policy allows {' and '.join(weak)}")
    return Verdict(PASS, line, "a policy is set and scripts are not opened up")


def _frame_ancestors(directive: Directive) -> Verdict:
    line = f"{CSP.lower()}: {' '.join([directive.name, *directive.sources])}"
    opened = [source for source in directive.sources if _ANY_FRAMER.fullmatch(source)]
    if opened:
        why = f"frame-ancestors {' '.join(opened)} lets any site frame the page"
        return Verdict(FAIL, line, why)
    if directive.sources in ([], ["'none'"]):  # the CSP spec reads an empty list as "no source"
        return Verdict(PASS, line, "'none' or an empty list blocks all framing")
    return Verdict(PASS, line, "frame-ancestors limits who may frame the page")


def _frame_options(headers: Message) -> Verdict:
    value = _joined(headers, "X-Frame-Options")
    line = header_line("X-Frame-Options", value)
    limits = [word for word in ("DENY", "SAMEORIGIN") if word.lower() in _items(value)]
    if limits:
        return Verdict(PASS, line, f"X-Frame-Options {' and '.join(limits)}")
    why = "any site can frame the page (clickjacking)"
    return Verdict(FAIL, f"{line} and no frame-ancestors", why)


def h3_framing(headers: Message) -> Verdict:
    """H3: other sites cannot put the page in a frame."""
    # Browsers obey frame-ancestors over X-Frame-Options, so a policy that sets it decides alone.
    verdicts = [_frame_ancestors(found) for found in _directives(headers, "frame-ancestors")]
    if verdicts:  # every policy is enforced, so one that limits framing is enough
        return next((verdict for verdict in verdicts if verdict.result == PASS), verdicts[0])
    return _frame_options(headers)


def h4_nosniff(headers: Message) -> Verdict:
    """H4: browsers do not guess a file's type."""
    value = _joined(headers, "X-Content-Type-Options")
    line = header_line("X-Content-Type-Options", value)
    if _items(value)[:1] == ["nosniff"]:  # browsers read the first of several values
        return Verdict(PASS, line, "nosniff")
    return Verdict(FAIL, line, "browsers may guess a file's type and run it as script")


def _present(headers: Message, name: str, why: str) -> Verdict:
    value = _joined(headers, name)
    line = header_line(name, value)
    return Verdict(WARN, line, why) if value is None else Verdict(PASS, line, "present")


def h5_referrer(headers: Message) -> Verdict:
    """H5: the site decides how much of a URL other sites receive."""
    why = "the browser default decides how much of the URL other sites see"
    return _present(headers, "Referrer-Policy", why)


def h6_permissions(headers: Message) -> Verdict:
    """H6: the site decides which device features its pages may use."""
    why = "camera, microphone and location are not turned off for embedded content"
    return _present(headers, "Permissions-Policy", why)


PAGE_RULES = {
    "H1": h1_hsts,
    "H2": h2_csp,
    "H3": h3_framing,
    "H4": h4_nosniff,
    "H5": h5_referrer,
    "H6": h6_permissions,
}
