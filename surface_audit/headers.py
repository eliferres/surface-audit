"""The header rules (H1 to H6): pure functions from a response's headers to a verdict."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from email.message import Message
from itertools import chain
from typing import NamedTuple

from .rules import FAIL, PASS, WARN, Verdict

HSTS_MIN = 15_552_000  # 180 days: the shortest max-age worth having
HSTS_GOOD = 31_536_000  # one year: the HSTS preload list's minimum

HSTS = "Strict-Transport-Security"
CSP = "Content-Security-Policy"

_SECONDS = re.compile(r'"?0*([0-9]+)"?')

# A frame-ancestors source that matches any site: *, a bare scheme such as https:, a wildcard host.
_ANY_FRAMER = re.compile(r"\*|[a-z][a-z0-9+.-]*:|([a-z][a-z0-9+.-]*://)?\*(:[0-9*]+)?(/.*)?")
# The same for script sources, where data: carries a script of its own and blob: names no site.
_ANY_SCRIPT = re.compile(r"\*|https?:|data:|(https?://)?\*(:[0-9*]+)?(/.*)?")
# Any one of these makes browsers ignore 'unsafe-inline' in the same list.
_NOT_INLINE = re.compile(r"'strict-dynamic'|'(nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'")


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


def _hsts_directives(header: str) -> dict[str, list[str]]:
    """Return every value given to each directive, whose name is in lower case."""
    values = defaultdict(list)
    for directive in header.split(";"):
        name, _, value = directive.partition("=")
        values[name.strip().lower()].append(value.strip())
    return values


def h1_hsts(headers: Message) -> Verdict:
    """H1: browsers are told to use https only, for long enough to matter."""
    line = header_line(HSTS, _joined(headers, HSTS))
    values = headers.get_all(HSTS)
    if not values:
        return Verdict(FAIL, line, "no HSTS header, so a browser may still try plain http first")
    directives = _hsts_directives(values[0])  # browsers read the first header and no other
    for name in ("max-age", "includeSubDomains"):
        if len(directives[name.lower()]) > 1:
            return Verdict(FAIL, line, f"browsers ignore an HSTS header that repeats {name}")
    seconds = _SECONDS.fullmatch("".join(directives["max-age"]))
    if not seconds:
        return Verdict(FAIL, line, "HSTS header has no readable max-age")
    age = int(seconds[1][:19])  # of a longer number, which browsers cut to their own limit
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


def _any_site(directive: Directive) -> list[str]:
    """List the sources that let any site supply a script."""
    if "'strict-dynamic'" in directive.sources:  # browsers then ignore every host and scheme
        return []
    return [
        f"{directive.name} {source}"
        for source in directive.sources
        if _ANY_SCRIPT.fullmatch(source)
    ]


def _inline(directive: Directive) -> list[str]:
    """Return 'unsafe-inline' if browsers obey it here."""
    ignored = any(map(_NOT_INLINE.fullmatch, directive.sources))
    return [] if ignored else [word for word in directive.sources if word == "'unsafe-inline'"]


def _eval(directive: Directive) -> list[str]:
    return [word for word in directive.sources if word == "'unsafe-eval'"]


def _any_default(directive: Directive) -> list[str]:
    return ["default-src *"] if "*" in directive.sources else []


class _Way(NamedTuple):
    """One way for script to run. Of the directives that limit it, a policy's first one decides."""

    what: str
    directives: tuple[str, ...]
    holes: tuple[Callable[[Directive], list[str]], ...]  # each lists what a directive lets through


_WAYS = (
    _Way("injected script", ("script-src-elem", "script-src", "default-src"), (_any_site, _inline)),
    _Way("an injected event handler", ("script-src-attr", "script-src", "default-src"), (_inline,)),
    _Way("eval", ("script-src", "default-src"), (_eval,)),
)


def _in_every(directives: list[Directive], holes: Callable[[Directive], list[str]]) -> list[str]:
    """List the holes, or none when one policy has none: a browser obeys every policy."""
    found = [holes(directive) for directive in directives]
    return list(chain.from_iterable(found)) if all(found) else []


def _script_weaknesses(headers: Message) -> list[str]:
    """List what the policies let through, in all the ways for script to run."""
    weak = set(_in_every(_directives(headers, "default-src"), _any_default))
    for way in _WAYS:
        limits = _directives(headers, *way.directives)
        for holes in way.holes:
            weak.update(_in_every(limits, holes))
    return sorted(weak)


def h2_csp(headers: Message) -> Verdict:
    """H2: a policy is enforced, and it does not leave scripts open."""
    value = _joined(headers, CSP)
    line = header_line(CSP, value)
    if value is None and f"{CSP}-Report-Only" in headers:
        return Verdict(FAIL, line, f"only {CSP}-Report-Only is set, which blocks nothing")
    if value is None:
        return Verdict(FAIL, line, f"no {CSP} header")
    for way in _WAYS:
        if not _directives(headers, *way.directives):
            why = f"no script-src or default-src, so {way.what} is not stopped"
            return Verdict(WARN, line, why)
    weak = _script_weaknesses(headers)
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
