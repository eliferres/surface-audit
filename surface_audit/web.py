"""The rules that ask a web address: pages (H1 to H6), the http door (H7) and refusals (R1)."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from .config import Surface
from .headers import PAGE_RULES, header_line
from .net import MAX_HOPS, REDIRECTS, Answer, Malformed, Unreachable, fetch, walk
from .rules import FAIL, PASS, SKIPPED, WARN, Row, Verdict, counted, unreachable


def _request_line(url: str, answer: Answer) -> str:
    """Show the request that decided a row, and where its redirects led."""
    line = f"{answer.method} {url}"
    return f"{line} -> {answer.url} ({counted(answer.hops, 'redirect')})" if answer.hops else line


def _graded_page(surface: Surface, url: str, rules: Iterable[str]) -> list[Row]:
    try:
        answer = fetch("GET", url)
    except Unreachable as error:
        return [unreachable(error).row(surface.name, rule, f"GET {url}") for rule in rules]
    rows = []
    for rule in rules:
        result, line, why = PAGE_RULES[rule](answer.headers)
        verdict = Verdict(result, f"{answer.status} {line}", why)
        rows.append(verdict.row(surface.name, rule, _request_line(url, answer)))
    return rows


def page_rows(surface: Surface, url: str) -> list[Row]:
    """H1 to H6 for one URL, from the headers of a GET that follows redirects."""
    skipped = [rule for rule in PAGE_RULES if rule in surface.skip]
    rows = [SKIPPED.row(surface.name, rule, f"GET {url}") for rule in skipped]
    wanted = [rule for rule in PAGE_RULES if rule not in surface.skip]
    if wanted:
        rows += _graded_page(surface, url, wanted)
    return sorted(rows, key=lambda row: row.rule)


def http_urls(surface: Surface) -> list[str]:
    """Where H7 knocks: the config's http_url, else the root of each host over plain http."""
    if surface.http_url:
        return [surface.http_url]
    hosts = dict.fromkeys(urlsplit(url).hostname or "" for url in surface.urls)
    return [f"http://[{host}]/" if ":" in host else f"http://{host}/" for host in hosts]


def _head_or_get(url: str) -> Answer:
    """HEAD is enough to read a redirect; GET when a server refuses HEAD or answers it malformed."""
    try:
        answer = fetch("HEAD", url, follow=False)
    except Malformed:
        return fetch("GET", url, follow=False)
    return fetch("GET", url, follow=False) if answer.status in (405, 501) else answer


def _is_https(url: str) -> bool:
    return urlsplit(url).scheme == "https"


def _grade_door(answer: Answer, target: str | None) -> Verdict:
    line = f"{answer.status} {header_line('Location', answer.headers.get('Location'))}"
    if target is not None and _is_https(target):
        return Verdict(PASS, line, "plain http is redirected to https")
    if target is not None:
        return Verdict(FAIL, line, f"still on plain http after {MAX_HOPS} redirects")
    if answer.status in REDIRECTS:
        return Verdict(FAIL, line, "plain http redirect has no Location header")
    return Verdict(FAIL, line, "plain http is served without a redirect to https")


def redirect_row(surface: Surface, url: str) -> Row:
    """H7: the plain-http door must send the browser to https, which is not itself requested."""
    if "H7" in surface.skip:
        return SKIPPED.row(surface.name, "H7", f"HEAD {url}")
    try:
        answer, target = walk(url, _head_or_get, arrived=_is_https)
    except Unreachable as error:
        return unreachable(error).row(surface.name, "H7", f"HEAD {url}")
    return _grade_door(answer, target).row(surface.name, "H7", _request_line(url, answer))


def _grade_refusal(answer: Answer) -> Verdict:
    location = answer.headers.get("Location")
    line = f"{answer.status} location: {location}" if location else str(answer.status)
    if answer.status in (401, 403):
        return Verdict(PASS, line, "refuses a request with no session")
    if 200 <= answer.status < 300:  # 204 and 206 are answers too; only a refusal keeps the data in
        return Verdict(FAIL, line, f"answers {answer.status} to a request with no session")
    return Verdict(WARN, line, f"answers {answer.status}, not 401 or 403")


def refusal_row(surface: Surface, url: str) -> Row:
    """R1: a data route asked with no session must refuse.

    Redirects are not followed: a 302 to a login page is reported as it is, never graded by the
    login page's 200.
    """
    try:
        verdict = _grade_refusal(fetch("GET", url, follow=False))
    except Unreachable as error:
        verdict = unreachable(error)
    return verdict.row(surface.name, "R1", f"GET {url}")
