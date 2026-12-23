"""HTTP for the audit: GET and HEAD only, no cookies, redirects followed by hand.

Every request the tool makes goes through fetch(), which refuses any other verb, so the audit cannot
change anything on the surfaces it reads.
"""

from __future__ import annotations

import concurrent.futures
import http.client
import socket
import ssl
import string
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from email.message import Message
from functools import cache, partial
from typing import NamedTuple, TypeVar
from urllib.parse import quote, urljoin, urlsplit

from .version import __version__

TIMEOUT = 15.0  # seconds for a whole request: name lookup, connect, headers and body
MAX_HOPS = 5  # redirects followed before giving up
MAX_BODY = 10 * 1024 * 1024  # bytes read from a body; the description of a large schema fits
MAX_PARALLEL = 4  # requests at once; a small server queues 5 and drops the rest
READ_ONLY = ("GET", "HEAD")
WEB_SCHEMES = ("http", "https")
REDIRECTS = (301, 302, 303, 307, 308)
USER_AGENT = f"surface-audit/{__version__} (+https://github.com/eliferres/surface-audit)"

# The server closed the connection before it answered: worth one more try.
DROPPED = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)

PLAIN_WORDS: dict[type[Exception], str] = {
    ConnectionRefusedError: "connection refused",
    socket.gaierror: "host name not found",
    UnicodeError: "host name not valid (one with accents must be given in its xn-- form)",
}

T = TypeVar("T")
R = TypeVar("R")


class Unreachable(Exception):
    """No HTTP answer to grade: refused, reset twice, timed out, a TLS failure, a redirect loop."""


class Malformed(Unreachable):
    """The server answered, but not with a readable HTTP response."""


class Answer(NamedTuple):
    """One HTTP answer, whatever its status."""

    status: int
    headers: Message
    body: bytes
    url: str  # the URL that gave this answer, after any redirects
    hops: int  # redirects followed to reach it
    method: str  # the verb that got this answer


def in_parallel(work: Callable[[T], R], items: Iterable[T]) -> list[R]:
    """Return work(item) for each item, in order, with at most MAX_PARALLEL running at once."""
    with concurrent.futures.ThreadPoolExecutor(MAX_PARALLEL) as pool:
        return list(pool.map(work, items))


@cache
def _opener() -> urllib.request.OpenerDirector:
    """Build the one opener, which speaks http and https and nothing else.

    build_opener() would add handlers for redirects, error statuses, file: and ftp:. Without them
    every status is an answer, a redirect comes back to be checked first, and no address can reach
    the local disk. There is no cookie handler either, so no session is carried between requests.
    """
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=context))
    return opener


def _send(method: str, url: str, headers: Mapping[str, str], read_body: bool) -> Answer:
    request = urllib.request.Request(
        quote(url, safe=string.punctuation),  # spaces and accents as a browser would send them
        method=method,
        headers={"User-Agent": USER_AGENT, **headers},
    )
    with _opener().open(request, timeout=TIMEOUT) as response:
        body = response.read(MAX_BODY) if read_body and method == "GET" else b""
        return Answer(response.status, response.headers, body, url, 0, method)


def _within_deadline(work: Callable[[], T]) -> T:
    """Run work() and stop waiting for it TIMEOUT seconds after it started.

    A socket timeout restarts on every byte received, so on its own it lets a server that sends one
    byte every few seconds hold a run for as long as it likes. The thread left behind is a daemon:
    it holds one connection at most and ends with the process.
    """
    done: concurrent.futures.Future[T] = concurrent.futures.Future()

    def run() -> None:
        try:
            done.set_result(work())
        except Exception as error:
            done.set_exception(error)

    threading.Thread(target=run, daemon=True).start()
    try:
        return done.result(TIMEOUT)
    except concurrent.futures.TimeoutError:
        raise TimeoutError from None


def _root_cause(error: Exception) -> Exception:
    """Take off the wrapper urllib puts around a network failure."""
    reason = error.reason if isinstance(error, urllib.error.URLError) else None
    return reason if isinstance(reason, Exception) else error


def _describe(cause: Exception) -> str:
    """Say in one line why there was no answer."""
    if isinstance(cause, (socket.timeout, TimeoutError)):
        return f"timed out after {TIMEOUT:g} s"
    if isinstance(cause, ssl.SSLCertVerificationError):
        return f"TLS certificate not trusted: {cause.verify_message}"
    if isinstance(cause, http.client.HTTPException):
        return f"malformed answer ({type(cause).__name__}: {str(cause)[:80]!r})"
    named = (words for kind, words in PLAIN_WORDS.items() if isinstance(cause, kind))
    return next(named, " ".join(str(cause).split()) or type(cause).__name__)


def _attempt(send: Callable[[], Answer]) -> Answer:
    """Send once; any failure to get an answer becomes an Unreachable that keeps it as the cause."""
    try:
        return _within_deadline(send)
    except (OSError, http.client.HTTPException, UnicodeError) as error:
        cause = _root_cause(error)
        kind = Malformed if isinstance(cause, http.client.HTTPException) else Unreachable
        raise kind(_describe(cause)) from cause


def _request(method: str, headers: Mapping[str, str], read_body: bool, url: str) -> Answer:
    """Send once, and once more when the connection is dropped (a CDN edge recycling a socket)."""
    send = partial(_send, method, url, headers, read_body)
    try:
        return _attempt(send)
    except Unreachable as error:
        if not isinstance(error.__cause__, DROPPED):
            raise
    return _attempt(send)


def is_web_url(url: str) -> bool:
    """Whether url parses cleanly as an http or https address with a host."""
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError when the port is not a number
    except ValueError:
        return False
    return parts.scheme in WEB_SCHEMES and bool(parts.hostname)


def resolve_redirect(base: str, location: str) -> str:
    """Return the address a Location header names, or raise Unreachable when it is not a web one."""
    # http.client reads headers as ISO-8859-1: this recovers the bytes sent and escapes them.
    location = quote(location.strip(), safe=string.punctuation, encoding="iso-8859-1")
    try:
        parts = urlsplit(location)
        _ = parts.port
        target = urljoin(base, location)
    except ValueError:
        raise Unreachable(f"redirect to malformed address {location!r}") from None
    if parts.scheme and parts.scheme not in WEB_SCHEMES:
        raise Unreachable(f"redirected off the web: unsupported scheme {parts.scheme!r}")
    if (parts.scheme or location.startswith("//")) and not parts.hostname:
        raise Unreachable(f"redirect to incomplete address {location!r}")
    return target


def walk(
    url: str,
    send: Callable[[str], Answer],
    arrived: Callable[[str], bool] = lambda _target: False,
) -> tuple[Answer, str | None]:
    """Follow redirects from url by hand and return the last answer and where it points.

    The server under audit chooses each address, so one that is not on the web is never requested.
    The walk ends at an answer that is not a redirect (its target is None), at a target for which
    arrived() is true (it is not requested), or after MAX_HOPS redirects.
    """
    for hops in range(MAX_HOPS + 1):
        answer = send(url)._replace(hops=hops)
        location = answer.headers.get("Location", "").strip()
        if answer.status not in REDIRECTS or not location:
            return answer, None
        target = resolve_redirect(url, location)
        if arrived(target):
            break
        url = target
    return answer, target


def fetch(
    method: str,
    url: str,
    headers: Mapping[str, str] | None = None,
    *,
    follow: bool = True,
    read_body: bool = False,
) -> Answer:
    """Send one GET or HEAD and return the answer, following up to MAX_HOPS redirects.

    With follow=False a 3xx is returned as the answer. Raises Unreachable when no answer arrives,
    the redirects do not end within MAX_HOPS, or one names an address that is not http or https.
    """
    if method not in READ_ONLY:
        raise ValueError(f"surface-audit only sends GET and HEAD, not {method}")
    if not is_web_url(url):
        raise ValueError(f"surface-audit only requests http and https addresses, not {url}")
    send = partial(_request, method, headers or {}, read_body)
    if not follow:
        return send(url)
    answer, target = walk(url, send)
    if target is not None:
        raise Unreachable(f"more than {MAX_HOPS} redirects, last at {answer.url}")
    return answer
