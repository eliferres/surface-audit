"""HTTP for the audit: GET and HEAD only, no cookies, redirects followed by hand.

Every request the tool makes goes through fetch(), which refuses any other verb, so the audit cannot
change anything on the surfaces it reads.
"""

from __future__ import annotations

import concurrent.futures
import errno
import http.client
import re
import socket
import ssl
import string
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import Future
from contextlib import suppress
from email.message import Message
from functools import cache, partial
from typing import Any, NamedTuple, TypeVar
from urllib.parse import quote, unquote, urljoin, urlsplit

from .version import __version__

TIMEOUT = 15.0  # seconds for a whole request: name lookup, connect, headers and body
MAX_HOPS = 5  # redirects followed before giving up
MAX_BODY = 10 * 1024 * 1024  # bytes read from a body; the description of a large schema fits
MAX_PARALLEL = 4  # requests at once; a small server queues 5 and drops the rest
READ_ONLY = ("GET", "HEAD")
WEB_SCHEMES = ("http", "https")
REDIRECTS = (301, 302, 303, 307, 308)
HOLDS_DATA = (200, 206)  # the body is what was asked for, whole or a part of it
USER_AGENT = f"surface-audit/{__version__} (+https://github.com/eliferres/surface-audit)"

DROPPED = (
    ConnectionResetError,
    ConnectionAbortedError,
    BrokenPipeError,
    ssl.SSLEOFError,
    ssl.SSLZeroReturnError,  # the server ended the handshake; Python 3.9 says so of a cut one too
)

PLAIN_WORDS: dict[type[Exception], str] = {
    ConnectionRefusedError: "connection refused",
    socket.gaierror: "host name not found",
}

# A host name in plain letters or an IPv6 address in brackets, then perhaps a port.
_HOST = re.compile(r"([\w-]{1,63}(\.[\w-]{1,63})*\.?|\[[\w:.%]+\])(:\d*)?", re.ASCII)

# A proxy's address as urllib reads it: perhaps its kind, perhaps a name and a password, which may
# hold a /, an @ or a # as it is, then the host.
_PROXY = re.compile(
    r"(?:(?:(?P<kind>[a-z][a-z\d+.-]*):)?//|(?![^/:]*:/|/))"
    r"(?P<user>[^@]*@(?:[^@/]*@)*)?(?P<host>[^@/?#]*)(?:[/?#].*)?",
    re.IGNORECASE | re.ASCII | re.DOTALL,
)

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


def _start(work: Callable[[], T]) -> Future[T]:
    """Run work() in a thread that never keeps the process alive, and return its result to come."""
    outcome: Future[T] = Future()

    def run() -> None:
        try:
            outcome.set_result(work())
        except BaseException as error:
            outcome.set_exception(error)

    threading.Thread(target=run, daemon=True).start()
    return outcome


def in_parallel(work: Callable[[T], R], items: Iterable[T]) -> list[R]:
    """Return work(item) for each item, in order, with at most MAX_PARALLEL running at once.

    An executor would do the same, but it holds up Ctrl-C until every item is done.
    """
    slots = threading.Semaphore(MAX_PARALLEL)

    def run(item: T) -> R:
        try:
            return work(item)
        finally:
            slots.release()

    outcomes = []
    for item in items:
        slots.acquire()
        outcomes.append(_start(partial(run, item)))
    return [outcome.result() for outcome in outcomes]


class _Deadline:
    """Ends the connection of a request that nobody waits for any more, whatever it is doing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._passed = False
        self._connection: socket.socket | None = None

    def watch(self, connection: socket.socket) -> None:
        """Take the request's connection, which may have opened too late."""
        with self._lock:
            self._connection = connection
            self._end_if_passed()

    def end(self) -> None:
        """End the connection now, or as soon as it opens."""
        with self._lock:
            self._passed = True
            self._end_if_passed()

    def _end_if_passed(self) -> None:
        if self._passed and self._connection is not None:
            with suppress(OSError):  # it has ended already
                self._connection.shutdown(socket.SHUT_RDWR)


class _Http(http.client.HTTPConnection):
    """A connection that hands its socket to a deadline before anything is sent."""

    deadline: _Deadline

    def connect(self) -> None:
        """Connect, which over https includes the TLS handshake."""
        super().connect()
        self.deadline.watch(self.sock)


class _Https(_Http, http.client.HTTPSConnection):
    """The same over TLS."""


@cache
def _tls() -> ssl.SSLContext:
    """Load the trusted certificates, once for the whole run."""
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


class _WebHandler(urllib.request.AbstractHTTPHandler):
    """Opens http and https addresses for one request, over a connection its deadline can end."""

    def __init__(self, deadline: _Deadline) -> None:
        super().__init__()
        self._deadline = deadline

    def _connection(self, kind: type[_Http], host: str, **options: Any) -> _Http:
        connection = kind(host, **options)
        connection.deadline = self._deadline
        return connection

    def http_open(self, request: urllib.request.Request) -> http.client.HTTPResponse:
        """Send an http request."""
        return self.do_open(partial(self._connection, _Http), request)

    def https_open(self, request: urllib.request.Request) -> http.client.HTTPResponse:
        """Send an https request."""
        return self.do_open(partial(self._connection, _Https), request, context=_tls())

    http_request = https_request = urllib.request.AbstractHTTPHandler.do_request_


def _checked_proxy(proxy: str) -> str:
    """Return a proxy's address. One that is wrong is not shown, because it can hold a password."""
    malformed = urllib.error.URLError("the address of the proxy in the environment is malformed")
    parts = _PROXY.fullmatch(proxy.strip())
    if parts is None:
        raise malformed
    kind = parts["kind"] or "http"
    if kind.lower() not in WEB_SCHEMES:
        raise urllib.error.URLError(f"the proxy in the environment is {kind}, not http")
    try:
        web_address(f"http://{parts['host']}/")  # the slash keeps a blank at the end in sight
    except ValueError:
        raise malformed from None
    return f"{kind}://{parts['user'] or ''}{parts['host']}"


class _Proxies(urllib.request.ProxyHandler):
    """The proxies that the environment names, each checked before it is used."""

    def proxy_open(self, req: urllib.request.Request, proxy: str, scheme: str) -> Any:
        """Point the request at its proxy, unless it has one or no_proxy names the host.

        An http request comes back here when its proxy speaks https. Pointed at a proxy once more,
        it would send the login in the clear.
        """
        if req.has_proxy() or urllib.request.proxy_bypass(req.host or ""):
            return None
        return super().proxy_open(req, _checked_proxy(proxy), scheme)


def _opener(deadline: _Deadline) -> urllib.request.OpenerDirector:
    """Build an opener that speaks http and https and nothing else.

    build_opener() would add handlers for redirects, error statuses, file: and ftp:. Without them
    every status is an answer, a redirect comes back to be checked first, and no address can reach
    the local disk. There is no cookie handler either, so no session is carried between requests.
    """
    proxies = urllib.request.getproxies()
    opener = urllib.request.OpenerDirector()
    opener.add_handler(_Proxies({name: proxies[name] for name in WEB_SCHEMES if name in proxies}))
    opener.add_handler(urllib.request.UnknownHandler())  # any other kind of address is an error
    opener.add_handler(_WebHandler(deadline))
    return opener


def _send(
    method: str, url: str, headers: Mapping[str, str], read_body: bool, deadline: _Deadline
) -> Answer:
    request = urllib.request.Request(
        url, method=method, headers={"User-Agent": USER_AGENT, **headers}
    )
    with _opener(deadline).open(request, timeout=TIMEOUT) as response:
        body = _read(response) if read_body and method == "GET" else b""
        return Answer(response.status, response.headers, body, url, 0, method)


def _read(response: http.client.HTTPResponse) -> bytes:
    """Read a body up to MAX_BODY. Data that was cut off in the middle is an IncompleteRead."""
    try:
        body = response.read(MAX_BODY)
        if response.length and len(body) < MAX_BODY:  # read() with a limit does not say so itself
            raise http.client.IncompleteRead(body, response.length)
    except http.client.IncompleteRead as cut:
        if response.status in HOLDS_DATA:
            raise
        return cut.partial  # a refusal is in the status, whatever became of its text
    return body


def _within_deadline(work: Callable[[_Deadline], T]) -> T:
    """Run work and return its result, or stop it TIMEOUT seconds after it started.

    A socket timeout restarts on every byte received, so on its own it lets a server that sends one
    byte every few seconds hold a run for as long as it likes. Nothing can stop a name lookup, so
    the work has a thread of its own, which is left behind.
    """
    deadline = _Deadline()
    try:
        return _start(partial(work, deadline)).result(TIMEOUT)
    except concurrent.futures.TimeoutError:
        raise TimeoutError from None
    finally:
        deadline.end()


def _root_cause(error: Exception) -> Exception:
    """Take off the wrapper urllib puts around a network failure."""
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    return reason if isinstance(reason, Exception) else OSError(reason)


def _describe(cause: Exception) -> str:
    """Say in one line why there was no answer."""
    if isinstance(cause, (socket.timeout, TimeoutError)):
        return f"timed out after {TIMEOUT:g} s"
    if isinstance(cause, ssl.SSLCertVerificationError):
        return f"TLS certificate not trusted: {cause.verify_message}"
    if _was_dropped(cause):
        return "connection dropped twice"  # after the first time it is tried again
    if isinstance(cause, http.client.IncompleteRead):
        return f"cut off after {len(cause.partial)} bytes"
    if isinstance(cause, http.client.HTTPException):
        return f"malformed answer ({type(cause).__name__}: {str(cause)[:80]!r})"
    named = (words for kind, words in PLAIN_WORDS.items() if isinstance(cause, kind))
    return next(named, " ".join(str(cause).split()) or type(cause).__name__)


def _attempt(send: Callable[[_Deadline], Answer]) -> Answer:
    """Send once; any failure to get an answer becomes an Unreachable that keeps it as the cause."""
    try:
        return _within_deadline(send)
    except (OSError, http.client.HTTPException, UnicodeError) as error:
        cause = _root_cause(error)
        kind = Malformed if isinstance(cause, http.client.HTTPException) else Unreachable
        raise kind(_describe(cause)) from cause


def _was_dropped(cause: BaseException | None) -> bool:
    """Whether the server closed the connection before it answered: worth one more try."""
    # On macOS, setting up a connection that has just been reset is an invalid argument.
    invalid = isinstance(cause, OSError) and cause.errno == errno.EINVAL
    return invalid or isinstance(cause, DROPPED)


def _request(method: str, headers: Mapping[str, str], read_body: bool, url: str) -> Answer:
    """Send once, and once more when the connection is dropped (a CDN edge recycling a socket)."""
    send = partial(_send, method, url, headers, read_body)
    try:
        return _attempt(send)
    except Unreachable as error:
        if not _was_dropped(error.__cause__):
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


def web_address(text: str) -> str:
    """Return an address as a browser sends it: trimmed, escaped and without its #fragment.

    Raises ValueError for one that cannot be asked; its message goes on from "the address".
    """
    text = text.strip()
    if not text.isprintable():
        raise ValueError("holds a line break or another character that does not print")
    url = quote(text, safe=string.punctuation).partition("#")[0]
    if not is_web_url(url):
        raise ValueError("is not an http or https URL")
    if not _HOST.fullmatch(unquote(urlsplit(url).netloc)):
        # Browsers and Python turn some accents into different hosts, so none is guessed.
        raise ValueError(
            "has no plain host name (accents need the xn-- form, and a user name is never sent)"
        )
    return url


def resolve_redirect(base: str, location: str) -> str:
    """Return the address a Location header names, or raise Unreachable when it is not a web one."""
    # http.client reads headers as ISO-8859-1: this recovers the bytes sent and escapes them.
    location = quote(location.strip(), safe=string.punctuation, encoding="iso-8859-1")
    try:
        parts = urlsplit(location)
        target = urljoin(base, location)
    except ValueError:
        raise Unreachable(f"redirect to malformed address {location!r}") from None
    if parts.scheme and parts.scheme not in WEB_SCHEMES:
        raise Unreachable(f"redirected off the web: unsupported scheme {parts.scheme!r}")
    if (parts.scheme or location.startswith("//")) and not parts.hostname:
        raise Unreachable(f"redirect to incomplete address {location!r}")
    try:
        return web_address(target)
    except ValueError as error:
        raise Unreachable(f"redirect to {location!r}, which {error}") from None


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
    try:
        url = web_address(url)
    except ValueError as error:
        raise ValueError(f"{url!r} {error}") from None
    send = partial(_request, method, headers or {}, read_body)
    if not follow:
        return send(url)
    answer, target = walk(url, send)
    if target is not None:
        raise Unreachable(f"more than {MAX_HOPS} redirects, last at {answer.url}")
    return answer
