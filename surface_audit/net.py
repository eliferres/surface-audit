"""HTTP for the audit: GET and HEAD only, no cookies, redirects followed by hand.

Every request the tool makes goes through fetch(), which refuses any other
verb, so the audit cannot change anything on the surfaces it reads.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
import urllib.error
import urllib.request
from email.message import Message
from typing import Dict, NamedTuple, Optional
from urllib.parse import urljoin, urlsplit

from . import __version__

TIMEOUT = 15.0                    # seconds for a whole request: connect, headers and body
MAX_HOPS = 5                      # redirects followed before giving up
MAX_BODY = 10 * 1024 * 1024       # bytes read from a body; an OpenAPI description of a large schema fits
READ_ONLY = ("GET", "HEAD")
WEB_SCHEMES = ("http", "https")    # the opener also knows file: and ftp:, so fetch() checks every address
REDIRECTS = (301, 302, 303, 307, 308)
USER_AGENT = "surface-audit/%s (+https://github.com/eliferres/surface-audit)" % __version__


class Unreachable(Exception):
    """No HTTP answer to grade: refused, reset twice, timed out, a TLS failure, or a redirect loop."""


class Malformed(Unreachable):
    """The server answered, but not with a readable HTTP response."""


class Answer(NamedTuple):
    status: int
    headers: Message
    body: bytes
    url: str     # the URL that gave this answer, after any redirects
    hops: int    # redirects followed to reach it
    method: str  # the verb that got this answer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hand every 3xx back to fetch(), which counts the hops and reports the final URL."""

    def http_error_302(self, req, fp, code, msg, headers):  # type: ignore[override]
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class _Deadline:
    """Shut the request's socket once the whole request has run TIMEOUT seconds.

    The socket timeout restarts on every byte received, so on its own it lets a
    server that sends one byte every few seconds hold a run for as long as it likes.
    """

    def __init__(self) -> None:
        self.expired = False
        self._sock: Optional[socket.socket] = None
        self._lock = threading.Lock()
        self._timer = threading.Timer(TIMEOUT, self._expire)
        self._timer.daemon = True

    def __enter__(self) -> "_Deadline":
        self._timer.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._timer.cancel()

    def watch(self, sock: socket.socket) -> None:
        with self._lock:
            self._sock = sock
            if self.expired:
                self._shut()

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            if self._sock is not None:
                self._shut()

    def _shut(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # type: ignore[union-attr]
        except OSError:
            pass


def _opener(deadline: _Deadline) -> urllib.request.OpenerDirector:
    """An opener whose connections hand their socket to the deadline. It has no cookie handler, so no
    session is ever carried between requests."""

    class Plain(http.client.HTTPConnection):
        def connect(self) -> None:
            super().connect()
            deadline.watch(self.sock)

    class Tls(http.client.HTTPSConnection):
        def connect(self) -> None:
            super().connect()
            deadline.watch(self.sock)

    class PlainHandler(urllib.request.HTTPHandler):
        def http_open(self, req):  # type: ignore[no-untyped-def]
            return self.do_open(Plain, req)

    class TlsHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):  # type: ignore[no-untyped-def]
            return self.do_open(Tls, req, context=self._context)  # type: ignore[attr-defined]

    return urllib.request.build_opener(_NoRedirect, PlainHandler, TlsHandler)


_NETWORK_ERRORS = (urllib.error.URLError, OSError, http.client.HTTPException)


def _describe(cause: object) -> str:
    if isinstance(cause, (socket.timeout, TimeoutError)):
        return "timed out after %g s" % TIMEOUT
    if isinstance(cause, ConnectionRefusedError):
        return "connection refused"
    if isinstance(cause, socket.gaierror):
        return "host name not found"
    if isinstance(cause, ssl.SSLCertVerificationError):
        return "TLS certificate not trusted: %s" % cause.verify_message
    if isinstance(cause, http.client.HTTPException):
        return "malformed answer (%s: %r)" % (type(cause).__name__, str(cause)[:80])
    return " ".join(str(cause).split()) or type(cause).__name__   # one line, whatever the cause holds


def _once(method: str, url: str, headers: Dict[str, str], read_body: bool) -> Answer:
    request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **headers})
    with _Deadline() as deadline:
        try:
            try:
                response = _opener(deadline).open(request, timeout=TIMEOUT)
            except urllib.error.HTTPError as error:   # a 3xx, 4xx or 5xx is an answer, not a failure
                response = error
            try:
                body = response.read(MAX_BODY) if read_body and method == "GET" else b""
            finally:
                response.close()
        except _NETWORK_ERRORS:
            if deadline.expired:   # whatever the shut socket raised, the cause is the deadline
                raise socket.timeout() from None
            raise
        if deadline.expired:       # a body cut short by the deadline is not an answer
            raise socket.timeout()
    return Answer(response.getcode(), response.headers, body, url, 0, method)



def _cause(error: Exception) -> object:
    return error.reason if isinstance(error, urllib.error.URLError) else error


def _unreachable(cause: object) -> Unreachable:
    kind = Malformed if isinstance(cause, http.client.HTTPException) else Unreachable
    return kind(_describe(cause))


def _with_retry(method: str, url: str, headers: Dict[str, str], read_body: bool) -> Answer:
    """One request, retried once when the connection is reset (a CDN edge recycling a socket)."""
    try:
        return _once(method, url, headers, read_body)
    except _NETWORK_ERRORS as error:
        if not isinstance(_cause(error), ConnectionResetError):
            raise _unreachable(_cause(error)) from None
    try:
        return _once(method, url, headers, read_body)
    except _NETWORK_ERRORS as error:
        raise _unreachable(_cause(error)) from None


def is_web_url(url: str) -> bool:
    """True when url parses cleanly as an http or https address with a host."""
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        return False
    return parts.scheme in WEB_SCHEMES and bool(parts.hostname)


def resolve_redirect(base: str, location: str) -> str:
    """Resolve a Location header against base, rejecting malformed, non-web, or hostless targets."""
    location = location.strip()
    try:
        raw = urlsplit(location)
        _ = raw.port
    except ValueError:
        raise Unreachable("redirect to malformed address %r" % location) from None
    if raw.scheme:
        if raw.scheme not in WEB_SCHEMES:
            raise Unreachable("redirected off the web: unsupported scheme %r" % raw.scheme)
        if not raw.hostname:
            raise Unreachable("redirect to incomplete address %r" % location)
    elif location.startswith("//") and not raw.hostname:
        raise Unreachable("redirect to incomplete address %r" % location)
    try:
        target = urljoin(base, location)
    except ValueError:
        raise Unreachable("redirect to malformed address %r" % location) from None
    if not is_web_url(target):
        raise Unreachable("redirected off the web, to %s" % target)
    return target


def fetch(method: str, url: str, headers: Optional[Dict[str, str]] = None, *,
          follow: bool = True, read_body: bool = False) -> Answer:
    """Send one GET or HEAD and return the answer, following up to MAX_HOPS redirects.

    With follow=False a 3xx is returned as the answer. Raises Unreachable when
    no answer arrives, the redirects do not end within MAX_HOPS, or a redirect
    names an address that is not http or https.
    """
    if method not in READ_ONLY:
        raise ValueError("surface-audit only sends GET and HEAD, not %s" % method)
    if not is_web_url(url):
        raise ValueError("surface-audit only requests http and https addresses, not %s" % url)
    hops = 0
    while True:
        answer = _with_retry(method, url, headers or {}, read_body)
        location = (answer.headers.get("Location") or "").strip()
        if not follow or answer.status not in REDIRECTS or not location:
            return answer._replace(hops=hops)
        if hops == MAX_HOPS:
            raise Unreachable("more than %d redirects, last at %s" % (MAX_HOPS, url))
        # A server under audit chooses this address. Non-web, hostless or malformed targets are never requested.
        url = resolve_redirect(url, location)
        hops += 1
