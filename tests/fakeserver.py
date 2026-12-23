"""A local HTTP server in a thread: it answers from a table and records every request it gets."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable, Mapping
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import NamedTuple, Union

Handler = BaseHTTPRequestHandler
Reply = tuple[int, dict[str, str], bytes]  # status, headers, body
Route = Union[Reply, Callable[[Handler], None]]  # a function answers by itself


class Received(NamedTuple):
    verb: str
    path: str
    headers: Message


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: object, client_address: object) -> None:
        """Stay quiet: a client that hung up is expected here."""


def _handler_for(server: FakeServer) -> type[Handler]:
    class TableHandler(Handler):
        def parse_request(self) -> bool:  # runs for every verb, including ones with no do_ method
            understood = super().parse_request()
            if understood:
                server.requests.append(Received(self.command, self.path, self.headers))
            return understood

        def do_GET(self) -> None:
            path = self.path if self.path in server.routes else self.path.split("?")[0]
            route = server.routes.get(path, (404, {}, b"not found"))
            if callable(route):
                route(self)
            else:
                reply(self, *route)

        def do_HEAD(self) -> None:
            self.do_GET()

        def log_message(self, *args: object) -> None:
            """Keep the test output clean."""

    return TableHandler


class FakeServer:
    """Serve routes (path, with or without its query, to route) for the length of a with block."""

    def __init__(self, routes: Mapping[str, Route]) -> None:
        self.routes = dict(routes)
        self.requests: list[Received] = []
        self._server = _Server(("127.0.0.1", 0), _handler_for(self))
        self._thread = threading.Thread(
            target=self._server.serve_forever, args=(0.02,), daemon=True
        )

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self._server.server_port}{path}"

    def verbs(self) -> list[str]:
        return [request.verb for request in self.requests]

    def __enter__(self) -> FakeServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def reply(handler: Handler, status: int, headers: Mapping[str, str], body: bytes) -> None:
    handler.send_response(status)
    for name, value in headers.items():
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(body)


def hang_up(handler: Handler) -> None:
    """Close the connection without an answer, which the client sees as a reset."""
    handler.close_connection = True


def garbage(handler: Handler) -> None:
    """Answer with something that is not HTTP."""
    handler.wfile.write(b"\r\n")
    handler.close_connection = True


def cut_off(status: int) -> Callable[[Handler], None]:
    """Announce nine bytes and send three."""

    def answer(handler: Handler) -> None:
        handler.wfile.write(b"HTTP/1.1 %d x\r\nContent-Length: 9\r\n\r\n[{}" % status)
        handler.close_connection = True

    return answer


def slow(seconds: float) -> Callable[[Handler], None]:
    def answer(handler: Handler) -> None:
        time.sleep(seconds)
        handler.close_connection = True

    return answer


class Drip:
    """Answer with one byte every 50 ms for ten seconds, or until the client hangs up."""

    def __init__(self) -> None:
        self.hung_up = threading.Event()

    def __call__(self, handler: Handler) -> None:
        handler.close_connection = True
        try:
            handler.wfile.write(b"HTTP/1.1 200 OK\r\nX-Drip: ")
            for _ in range(200):
                handler.wfile.write(b"a")
                time.sleep(0.05)
        except OSError:
            self.hung_up.set()


def closed_url(path: str = "/") -> str:
    """An address on a port with nothing listening."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}{path}"
