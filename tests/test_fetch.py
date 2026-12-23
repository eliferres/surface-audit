"""The HTTP layer: read-only verbs, redirects by hand, one retry on a reset, one deadline."""

from __future__ import annotations

import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

from fakeserver import FakeServer, Handler, closed_url, garbage, hang_up, reply, slow

from surface_audit import Unreachable, fetch, net
from surface_audit.net import Malformed

NOT_WEB_ADDRESSES = (
    "http:foo",
    "https:foo",
    "https://",
    "https:///x",
    "http://:80/",
    "http://[invalid",
    "///x",
)


class TestVerbs(unittest.TestCase):
    def test_only_get_and_head_can_be_sent(self) -> None:
        for verb in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "get"):
            with self.subTest(verb=verb), self.assertRaises(ValueError):
                fetch(verb, "http://127.0.0.1:1/")

    def test_head_sends_head_and_reads_no_body(self) -> None:
        with FakeServer({"/": (200, {"X-Test": "1"}, b"body")}) as server:
            answer = fetch("HEAD", server.url(), read_body=True)
        self.assertEqual((answer.status, answer.body, answer.headers["X-Test"]), (200, b"", "1"))
        self.assertEqual(server.verbs(), ["HEAD"])

    def test_no_cookie_is_sent_back(self) -> None:
        first = {"Location": "/b", "Set-Cookie": "session=abc"}
        with FakeServer({"/a": (302, first, b""), "/b": (200, {}, b"")}) as server:
            fetch("GET", server.url("/a"))
        self.assertNotIn("Cookie", server.requests[1].headers)


class TestAddresses(unittest.TestCase):
    def test_only_http_and_https_addresses_are_requested(self) -> None:
        for url in (
            "file:///etc/hosts",
            "ftp://127.0.0.1/x",
            "data:text/plain,x",
            "127.0.0.1:1/",
            "https://a.example.com:port/",
            *NOT_WEB_ADDRESSES,
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                fetch("GET", url)

    def test_the_opener_itself_cannot_read_a_local_file(self) -> None:
        with tempfile.NamedTemporaryFile() as local:
            for url in (f"file://{local.name}", "ftp://127.0.0.1/x", "data:text/plain,x"):
                with self.subTest(url=url):
                    self.assertIsNone(net._opener().open(url))

    def test_accents_and_spaces_are_escaped_as_a_browser_does(self) -> None:
        with FakeServer({"/caf%C3%A9%20menu": (200, {}, b"")}) as server:
            self.assertEqual(fetch("GET", server.url("/caf\u00e9 menu")).status, 200)
            self.assertEqual(fetch("GET", server.url("/caf%C3%A9%20menu")).status, 200)


class TestRedirects(unittest.TestCase):
    def test_a_chain_is_followed_and_the_final_url_reported(self) -> None:
        with FakeServer(
            {
                "/1": (301, {"Location": "/2"}, b""),
                "/2": (308, {"Location": "/3"}, b""),
                "/3": (200, {}, b""),
            }
        ) as server:
            answer = fetch("GET", server.url("/1"))
        self.assertEqual((answer.status, answer.url, answer.hops), (200, server.url("/3"), 2))

    def test_five_hops_are_followed_and_a_sixth_is_an_error(self) -> None:
        chain = {f"/{n}": (302, {"Location": f"/{n + 1}"}, b"") for n in range(5)}
        with FakeServer({**chain, "/5": (200, {}, b"")}) as server:
            self.assertEqual(fetch("GET", server.url("/0")).hops, 5)
            server.routes["/5"] = (302, {"Location": "/6"}, b"")
            with self.assertRaisesRegex(Unreachable, "more than 5 redirects, last at .*/5$"):
                fetch("GET", server.url("/0"))

    def test_a_redirect_address_is_escaped_as_a_browser_does(self) -> None:
        for sent, asked in (("/caf\u00e9", "/caf%E9"), ("/a b", "/a%20b"), ("/a%20b", "/a%20b")):
            routes = {"/": (302, {"Location": sent}, b""), asked: (200, {}, b"")}
            with self.subTest(sent=sent), FakeServer(routes) as server:
                self.assertEqual(fetch("GET", server.url()).url, server.url(asked))

    def test_a_redirect_off_the_web_is_refused_and_never_requested(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as local:
            local.write("on the auditor's disk")
            local.flush()
            targets = (f"file://{local.name}", f"FILE://{local.name}", "ftp://127.0.0.1/x")
            for target in targets:
                routes = {"/": (302, {"Location": target}, b"")}
                with self.subTest(target=target), FakeServer(routes) as server:
                    with self.assertRaisesRegex(Unreachable, "redirected off the web"):
                        fetch("GET", server.url(), read_body=True)
                    self.assertEqual(server.verbs(), ["GET"])

    def test_a_redirect_to_a_hostless_or_malformed_url_is_unreachable(self) -> None:
        for target in NOT_WEB_ADDRESSES:
            routes = {"/": (302, {"Location": target}, b"")}
            with self.subTest(target=target), FakeServer(routes) as server:
                with self.assertRaises(Unreachable):
                    fetch("GET", server.url(), read_body=True)
                self.assertEqual(server.verbs(), ["GET"])

    def test_hostless_same_scheme_redirect_from_https_origin_is_unreachable(self) -> None:
        for target in ("https:foo", "https://", "https:///x"):
            with self.subTest(target=target), self.assertRaises(Unreachable):
                net.resolve_redirect("https://a.example.com/", target)

    def test_follow_false_returns_the_redirect_itself(self) -> None:
        with FakeServer({"/": (302, {"Location": "/login"}, b"")}) as server:
            answer = fetch("GET", server.url(), follow=False)
        self.assertEqual((answer.status, answer.headers["Location"]), (302, "/login"))

    def test_an_error_status_is_an_answer(self) -> None:
        with FakeServer({"/": (401, {"WWW-Authenticate": "Bearer"}, b"no")}) as server:
            answer = fetch("GET", server.url(), read_body=True)
        self.assertEqual((answer.status, answer.body), (401, b"no"))


class TestNoAnswer(unittest.TestCase):
    def test_a_refused_connection_is_unreachable(self) -> None:
        with self.assertRaisesRegex(Unreachable, "^connection refused$"):
            fetch("GET", closed_url())

    def test_one_reset_is_retried(self) -> None:
        attempts: list[str] = []

        def reset_once(handler: Handler) -> None:
            attempts.append(handler.command)
            if len(attempts) == 1:
                hang_up(handler)
            else:
                reply(handler, 200, {}, b"")

        with FakeServer({"/": reset_once}) as server:
            self.assertEqual(fetch("GET", server.url()).status, 200)
        self.assertEqual(server.verbs(), ["GET", "GET"])

    def test_any_kind_of_dropped_connection_is_retried(self) -> None:
        for dropped in (ConnectionResetError(), ConnectionAbortedError(), BrokenPipeError()):
            answers = [urllib.error.URLError(dropped), mock.DEFAULT]
            with (
                self.subTest(dropped=dropped),
                mock.patch.object(net, "_send", side_effect=answers) as send,
            ):
                fetch("GET", "https://a.example.com/", follow=False)
                self.assertEqual(send.call_count, 2)

    def test_a_second_reset_is_unreachable(self) -> None:
        with FakeServer({"/": hang_up}) as server, self.assertRaises(Unreachable):
            fetch("GET", server.url())
        self.assertEqual(server.verbs(), ["GET", "GET"])

    def test_a_malformed_answer_is_one_line(self) -> None:
        with FakeServer({"/": garbage}) as server, self.assertRaises(Malformed) as caught:
            fetch("HEAD", server.url())
        self.assertEqual(str(caught.exception), "malformed answer (BadStatusLine: '\\r\\n')")

    def test_a_host_name_that_cannot_exist_is_unreachable(self) -> None:
        for host in ("www..example.com", "a" * 64 + ".example", "\u4f8b\u3048.example"):
            with (
                self.subTest(host=host),
                mock.patch.dict(os.environ, {"no_proxy": "*"}),
                self.assertRaisesRegex(Unreachable, "^host name not valid"),
            ):
                fetch("GET", f"http://{host}/")

    def test_each_kind_of_failure_is_named_in_plain_words(self) -> None:
        untrusted = ssl.SSLCertVerificationError()
        untrusted.verify_message = "certificate has expired"
        for cause, words in (
            (untrusted, "TLS certificate not trusted: certificate has expired"),
            (socket.gaierror(8, "nodename nor servname provided"), "host name not found"),
            (OSError("two\nlines"), "two lines"),
            (OSError(), "OSError"),
        ):
            failure = urllib.error.URLError(cause)
            with self.subTest(words=words), mock.patch.object(net, "_send", side_effect=failure):
                with self.assertRaises(Unreachable) as caught:
                    fetch("GET", "https://a.example.com/")
                self.assertEqual(str(caught.exception), words)
                self.assertIs(caught.exception.__cause__, cause)


class TestDeadline(unittest.TestCase):
    def test_the_timeout_is_fifteen_seconds(self) -> None:
        self.assertEqual(net.TIMEOUT, 15.0)

    def test_a_silent_server_times_out(self) -> None:
        with (
            FakeServer({"/": slow(1.0)}) as server,
            mock.patch.object(net, "TIMEOUT", 0.2),
            self.assertRaisesRegex(Unreachable, "^timed out after 0.2 s$"),
        ):
            fetch("GET", server.url())

    def test_a_server_dripping_bytes_is_cut_off(self) -> None:
        # Four bytes a second never trip the timeout of a single read; only the deadline does.
        def drip(handler: Handler) -> None:
            handler.wfile.write(b"HTTP/1.1 200 OK\r\nX-Drip: ")
            for _ in range(24):
                handler.wfile.write(b"a")
                handler.wfile.flush()
                time.sleep(0.25)
            handler.close_connection = True

        started = time.monotonic()
        with FakeServer({"/": drip}) as server, mock.patch.object(net, "TIMEOUT", 1.0):
            with self.assertRaisesRegex(Unreachable, "^timed out after 1 s$"):
                fetch("GET", server.url())
            self.assertLess(time.monotonic() - started, 3.0)
        self.assertEqual(server.verbs(), ["GET"])  # a deadline is not a reset, so no retry

    def test_the_deadline_covers_the_name_lookup(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def stuck(*_args: object, **_options: object) -> list[object]:
            release.wait(10)
            return []

        started = time.monotonic()
        with (
            mock.patch("socket.getaddrinfo", stuck),
            mock.patch.object(net, "TIMEOUT", 0.2),
            self.assertRaisesRegex(Unreachable, "^timed out after 0.2 s$"),
        ):
            fetch("GET", "http://slow-lookup.example.com/")
        self.assertLess(time.monotonic() - started, 5.0)


if __name__ == "__main__":
    unittest.main()
