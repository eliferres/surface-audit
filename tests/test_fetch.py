"""The HTTP layer: read-only verbs, redirects by hand, one retry when dropped, one deadline."""

from __future__ import annotations

import base64
import errno
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

from fakeserver import (
    Drip,
    FakeServer,
    Handler,
    closed_url,
    cut_off,
    garbage,
    hang_up,
    reply,
    slow,
)
from helpers import NOT_WEB_ADDRESSES

from surface_audit import Unreachable, __version__, fetch, net
from surface_audit.net import Malformed, web_address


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

    def test_every_request_says_which_tool_sent_it(self) -> None:
        with FakeServer({"/": (200, {}, b"")}) as server:
            fetch("GET", server.url())
        sent = server.requests[0].headers["User-Agent"]
        home = "https://github.com/eliferres/surface-audit"
        self.assertEqual(sent, f"surface-audit/{__version__} (+{home})")

    def test_no_more_of_a_body_is_read_than_the_limit(self) -> None:
        with (
            FakeServer({"/": (200, {}, b"x" * 100)}) as server,
            mock.patch.object(net, "MAX_BODY", 10),
        ):
            self.assertEqual(fetch("GET", server.url(), read_body=True).body, b"x" * 10)


class TestProxies(unittest.TestCase):
    def through(self, proxy: str, page: str, no_proxy: str = "127.0.0.1") -> int:
        variables = {"http_proxy": proxy, "https_proxy": proxy, "no_proxy": no_proxy}
        with mock.patch.dict(os.environ, variables):
            return fetch("GET", page).status

    def test_a_proxy_named_in_the_environment_is_used(self) -> None:
        page = "http://a.example.com/page"
        for typed, password in (("p%2Fw", "p/w"), ("p/w", "p/w"), ("p@w#1", "p@w#1")):
            with self.subTest(typed=typed), FakeServer({page: (200, {}, b"")}) as proxy:
                address = proxy.url("/").replace("//", f"//me:{typed}@")
                self.assertEqual(self.through(f" {address} ", page), 200)
                [request] = proxy.requests
                login = base64.b64encode(f"me:{password}".encode()).decode()
                self.assertEqual(request.path, page)
                self.assertEqual(request.headers["Proxy-Authorization"], f"Basic {login}")

    def test_a_host_that_no_proxy_names_is_asked_itself(self) -> None:
        with FakeServer({"/": (200, {}, b"")}) as server:
            self.assertEqual(self.through("not a proxy", server.url()), 200)

    def test_a_proxy_that_speaks_https_gets_nothing_in_the_clear(self) -> None:
        with FakeServer({}) as proxy, self.assertRaisesRegex(Unreachable, "SSL"):
            address = proxy.url("").replace("http://", "https://me:hunter2@")
            self.through(address, "http://a.example.com/", no_proxy="")
        self.assertEqual(proxy.requests, [])

    def test_a_proxy_that_does_not_speak_http_is_named_and_not_asked(self) -> None:
        for page in ("http://a.example.com/", "https://a.example.com/"):
            with self.subTest(page=page), FakeServer({}) as proxy:
                socks = proxy.url("").replace("http://", "socks5h://me:hunter2@")
                with self.assertRaises(Unreachable) as caught:
                    self.through(socks, page)
                self.assertEqual(proxy.requests, [])
            words = "the proxy in the environment is socks5h, not http"
            self.assertEqual(str(caught.exception), words)

    def test_what_is_wrong_with_a_proxy_is_said_without_its_password(self) -> None:
        for proxy in (
            "http:/me:hunter2@127.0.0.1:1",
            "http://me:hunter2",
            "http://me:1#hunter2@/",
            "http://me:1@hunter2 /@127.0.0.1:1",
            "http://me:hunter2@127.0.0.1:x",
            "http://me:hunter2@127.0.0.1:99999",
            "me:hunter2",
            " ",
        ):
            for page in ("http://a.example.com/", "https://a.example.com/"):
                with self.subTest(proxy=proxy, page=page):
                    with self.assertRaises(Unreachable) as caught:
                        self.through(proxy, page)
                    words = "the address of the proxy in the environment is malformed"
                    self.assertEqual(str(caught.exception), words)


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
        proxy = {"ftp_proxy": "http://127.0.0.1:1", "no_proxy": ""}
        with tempfile.NamedTemporaryFile() as local, mock.patch.dict(os.environ, proxy):
            for url in (f"file://{local.name}", "ftp://127.0.0.1/x", "data:text/plain,x"):
                with self.subTest(url=url), self.assertRaisesRegex(OSError, "unknown url type"):
                    net._opener(net._Deadline()).open(url)

    def test_an_address_is_trimmed_and_escaped_as_a_browser_does(self) -> None:
        with FakeServer({"/caf%C3%A9%20menu": (200, {}, b"")}) as server:
            sent = server.url("/caf%C3%A9%20menu")
            for typed in ("/caf\u00e9 menu", "/caf%C3%A9%20menu", "/caf\u00e9 menu \n"):
                with self.subTest(typed=typed):
                    self.assertEqual(fetch("GET", f" {server.url(typed)}").url, sent)

    def test_an_address_is_shown_as_it_is_sent_so_without_its_fragment(self) -> None:
        with FakeServer({"/a?b": (200, {}, b"")}) as server:
            answer = fetch("GET", server.url("/a?b#/c#d"))
        self.assertEqual((answer.url, server.requests[0].path), (server.url("/a?b"), "/a?b"))

    def test_an_address_with_a_character_no_one_sees_is_refused(self) -> None:
        for hidden in ("\n", "\t", "\u00a0", "\u200b", "\ud800"):
            with (
                self.subTest(hidden=hidden),
                self.assertRaisesRegex(ValueError, "holds a line break or another character"),
            ):
                web_address(f"https://a.example.com/api{hidden}/orders")

    def test_the_host_must_be_a_plain_name_or_address(self) -> None:
        for host in (
            "caf\u00e9.example",
            "\u4f8b\u3048.example",
            "www..example.com",
            "a b.example.com",
            "a" * 64 + ".example.com",
            "user@a.example.com",
        ):
            with (
                self.subTest(host=host),
                self.assertRaisesRegex(ValueError, "^has no plain host name"),
            ):
                web_address(f"https://{host}/")
        for host in (
            "xn--caf-dma.example",
            "a_b.example.com.",
            "a" * 63 + ".example.com:8443",
            "127.0.0.1",
            "[::1]:8080",
            "%61.example.com",
        ):
            with self.subTest(host=host):
                self.assertEqual(web_address(f"https://{host}/"), f"https://{host}/")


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

    def test_a_redirect_that_names_no_host_is_unreachable(self) -> None:
        for target in (*NOT_WEB_ADDRESSES, "//a.example.com:port/", "https://caf\u00e9.example/"):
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
        for dropped in (
            ConnectionResetError(),
            ConnectionAbortedError(),
            BrokenPipeError(),
            ssl.SSLEOFError(),
            ssl.SSLZeroReturnError(),
            OSError(errno.EINVAL, "Invalid argument"),
        ):
            answers = [urllib.error.URLError(dropped), mock.DEFAULT]
            with (
                self.subTest(dropped=dropped),
                mock.patch.object(net, "_send", side_effect=answers) as send,
            ):
                fetch("GET", "https://a.example.com/", follow=False)
                self.assertEqual(send.call_count, 2)

    def test_a_tls_handshake_that_the_server_cuts_is_retried(self) -> None:
        def cut(listener: socket.socket) -> None:
            for _ in range(2):
                connection, _ = listener.accept()
                with connection:
                    calls.append(connection.recv(65536)[:1])

        calls: list[bytes] = []
        with socket.create_server(("127.0.0.1", 0)) as listener:
            server = threading.Thread(target=cut, args=(listener,), daemon=True)
            server.start()
            with self.assertRaises(Unreachable):
                fetch("GET", f"https://127.0.0.1:{listener.getsockname()[1]}/")
            server.join(10)
        self.assertEqual(calls, [b"\x16"] * 2)  # how a TLS handshake starts

    def test_a_second_reset_is_unreachable(self) -> None:
        with FakeServer({"/": hang_up}) as server:
            with self.assertRaisesRegex(Unreachable, "^connection dropped twice$"):
                fetch("GET", server.url())
            self.assertEqual(server.verbs(), ["GET", "GET"])

    def test_a_malformed_answer_is_one_line(self) -> None:
        with FakeServer({"/": garbage}) as server, self.assertRaises(Malformed) as caught:
            fetch("HEAD", server.url())
        self.assertEqual(str(caught.exception), "malformed answer (BadStatusLine: '\\r\\n')")

    def test_data_that_is_cut_off_is_no_answer(self) -> None:
        for status in (200, 206):
            with self.subTest(status=status), FakeServer({"/": cut_off(status)}) as server:
                with self.assertRaisesRegex(Malformed, "^cut off before its end$"):
                    fetch("GET", server.url(), read_body=True)
                self.assertEqual(fetch("GET", server.url()).status, status)  # no body was wanted

    def test_a_refusal_is_a_refusal_even_when_its_text_is_cut_off(self) -> None:
        with FakeServer({"/": cut_off(401)}) as server:
            answer = fetch("GET", server.url(), read_body=True)
        self.assertEqual((answer.status, answer.body), (401, b"[{}"))

    def test_each_kind_of_failure_is_named_in_plain_words(self) -> None:
        untrusted = ssl.SSLCertVerificationError()
        untrusted.verify_message = "certificate has expired"
        for cause, words in (
            (untrusted, "TLS certificate not trusted: certificate has expired"),
            (socket.gaierror(8, "nodename nor servname provided"), "host name not found"),
            (ConnectionResetError(54, "Connection reset by peer"), "connection dropped twice"),
            (OSError(errno.EINVAL, "Invalid argument"), "connection dropped twice"),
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
        # Twenty bytes a second never trip the timeout of a single read; only the deadline does.
        drip = Drip()
        started = time.monotonic()
        with FakeServer({"/": drip}) as server, mock.patch.object(net, "TIMEOUT", 0.5):
            with self.assertRaisesRegex(Unreachable, "^timed out after 0.5 s$"):
                fetch("GET", server.url())
            self.assertLess(time.monotonic() - started, 5.0)
            self.assertTrue(drip.hung_up.wait(5), "the connection was left open")
        self.assertEqual(server.verbs(), ["GET"])  # a deadline is not a reset, so no retry

    def test_a_connection_that_opens_too_late_is_closed(self) -> None:
        ours, theirs = socket.socketpair()
        with ours, theirs:
            deadline = net._Deadline()
            deadline.end()
            deadline.watch(ours)
            self.assertEqual(theirs.recv(1), b"")  # the other side sees the end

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
            mock.patch.dict(os.environ, {"no_proxy": "*"}),
            self.assertRaisesRegex(Unreachable, "^timed out after 0.2 s$"),
        ):
            fetch("GET", "http://slow-lookup.example.com/")
        self.assertLess(time.monotonic() - started, 5.0)


class TestInParallel(unittest.TestCase):
    def test_the_results_keep_the_order_and_four_run_at_once(self) -> None:
        together = threading.Barrier(4, timeout=10)  # breaks if fewer than four run at once
        lock = threading.Lock()
        running, most = 0, 0

        def work(number: int) -> int:
            nonlocal running, most
            with lock:
                running += 1
                most = max(most, running)
            together.wait()
            time.sleep(0.02)  # so that a fifth would be seen
            with lock:
                running -= 1
            return number

        self.assertEqual(net.in_parallel(work, range(20)), list(range(20)))
        self.assertEqual(most, 4)

    def test_an_error_reaches_the_caller(self) -> None:
        with self.assertRaises(ZeroDivisionError):
            net.in_parallel(lambda number: 1 // number, [1, 0])


if __name__ == "__main__":
    unittest.main()
