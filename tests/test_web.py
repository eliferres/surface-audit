"""The rows built from real answers: pages (H1 to H6), the http door (H7) and refusals (R1)."""

from __future__ import annotations

import unittest

from fakeserver import FakeServer, Handler, Reply, Route, closed_url, garbage, reply
from helpers import surface

from surface_audit import Row
from surface_audit.web import http_urls, page_rows, redirect_row, refusal_row

FULL_SET = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
NOT_WEB_ADDRESSES = (
    "http:foo",
    "https:foo",
    "https://",
    "https:///x",
    "http://:80/",
    "http://[invalid",
    "///x",
)


def redirect(target: str, status: int = 302) -> Reply:
    return status, {"Location": target}, b""


class TestPageRows(unittest.TestCase):
    def test_one_row_per_rule_with_the_request_and_answer(self) -> None:
        with FakeServer({"/": (200, FULL_SET, b"")}) as server:
            rows = page_rows(surface(urls=[server.url()]), server.url())
        self.assertEqual(
            [(row.rule, row.result) for row in rows],
            [(rule, "pass") for rule in ("H1", "H2", "H3", "H4", "H5", "H6")],
        )
        self.assertEqual(rows[0].request, f"GET {server.url()}")
        self.assertEqual(
            rows[0].answer,
            "200 strict-transport-security: max-age=63072000; includeSubDomains; preload",
        )
        self.assertEqual(server.verbs(), ["GET"])

    def test_the_final_page_of_a_redirect_is_graded_and_named(self) -> None:
        with FakeServer({"/": redirect("/home", 301), "/home": (200, FULL_SET, b"")}) as server:
            rows = page_rows(surface(), server.url())
        self.assertEqual({row.result for row in rows}, {"pass"})
        self.assertEqual(
            rows[0].request, f"GET {server.url()} -> {server.url('/home')} (1 redirect)"
        )

    def test_skipped_rules_are_shown_as_skipped(self) -> None:
        with FakeServer({"/": (200, {}, b"")}) as server:
            rows = page_rows(surface(skip=["H5", "H6"]), server.url())
        self.assertEqual(
            [row.result for row in rows], ["fail", "fail", "fail", "fail", "skip", "skip"]
        )

    def test_a_page_with_every_rule_skipped_is_not_requested(self) -> None:
        with FakeServer({}) as server:
            rows = page_rows(surface(skip=["H1", "H2", "H3", "H4", "H5", "H6"]), server.url())
        self.assertEqual({row.result for row in rows}, {"skip"})
        self.assertEqual(server.requests, [])

    def test_an_unreachable_page_is_an_error_on_every_rule(self) -> None:
        rows = page_rows(surface(), closed_url())
        self.assertEqual([row.result for row in rows], ["error"] * 6)
        self.assertEqual(rows[0].answer, "unreachable (connection refused)")


class TestH7Redirect(unittest.TestCase):
    def ask(self, routes: dict[str, Route]) -> tuple[Row, FakeServer]:
        with FakeServer(routes) as server:
            return redirect_row(surface(), server.url()), server

    def test_a_redirect_to_https_passes_without_fetching_the_https_page(self) -> None:
        row, server = self.ask({"/": redirect("https://a.example.com/", 301)})
        self.assertEqual((row.result, row.answer), ("pass", "301 location: https://a.example.com/"))
        self.assertEqual(server.verbs(), ["HEAD"])

    def test_an_http_hop_before_https_passes(self) -> None:
        row, _ = self.ask({"/": redirect("/www"), "/www": redirect("https://www.a.example.com/")})
        self.assertEqual(row.result, "pass")
        self.assertIn("(1 redirect)", row.request)

    def test_plain_http_served_fails(self) -> None:
        row, _ = self.ask({"/": (200, {}, b"hello")})
        self.assertEqual((row.result, row.answer), ("fail", "200 no location header"))

    def test_a_redirect_that_stays_on_http_fails(self) -> None:
        row, server = self.ask({"/": redirect("/")})
        self.assertEqual(row.result, "fail")
        self.assertIn("still on plain http after 5 redirects", row.detail)
        self.assertEqual(len(server.requests), 6)

    def test_a_redirect_to_a_non_web_scheme_is_an_error(self) -> None:
        row, _ = self.ask({"/": redirect("file:///etc/passwd")})
        self.assertEqual(row.result, "error")
        self.assertIn("unsupported scheme", row.answer)

    def test_a_non_web_redirect_at_the_last_hop_is_still_an_error(self) -> None:
        chain: dict[str, Route] = {f"/{n}": redirect(f"/{n + 1}") for n in range(1, 5)}
        row, _ = self.ask({"/": redirect("/1"), **chain, "/5": redirect("file:///etc/passwd")})
        self.assertEqual(row.result, "error")
        self.assertIn("unsupported scheme", row.answer)

    def test_a_redirect_to_a_hostless_or_malformed_url_is_an_error(self) -> None:
        for target in NOT_WEB_ADDRESSES:
            with self.subTest(target=target):
                row, _ = self.ask({"/": redirect(target)})
                self.assertEqual(row.result, "error")
                self.assertIn("unreachable", row.answer)

    def test_a_redirect_without_location_fails_accurately(self) -> None:
        row, _ = self.ask({"/": (302, {}, b"")})
        self.assertEqual(row.result, "fail")
        self.assertIn("no Location header", row.detail)

    def test_a_server_refusing_head_is_asked_with_get(self) -> None:
        row, server = self.ask({"/": (405, {}, b"")})
        self.assertEqual(server.verbs(), ["HEAD", "GET"])  # GET also answers 405 here
        self.assertEqual(row.result, "fail")

    def test_a_malformed_answer_to_head_is_asked_again_with_get(self) -> None:
        def answer(handler: Handler) -> None:
            if handler.command == "HEAD":
                garbage(handler)
            else:
                reply(handler, *redirect("https://a.example.com/", 308))

        row, server = self.ask({"/": answer})
        self.assertEqual(row.result, "pass")
        self.assertEqual(server.verbs(), ["HEAD", "GET"])
        self.assertEqual(row.request, f"GET {server.url()}")  # the request that decided the row

    def test_skip(self) -> None:
        row = redirect_row(surface(skip=["H7"]), "http://a.example.com/")
        self.assertEqual(row.result, "skip")

    def test_one_http_door_per_host_unless_the_config_names_one(self) -> None:
        site = surface(
            urls=[
                "https://a.example.com/",
                "https://a.example.com/login",
                "https://www.a.example.com/",
                "https://[::1]:8443/",
            ]
        )
        doors = ["http://a.example.com/", "http://www.a.example.com/", "http://[::1]/"]
        self.assertEqual(http_urls(site), doors)
        named = site._replace(http_url="http://127.0.0.1:8000/")
        self.assertEqual(http_urls(named), ["http://127.0.0.1:8000/"])
        self.assertEqual(http_urls(surface()), [])


class TestR1Refusal(unittest.TestCase):
    def grade(self, route: Route) -> tuple[str, str]:
        with FakeServer({"/api/orders": route}) as server:
            row = refusal_row(surface(), server.url("/api/orders"))
        return row.result, row.answer

    def test_401_and_403_pass(self) -> None:
        self.assertEqual(self.grade((401, {}, b"")), ("pass", "401"))
        self.assertEqual(self.grade((403, {}, b"")), ("pass", "403"))

    def test_every_2xx_fails(self) -> None:
        self.assertEqual(self.grade((200, {}, b"[]")), ("fail", "200"))
        self.assertEqual(self.grade((204, {}, b"")), ("fail", "204"))
        partial = (206, {"Content-Range": "0-0/1"}, b'[{"id": 1}]')
        self.assertEqual(self.grade(partial), ("fail", "206"))

    def test_anything_else_is_reported_as_it_is_and_never_followed(self) -> None:
        self.assertEqual(self.grade(redirect("/login")), ("warn", "302 location: /login"))
        self.assertEqual(self.grade((404, {}, b"")), ("warn", "404"))

    def test_no_answer_is_an_error(self) -> None:
        self.assertEqual(refusal_row(surface(), closed_url("/api")).result, "error")


if __name__ == "__main__":
    unittest.main()
