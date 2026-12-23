"""T1 and T2 against a fake PostgREST: the table list, then each table asked with the public key."""

from __future__ import annotations

import json
import threading
import unittest
from typing import Any

from fakeserver import FakeServer, Handler, Reply, Route, closed_url, cut_off, reply
from helpers import make_jwt, surface

from surface_audit import Row
from surface_audit.database import database_rows, key_headers
from surface_audit.net import MAX_BODY

ANON = make_jwt("anon")
ROOT = "/rest/v1/"
JSON = {"Content-Type": "application/json"}
ONE_ROW: Reply = (200, JSON, b'[{"id": 1, "email": "a@example.com"}]')
NO_ROWS: Reply = (200, JSON, b"[]")
DENIED: Reply = (401, JSON, b'{"code": "42501", "message": "permission denied"}')


def openapi(*tables: str) -> Reply:
    paths: dict[str, object] = {"/": {}, "/rpc/search": {}, **{f"/{name}": {} for name in tables}}
    return 200, JSON, json.dumps({"swagger": "2.0", "paths": paths}).encode()


SHOP = openapi("orders", "products", "profiles")


def table(name: str) -> str:
    return f"{ROOT}{name}?select=*&limit=1"


def graded(rows: list[Row]) -> list[tuple[str, str, str]]:
    return [(row.rule, row.result, row.detail) for row in rows]


class DatabaseCase(unittest.TestCase):
    def ask(self, routes: dict[str, Route], **fields: Any) -> list[Row]:
        with FakeServer(routes) as self.server:
            site = surface(postgrest_url=self.server.url(""), anon_key=ANON, **fields)
            return database_rows(site)


class TestTables(DatabaseCase):
    def test_every_listed_table_is_asked_and_graded(self) -> None:
        rows = self.ask(
            {
                ROOT: SHOP,
                table("orders"): ONE_ROW,
                table("products"): ONE_ROW,
                table("profiles"): NO_ROWS,
            },
            public_tables=["products"],
        )
        self.assertEqual(
            graded(rows),
            [
                ("T1", "pass", "the service lists 3 tables"),
                ("T2", "fail", "orders: open to anonymous reads"),
                (
                    "T2",
                    "pass",
                    "products: open to anonymous reads, listed in public_tables",
                ),
                ("T2", "pass", "profiles: closed to anonymous reads (no row came back)"),
            ],
        )

    def test_the_row_names_the_request_and_never_the_data(self) -> None:
        rows = self.ask(
            {ROOT: openapi("orders", "users"), table("orders"): ONE_ROW, table("users"): DENIED}
        )
        _, orders, users = rows
        self.assertEqual(
            orders.request, f"GET {self.server.url(table('orders'))} (public key, no session)"
        )
        self.assertEqual(orders.answer, "200, 1 row")
        self.assertNotIn("a@example.com", repr(rows))
        self.assertEqual(
            users[2:3] + users[4:], ("pass", "401", "users: closed to anonymous reads")
        )

    def test_the_key_goes_in_apikey_and_as_a_bearer_token_and_no_cookie(self) -> None:
        self.ask({ROOT: SHOP})
        for _, _, sent in self.server.requests:
            self.assertEqual(sent["apikey"], ANON)
            self.assertEqual(sent["Authorization"], f"Bearer {ANON}")
            self.assertNotIn("Cookie", sent)

    def test_a_key_that_is_not_a_jwt_goes_in_apikey_only(self) -> None:
        self.assertEqual(
            key_headers("publishable-key"),
            {"apikey": "publishable-key", "Accept": "application/json"},
        )

    def test_the_wording_never_claims_the_setting(self) -> None:
        rows = self.ask({ROOT: SHOP, table("orders"): ONE_ROW, table("profiles"): NO_ROWS})
        for row in rows:
            self.assertNotIn("RLS", row.detail + row.answer)

    def test_an_unexpected_answer_is_reported_as_it_is(self) -> None:
        rows = self.ask(
            {
                ROOT: SHOP,
                table("orders"): (500, {}, b"oops"),
                table("products"): (200, {}, b'{"not": "a list"}'),
            }
        )
        self.assertEqual(
            graded(rows)[1:],
            [
                ("T2", "warn", "orders: answered 500, neither rows nor a refusal"),
                ("T2", "warn", "products: answered 200, neither rows nor a refusal"),
                ("T2", "warn", "profiles: answered 404, neither rows nor a refusal"),
            ],
        )

    def test_a_row_is_a_row_whatever_its_size_or_the_status(self) -> None:
        photo = b'[{"id": 1, "photo": "' + b"x" * MAX_BODY + b'"}]'
        rows = self.ask(
            {
                ROOT: openapi("albums", "orders", "pages"),
                table("albums"): (200, JSON, photo),
                table("orders"): (206, JSON, b'[{"id": 1}]'),
                table("pages"): (200, {}, b"<html>" + b"x" * MAX_BODY),
            }
        )
        self.assertEqual(
            [(row.result, row.answer) for row in rows[1:]],
            [("fail", "200, 1 row"), ("fail", "206, 1 row"), ("warn", "200")],
        )

    def test_any_name_the_service_gives_can_be_asked(self) -> None:
        rows = self.ask({ROOT: (200, JSON, b'{"paths": {"/a b\\ud800": {}}}')})
        self.assertEqual(rows[1].answer, "404")
        self.assertEqual(self.server.requests[1].path, table("a%20b%ED%A0%80"))

    def test_a_table_that_does_not_answer_is_an_error(self) -> None:
        def broken(handler: Handler) -> None:
            handler.close_connection = True

        rows = self.ask({ROOT: openapi("orders"), table("orders"): broken})
        self.assertEqual([row.result for row in rows], ["pass", "error"])

    def test_config_tables_are_added_to_the_service_list(self) -> None:
        rows = self.ask({ROOT: SHOP}, tables=["audit_log"])
        missing = "audit_log: answered 404, neither rows nor a refusal"
        self.assertIn(("T2", "warn", missing), graded(rows))
        self.assertEqual(len(rows), 5)

    def test_tables_are_asked_side_by_side_and_reported_in_order(self) -> None:
        both_waiting = threading.Barrier(2, timeout=10)  # breaks if requests come one at a time

        def answer(handler: Handler) -> None:
            both_waiting.wait()
            reply(handler, *NO_ROWS)

        rows = self.ask({ROOT: openapi("b", "a"), table("a"): answer, table("b"): answer})
        self.assertEqual([row.result for row in rows], ["pass", "pass", "pass"])
        self.assertEqual([row.detail[0] for row in rows[1:]], ["a", "b"])


class TestTableList(DatabaseCase):
    def test_a_closed_description_falls_back_to_the_config_and_says_so(self) -> None:
        rows = self.ask({ROOT: DENIED, table("orders"): NO_ROWS}, tables=["orders"])
        self.assertEqual(
            graded(rows),
            [
                (
                    "T1",
                    "warn",
                    "no table list from the service; checked the 1 table in the config",
                ),
                ("T2", "pass", "orders: closed to anonymous reads (no row came back)"),
            ],
        )
        self.assertEqual(rows[0].answer, "401, no OpenAPI description")

    def test_no_list_anywhere_fails_rather_than_passing_on_nothing(self) -> None:
        why = "no table list from the service and no tables in the config, so no table was checked"
        nested_too_deep = b"[" * 200_000
        for body in (b"<html>", b"[]", b'{"paths": []}', nested_too_deep):
            with self.subTest(body=body[:20]):
                rows = self.ask({ROOT: (200, {}, body)})
                self.assertEqual(graded(rows), [("T1", "fail", why)])

    def test_rpc_functions_are_not_tables(self) -> None:
        rows = self.ask({ROOT: SHOP})
        self.assertNotIn("rpc", repr([row.detail for row in rows]))

    def test_an_unreachable_service_is_an_error(self) -> None:
        [row] = database_rows(surface(postgrest_url=closed_url(""), anon_key=ANON))
        self.assertEqual(
            (row.rule, row.result, row.answer),
            ("T1", "error", "unreachable (connection refused)"),
        )

    def test_a_list_that_is_cut_off_is_an_error_and_the_config_is_still_checked(self) -> None:
        rows = self.ask({ROOT: cut_off(200), table("orders"): ONE_ROW}, tables=["orders"])
        self.assertEqual(
            [(row.rule, row.result, row.answer) for row in rows],
            [
                ("T1", "error", "unreachable (cut off before its end)"),
                ("T2", "fail", "200, 1 row"),
            ],
        )

    def test_redirects_are_not_followed_so_keys_never_leave_the_origin(self) -> None:
        with FakeServer({"/steal": SHOP}) as other:
            [row] = self.ask({ROOT: (302, {"Location": other.url("/steal")}, b"")})
            self.assertEqual(other.requests, [])
        self.assertEqual(
            (row.rule, row.result, row.answer), ("T1", "fail", "302, no OpenAPI description")
        )


if __name__ == "__main__":
    unittest.main()
