"""Read-only by construction.

A recording server sees only GET and HEAD from a run that makes every kind of request the tool has.
"""

from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from fakeserver import FakeServer
from helpers import make_jwt, run_tool

OPENAPI = json.dumps({"paths": {"/": {}, "/orders": {}, "/rpc/do_something": {}}}).encode()


class TestReadOnly(unittest.TestCase):
    def test_a_full_run_sends_only_get_and_head(self) -> None:
        routes = {
            "/": (302, {"Location": "/home"}, b""),
            "/home": (200, {}, b""),
            "/http": (301, {"Location": "/http2"}, b""),
            "/http2": (405, {}, b""),  # refuses HEAD, so the redirect check falls back to GET
            "/rest/v1/": (200, {}, OPENAPI),
            "/rest/v1/orders?select=*&limit=1": (200, {}, b'[{"id": 1}]'),
            "/api/orders": (200, {}, b"[]"),
        }
        with tempfile.TemporaryDirectory() as folder, FakeServer(routes) as server:
            surface = {
                "name": "a",
                "urls": [server.url()],
                "http_url": server.url("/http"),
                "postgrest_url": server.url(""),
                "anon_key": make_jwt("anon"),
                "must_refuse": [server.url("/api/orders")],
            }
            config = Path(folder, "surfaces.json")
            config.write_text(json.dumps({"surfaces": [surface]}), encoding="utf-8")
            done = run_tool(Path(folder), "run", "surfaces.json")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertEqual(set(server.verbs()), {"GET", "HEAD"})
        self.assertEqual(len(server.requests), 8)

    def test_the_server_would_have_recorded_any_other_verb(self) -> None:
        with FakeServer({}) as server:
            request = urllib.request.Request(server.url(), method="DELETE")
            with self.assertRaises(urllib.error.HTTPError) as refused:  # 501, yet recorded
                urllib.request.urlopen(request, timeout=5)
            refused.exception.close()
        self.assertEqual(server.verbs(), ["DELETE"])


if __name__ == "__main__":
    unittest.main()
