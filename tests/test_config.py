"""The config is checked in full before any request; every problem is one sentence naming it."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from helpers import make_jwt

from surface_audit import ConfigError, Surface, jwt_claims, load

PAGE = "https://a.example.com/"
DATABASE = "https://db.example.com"


class ConfigCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.path = self.folder / "surfaces.json"

    def load(self, data: object) -> list[Surface]:
        text = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.path.write_bytes(text)
        return load(str(self.path))

    def load_one(self, **fields: Any) -> Surface:
        [surface] = self.load({"surfaces": [{"name": "a", **fields}]})
        return surface

    def error(self, data: object) -> str:
        with self.assertRaises(ConfigError) as caught:
            self.load(data)
        return str(caught.exception)

    def surface_error(self, **fields: Any) -> str:
        """The message for one surface named a, without the name every message starts with."""
        message = self.error({"surfaces": [{"name": "a", **fields}]})
        start = "surface 'a': "
        self.assertTrue(message.startswith(start), message)
        return message[len(start) :]


class TestLoad(ConfigCase):
    def test_a_full_surface_loads_with_paths_resolved_beside_the_config(self) -> None:
        (self.folder / "out").mkdir()
        surface = self.load_one(
            urls=[PAGE],
            skip=["H6"],
            http_url="http://a.example.com/",
            postgrest_url=DATABASE,
            anon_key=make_jwt("anon"),
            tables=["orders"],
            public_tables=["products"],
            must_refuse=["https://a.example.com/api/orders"],
            built_dir="out",
        )
        self.assertEqual(surface.name, "a")
        self.assertEqual(surface.built_dir, str(self.folder / "out"))
        self.assertEqual(surface.skip, ["H6"])
        self.assertEqual((surface.tables, surface.public_tables), (["orders"], ["products"]))

    def test_optional_fields_default_to_empty(self) -> None:
        surface = self.load_one(urls=[PAGE])
        self.assertEqual((surface.skip, surface.must_refuse), ([], []))
        self.assertEqual((surface.built_dir, surface.anon_key), (None, None))

    def test_a_file_saved_in_any_unicode_encoding_loads(self) -> None:
        text = json.dumps({"surfaces": [{"name": "a", "urls": [PAGE]}]})
        for encoding in ("utf-8-sig", "utf-16", "utf-32"):
            with self.subTest(encoding=encoding):
                self.assertEqual(self.load(text.encode(encoding))[0].urls, [PAGE])

    def test_an_address_is_kept_as_it_will_be_sent(self) -> None:
        surface = self.load_one(
            urls=[f" {PAGE}caf\u00e9 menu"],
            must_refuse=[f"{PAGE}api/orders \n"],
            http_url=" http://a.example.com/",
            postgrest_url=f"{DATABASE}\n",
            anon_key=make_jwt("anon"),
        )
        self.assertEqual(surface.urls, [f"{PAGE}caf%C3%A9%20menu"])
        self.assertEqual(surface.must_refuse, [f"{PAGE}api/orders"])
        self.assertEqual(surface.http_url, "http://a.example.com/")
        self.assertEqual(surface.postgrest_url, DATABASE)


class TestFile(ConfigCase):
    def test_a_missing_file(self) -> None:
        message = "^cannot read .*nope.json: No such file or directory$"
        with self.assertRaisesRegex(ConfigError, message):
            load(str(self.folder / "nope.json"))

    def test_an_empty_file(self) -> None:
        self.assertRegex(self.error(b"  \n"), "surfaces.json is empty$")

    def test_a_file_that_is_not_json(self) -> None:
        for text in (b"{surfaces: }", b'{"surfaces": "\xff"}'):
            with self.subTest(text=text):
                self.assertRegex(self.error(text), "surfaces.json is not valid JSON: ")

    def test_no_surfaces(self) -> None:
        empty: tuple[object, ...] = ([], {})
        for surfaces in empty:
            with self.subTest(surfaces=surfaces):
                self.assertRegex(self.error({"surfaces": surfaces}), "lists no surfaces$")

    def test_a_top_level_that_is_not_one_surfaces_field(self) -> None:
        others: tuple[object, ...] = ([], {}, {"surfaces": [], "extra": 1})
        for data in others:
            with self.subTest(data=data):
                self.assertIn('must be an object with one field, "surfaces"', self.error(data))

    def test_a_surface_that_is_not_an_object_or_has_no_name(self) -> None:
        self.assertEqual(self.error({"surfaces": ["a"]}), "surface 1 is not an object")
        for name in (None, "", "  ", 3):
            with self.subTest(name=name):
                message = self.error({"surfaces": [{"name": name, "urls": [PAGE]}]})
                self.assertEqual(message, "surface 1 has no name")

    def test_a_repeated_name(self) -> None:
        one = {"name": "a", "urls": [PAGE]}
        self.assertEqual(self.error({"surfaces": [one, one]}), "surface name 'a' is used twice")


class TestFields(ConfigCase):
    def test_an_unknown_field_is_named(self) -> None:
        # A typo such as public_table would otherwise fail a table the user meant to allow.
        message = self.surface_error(urls=[PAGE], public_table=[])
        self.assertTrue(message.startswith("unknown field 'public_table' (known: name, "), message)

    def test_a_field_of_the_wrong_kind(self) -> None:
        not_lists: tuple[object, ...] = (PAGE, [1], [""])
        for value in not_lists:
            with self.subTest(value=value):
                self.assertEqual(self.surface_error(urls=value), "urls must be a list of strings")
        not_text: tuple[object, ...] = (1, "", None)
        for value in not_text:
            with self.subTest(value=value):
                message = self.surface_error(urls=[PAGE], repo_dir=value)
                self.assertEqual(message, "repo_dir must be a non-empty string")

    def test_a_surface_with_nothing_to_check(self) -> None:
        self.assertIn("nothing to check", self.surface_error())

    def test_an_address_that_cannot_be_requested(self) -> None:
        for url in (
            "ftp://a.example.com/",
            "/api/x",
            "http://:80/",
            "https://a.example.com:port/",
            "http://[::1",
        ):
            for field, value in (("urls", [url]), ("must_refuse", [url]), ("http_url", url)):
                with self.subTest(field=field, url=url):
                    message = self.surface_error(**{"urls": [PAGE], field: value})
                    self.assertRegex(message, f"^{field} .*is not an http or https URL: ")

    def test_an_address_with_no_plain_host_is_refused_with_the_way_to_write_it(self) -> None:
        self.assertEqual(
            self.surface_error(urls=["https://caf\u00e9.example/"]),
            "urls entry has no plain host name (accents need the xn-- form, and a user name is "
            "never sent): https://caf\u00e9.example/",
        )

    def test_the_http_door_must_be_plain_http(self) -> None:
        message = self.surface_error(urls=[PAGE], http_url=PAGE)
        self.assertEqual(message, f"http_url must start with http://, the door H7 asks: {PAGE}")

    def test_skip_takes_only_header_rules(self) -> None:
        self.assertEqual(
            self.surface_error(urls=[PAGE], skip=["T2"]),
            "skip names 'T2'; only the header rules H1, H2, H3, H4, H5, H6, H7 can be skipped",
        )

    def test_a_missing_folder(self) -> None:
        self.assertIn("built_dir is not a folder", self.surface_error(built_dir="out"))


class TestDatabaseKey(ConfigCase):
    def test_a_database_url_needs_its_key(self) -> None:
        together = "postgrest_url and anon_key go together"
        self.assertEqual(self.surface_error(postgrest_url=DATABASE), together)
        self.assertEqual(self.surface_error(urls=[PAGE], anon_key="key"), together)

    def test_tables_need_a_database(self) -> None:
        self.assertIn("need a postgrest_url", self.surface_error(urls=[PAGE], tables=["t"]))

    def test_a_key_that_bypasses_row_security_is_refused(self) -> None:
        for key, reason in (
            (make_jwt("service_role"), "carries the service_role claim"),
            ("sb_" + "secret_" + "N7xQ" * 8, "is a Supabase secret key (sb_secret_)"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.surface_error(postgrest_url=DATABASE, anon_key=key),
                    f"anon_key {reason}; give the public anon or publishable key, "
                    "never a key that bypasses row security",
                )

    def test_a_key_pasted_with_a_line_break_is_refused_without_repeating_it(self) -> None:
        for key in ("publishable-key\n", "publish\u00e4ble-key"):
            with self.subTest(key=key):
                message = self.surface_error(postgrest_url=DATABASE, anon_key=key)
                self.assertIn("another character no key has", message)
                self.assertNotIn("publish", message)

    def test_a_public_key_of_any_format_is_accepted(self) -> None:
        for key in (make_jwt("anon"), "sb_publishable_" + "N7xQ" * 8, "publishable-key-123"):
            with self.subTest(key=key):
                surface = self.load_one(postgrest_url=DATABASE, anon_key=key)
                self.assertEqual(surface.anon_key, key)


class TestJwtClaims(unittest.TestCase):
    def test_reads_the_payload(self) -> None:
        claims = jwt_claims(make_jwt("anon"))
        self.assertEqual(claims and claims["role"], "anon")

    def test_anything_else_is_none(self) -> None:
        # The last three hold null, [] and 200,001 lists in one another.
        nested = f"a.{base64.urlsafe_b64encode(b'[' * 200_001).decode()}.c"
        others = ("", "a.b", "a.b.c", "x.!!!.y", "a.\u00e9.c", "a.bnVsbA.c", "a.W10.c", nested)
        for text in others:
            with self.subTest(text=text[:20]):
                self.assertIsNone(jwt_claims(text))


if __name__ == "__main__":
    unittest.main()
