"""S1 and G1.

Every planted secret is built at test time from pieces, so no file in this repository holds one and
no secret scanner is set off by the fixtures.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from helpers import make_jwt, surface

from surface_audit import Row, files
from surface_audit.files import scan_file, secret_rows, tracked_rows, tracked_secret

ANON = make_jwt("anon")
PLANTED = {
    "service-role JWT": make_jwt("service_role"),
    "Anthropic API key": "sk" + "-ant-" + "api03-" + "x" * 40,
    "Stripe live secret key": "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "AWS access key id": "AK" + "IA" + "IOSFODNN7EXAMPLE",
    "GitHub token": "gh" + "p_" + "a" * 36,
    "private key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "Supabase secret key": "sb_" + "secret_" + "N7xQ" * 8,
}
PUBLISHABLE = "sb_" + "publishable_" + "N7xQ" * 8


class FolderCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def put(self, name: str, content: str) -> str:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return str(path)

    def scan(self, **fields: Any) -> list[Row]:
        return secret_rows(surface(built_dir=str(self.root), **fields))


class TestShapes(FolderCase):
    def test_each_shape_is_found_and_named_never_quoted(self) -> None:
        for shape, secret in PLANTED.items():
            with self.subTest(shape=shape):
                self.put("assets/app.js", f'const config = {{"k": "{secret}"}};')
                [row] = self.scan()
                why = f"{shape} in assets/app.js, a file the browser can download"
                self.assertEqual((row.result, row.detail), ("fail", why))
                self.assertEqual(row.answer, f"{shape} at byte 22")
                self.assertNotIn(secret, repr(row))

    def test_the_public_anon_key_and_near_misses_pass(self) -> None:
        test_mode_key = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
        inside_a_word = f"Z{PLANTED['AWS access key id']}Z"
        lines = (ANON, test_mode_key, inside_a_word, "-----BEGIN PUBLIC KEY-----")
        self.put("app.js", "\n".join(lines))
        [row] = self.scan(anon_key=ANON)
        self.assertEqual((row.result, row.answer), ("pass", "no secret shape"))
        self.assertEqual(row.request, f"read 1 file under {self.root}")

    def test_a_supabase_publishable_key_is_not_a_secret(self) -> None:
        self.put("app.js", f'const key = "{PUBLISHABLE}";')
        for key in (None, PUBLISHABLE):
            with self.subTest(configured=key):
                self.assertEqual(self.scan(anon_key=key)[0].result, "pass")

    def test_the_configured_key_is_allow_listed_by_its_hash(self) -> None:
        stripe = PLANTED["Stripe live secret key"]
        self.put("app.js", stripe)
        self.assertEqual(self.scan()[0].result, "fail")
        self.assertEqual(self.scan(anon_key=stripe)[0].result, "pass")

    def test_an_oauth_token_of_github_is_a_github_token(self) -> None:
        self.put("app.js", "gh" + "o_" + "a" * 36)
        self.assertEqual(self.scan()[0].answer, "GitHub token at byte 0")

    def test_a_linked_folder_is_read_once_and_a_loop_ends(self) -> None:
        with tempfile.TemporaryDirectory() as shared:
            Path(shared, "app.js").write_text(PLANTED["GitHub token"], encoding="utf-8")
            Path(shared, "loop").symlink_to(self.root)
            for name in ("assets", "copy"):
                (self.root / name).symlink_to(shared)
            [row] = self.scan()
        self.assertEqual(row.request, f"read {self.root}/assets/app.js")
        self.assertEqual(row.result, "fail")

    def test_every_file_is_read_whatever_its_name(self) -> None:
        self.put("_next/static/chunks/a.js", "")
        self.put("deep/er/data.json.map", PLANTED["AWS access key id"])
        [row] = self.scan()
        why = "AWS access key id in deep/er/data.json.map, a file the browser can download"
        self.assertEqual(row.detail, why)


class TestUnreadable(FolderCase):
    """What cannot be read is an error, never a pass."""

    def assert_unread(self, name: str) -> None:
        [row] = self.scan()
        self.assertEqual((row.rule, row.result), ("S1", "error"))
        self.assertEqual(row.request, f"read {self.root / name}")
        self.assertIn("cannot read: ", row.answer)

    def test_a_file(self) -> None:
        (self.root / "app.js").symlink_to(self.root / "gone.js")
        self.assert_unread("app.js")

    def test_a_pipe_which_would_never_end(self) -> None:
        os.mkfifo(self.root / "pipe")
        self.assert_unread("pipe")

    @unittest.skipIf(os.geteuid() == 0, "root can read every folder")
    def test_a_folder(self) -> None:
        locked = self.root / "assets"
        locked.mkdir(mode=0o000)
        self.addCleanup(locked.chmod, 0o700)
        self.assert_unread("assets")


class TestChunks(FolderCase):
    def test_a_secret_across_a_chunk_edge_is_found_once(self) -> None:
        secret = PLANTED["service-role JWT"]
        overlap = len(secret) + 1  # the least that never cuts it
        with mock.patch.object(files, "CHUNK", 64), mock.patch.object(files, "OVERLAP", overlap):
            for start in range(200):
                with self.subTest(start=start):
                    path = self.put("a.js", "x" * start + secret + ";" * 600)
                    self.assertEqual(scan_file(path, set()), [(start, "service-role JWT")])

    def test_a_word_cut_by_a_chunk_edge_is_not_mistaken_for_a_key(self) -> None:
        key = PLANTED["AWS access key id"]
        with mock.patch.object(files, "CHUNK", 64), mock.patch.object(files, "OVERLAP", 40):
            for start in range(130):
                with self.subTest(start=start):
                    word = f"{'.' * start}Z{key}{'.' * 100}"
                    self.assertEqual(scan_file(self.put("a", word), set()), [])
                    found = scan_file(self.put("a", f"{'.' * start}{key}."), set())
                    self.assertEqual(found, [(start, "AWS access key id")])

    def test_a_ten_megabyte_file_with_a_key_at_the_end(self) -> None:
        bundle = ("var a=1;" * 128 + "\n") * 10240
        path = self.put("big.js", bundle + PLANTED["GitHub token"])
        self.assertGreater(len(bundle), 10 * 1024 * 1024)
        self.assertEqual(scan_file(path, set()), [(len(bundle), "GitHub token")])


class TestTrackedFiles(FolderCase):
    def git(self, folder: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True)

    def track(self, *names: str) -> list[Row]:
        self.git(self.root, "init", "-q")
        for name in names:
            self.put(name, "x")
        self.git(self.root, "add", "--", *names)
        return tracked_rows(surface(repo_dir=str(self.root)))

    def test_env_and_key_files_fail(self) -> None:
        secret = (
            ".env",
            "cert.PFX",
            "certs/server.pem",
            "config/.env.production",
            "id.key",
            "store.p12",
        )
        rows = self.track("README.md", *secret)
        self.assertEqual({row.result for row in rows}, {"fail"})
        self.assertEqual([row.answer for row in rows], [f"tracked: {name}" for name in secret])
        self.assertEqual(rows[0].detail, "an environment file is committed to git")
        self.assertEqual(rows[1].detail, "a key or certificate file is committed to git")

    def test_templates_and_untracked_files_pass(self) -> None:
        self.put(".env", "SECRET=1")  # on disk but not tracked
        [row] = self.track(".env.example", ".env.sample", "app/env.ts", "keys.md")
        self.assertEqual((row.result, row.answer), ("pass", "4 tracked files"))

    def test_a_folder_that_is_not_a_repository_is_an_error(self) -> None:
        [row] = tracked_rows(surface(repo_dir=str(self.root)))
        self.assertEqual(row.result, "error")
        self.assertIn("not a git repository", row.answer)

    def test_a_missing_git_is_an_error(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": str(self.root)}):
            [row] = tracked_rows(surface(repo_dir=str(self.root)))
        self.assertEqual(row.result, "error")
        self.assertIn("git did not run", row.answer)

    def test_a_run_inside_another_repositorys_hook_grades_the_right_repository(self) -> None:
        self.track(".env")
        with tempfile.TemporaryDirectory() as other:
            self.git(Path(other), "init", "-q")
            with mock.patch.dict(os.environ, {"GIT_DIR": f"{other}/.git"}):
                [row] = tracked_rows(surface(repo_dir=str(self.root)))
        self.assertEqual((row.result, row.answer), ("fail", "tracked: .env"))

    def test_the_name_rules(self) -> None:
        for name in (".env", ".env.local", "a/.ENV", "tls.key", "x.p12"):
            with self.subTest(name=name):
                self.assertIsNotNone(tracked_secret(name))
        for name in (".env.example", "env", "key.txt", ".envrc"):
            with self.subTest(name=name):
                self.assertIsNone(tracked_secret(name))


if __name__ == "__main__":
    unittest.main()
