"""The run command end to end: exit codes, the dated report, --json, and one-line errors."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from fakeserver import FakeServer, Handler, Route, closed_url, reply, slow
from helpers import ROOT, make_jwt, run_tool, surface

import surface_audit
from surface_audit import Row
from surface_audit.report import render_markdown, write_report

REPORT_NAME = re.compile(r"\d{4}-\d{2}-\d{2}-\d{4}-[0-9a-f]{6}\.md")
GOOD = {
    "Strict-Transport-Security": "max-age=63072000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}
DOOR: Route = (301, {"Location": "https://a.example.com/"}, b"")


class RunCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def config(self, *surfaces: dict[str, Any]) -> str:
        text = json.dumps({"surfaces": surfaces})
        (self.folder / "surfaces.json").write_text(text, encoding="utf-8")
        return "surfaces.json"

    def audit(self, *surfaces: dict[str, Any]) -> subprocess.CompletedProcess[str]:
        return run_tool(self.folder, "run", self.config(*surfaces))

    def audit_page(
        self, headers: dict[str, str], *options: str
    ) -> subprocess.CompletedProcess[str]:
        """Audit one page that answers with these headers behind a door that redirects to https."""
        with FakeServer({"/": (200, headers, b""), "/http": DOOR}) as server:
            self.url = server.url()
            page = {"name": "a", "urls": [self.url], "http_url": server.url("/http")}
            return run_tool(self.folder, "run", self.config(page), *options)

    def reports(self) -> list[Path]:
        return sorted((self.folder / "reports").glob("*"))

    def report_text(self) -> str:
        [report] = self.reports()
        return report.read_text(encoding="utf-8")


class TestExitCodes(RunCase):
    def test_a_clean_surface_exits_0_and_prints_only_the_verdict(self) -> None:
        done = self.audit_page(GOOD)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        [report] = self.reports()
        self.assertRegex(report.name, REPORT_NAME)
        summary = "PASS: 0 failing, 0 warning, 7 passing, 0 errors"
        self.assertEqual(done.stdout, f"{summary}; report reports/{report.name}\n")

    def test_a_failure_exits_1_with_one_line_per_finding(self) -> None:
        missing = ("Content-Security-Policy", "Referrer-Policy")
        done = self.audit_page({name: v for name, v in GOOD.items() if name not in missing})
        self.assertEqual(done.returncode, 1, done.stderr)
        *findings, summary = done.stdout.splitlines()
        referrer = "the browser default decides how much of the URL other sites see"
        self.assertEqual(
            findings,
            [
                f"fail  H2  a  no Content-Security-Policy header (GET {self.url})",
                f"fail  H3  a  any site can frame the page (clickjacking) (GET {self.url})",
                f"warn  H5  a  {referrer} (GET {self.url})",
            ],
        )
        self.assertTrue(summary.startswith("FAIL: 2 failing, 1 warning, 4 passing"))

    def test_warnings_alone_exit_0(self) -> None:
        done = self.audit_page({**GOOD, "Strict-Transport-Security": "max-age=15552000"})
        self.assertEqual(done.returncode, 0)
        self.assertTrue(done.stdout.startswith("warn  H1  a  max-age 15552000 is below 31536000"))

    def test_an_unreachable_surface_exits_2_and_the_row_says_so(self) -> None:
        url = closed_url()
        done = self.audit({"name": "down", "urls": [url], "http_url": url})
        self.assertEqual(done.returncode, 2)
        refused = "unreachable (connection refused)"
        self.assertIn(f"error H1  down  {refused} (GET {url})", done.stdout)
        self.assertIn("ERROR: 0 failing, 0 warning, 0 passing, 7 errors", done.stdout)
        self.assertIn(f"| down | H1 | error | GET {url} | {refused} |", self.report_text())

    def test_unreachable_outranks_a_failure(self) -> None:
        with FakeServer({"/": (200, {}, b"")}) as server:
            done = self.audit(
                {"name": "a", "urls": [server.url()], "http_url": server.url()},
                {"name": "b", "must_refuse": [closed_url("/api")]},
            )
        self.assertEqual(done.returncode, 2)


class TestErrors(RunCase):
    def assert_one_line(self, done: subprocess.CompletedProcess[str], message: str) -> None:
        self.assertEqual((done.returncode, done.stdout), (2, ""))
        self.assertIn(message, done.stderr)
        self.assertEqual(len(done.stderr.splitlines()), 1, done.stderr)

    def test_a_config_error_is_one_line_and_leaves_no_report(self) -> None:
        for text, message in (
            ("", "surface-audit: surfaces.json is empty"),
            ("{", "surface-audit: surfaces.json is not valid JSON: "),
            ('{"surfaces": []}', "surface-audit: surfaces.json lists no surfaces"),
        ):
            with self.subTest(text=text):
                (self.folder / "surfaces.json").write_text(text, encoding="utf-8")
                self.assert_one_line(run_tool(self.folder, "run", "surfaces.json"), message)
        self.assertEqual(self.reports(), [])

    def test_a_key_that_bypasses_row_security_stops_the_run_before_any_request(self) -> None:
        for key, reason in (
            (make_jwt("service_role"), "anon_key carries the service_role claim"),
            ("sb_" + "secret_" + "N7xQ" * 8, "anon_key is a Supabase secret key (sb_secret_)"),
        ):
            with self.subTest(reason=reason), FakeServer({}) as server:
                database = {"postgrest_url": server.url(""), "anon_key": key}
                done = self.audit({"name": "a", "urls": [server.url()], **database})
                self.assert_one_line(done, reason)
                self.assertEqual(server.requests, [])

    def test_a_problem_in_the_config_is_one_line_whatever_it_quotes(self) -> None:
        done = self.audit({"name": "a", "urls": ["https://a.example.com/api\n/orders"]})
        self.assert_one_line(done, r"does not print: https://a.example.com/api\n/orders")

    def test_bad_usage_is_one_line_and_exit_2(self) -> None:
        for args in ((), ("run",), ("scan", "x.json"), ("run", "x.json", "--bogus")):
            with self.subTest(args=args):
                self.assert_one_line(run_tool(self.folder, *args), "(see --help)")

    def test_an_unwritable_report_folder_is_one_line_and_exit_2(self) -> None:
        (self.folder / "blocked").write_text("a file, not a folder", encoding="utf-8")
        done = self.audit_page(GOOD, "--out", "blocked")
        self.assert_one_line(done, "surface-audit: cannot write the report in blocked: ")

    def test_an_unexpected_error_is_one_line_and_exit_2(self) -> None:
        config = self.config({"name": "a", "urls": ["https://a.example.com/"]})
        stderr = io.StringIO()
        with (
            mock.patch("surface_audit.cli.audit", side_effect=RuntimeError("something broke")),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as stop,
        ):
            surface_audit.main(["run", str(self.folder / config)])
        self.assertEqual(stop.exception.code, 2)
        self.assertEqual(
            stderr.getvalue(), "surface-audit: internal error: RuntimeError: something broke\n"
        )

    def test_a_result_that_nobody_reads_any_more_is_one_line_and_exit_2(self) -> None:
        self.config({"name": "a", "repo_dir": "."})
        reading, writing = os.pipe()
        os.close(reading)
        with open(writing, "wb") as closed:
            done = run_tool(self.folder, "run", "surfaces.json", stdout=closed.fileno())
        self.assertEqual(done.returncode, 2)
        self.assertEqual(done.stderr, "surface-audit: cannot write the result: Broken pipe\n")
        self.assertEqual(len(self.reports()), 1)

    def test_a_closed_output_still_leaves_the_report_and_the_exit_code(self) -> None:
        self.config({"name": "a", "built_dir": "."})
        done = subprocess.run(
            ["sh", "-c", '"$0" -m surface_audit run surfaces.json >&-', sys.executable],
            cwd=self.folder,
            env={**os.environ, "PYTHONPATH": str(ROOT)},
            capture_output=True,
            check=False,
        )
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        self.assertEqual(len(self.reports()), 1)

    def test_version(self) -> None:
        done = run_tool(self.folder, "--version")
        self.assertEqual((done.returncode, done.stdout), (0, "surface-audit 0.1.0\n"))


class TestInterrupt(RunCase):
    def test_ctrl_c_ends_a_slow_run_at_once_in_one_line(self) -> None:
        pages = {f"/{number}": slow(10) for number in range(8)}
        with FakeServer(pages) as server:
            self.config({"name": "a", "urls": [server.url(path) for path in pages]})
            # A child inherits an ignored Ctrl-C, as when this suite itself runs in the background.
            kept = signal.signal(signal.SIGINT, signal.SIG_DFL)
            run = subprocess.Popen(
                [sys.executable, "-m", "surface_audit", "run", "surfaces.json"],
                cwd=self.folder,
                env={**os.environ, "PYTHONPATH": str(ROOT)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            signal.signal(signal.SIGINT, kept)
            end = time.monotonic() + 10
            while len(server.requests) < 4 and time.monotonic() < end:
                time.sleep(0.02)
            interrupted = time.monotonic()
            run.send_signal(signal.SIGINT)
            out, err = run.communicate(timeout=30)
        self.assertLess(time.monotonic() - interrupted, 3.0)
        self.assertEqual((run.returncode, out, err), (130, "", "surface-audit: interrupted\n"))
        self.assertEqual(self.reports(), [])


class TestReport(RunCase):
    def test_every_rule_is_a_row_with_its_request_and_answer(self) -> None:
        self.audit_page(GOOD)
        text = self.report_text()
        self.assertIn("| Surface | Rule | Result | Request | Answer | Why |", text)
        hsts = "200 strict-transport-security: max-age=63072000 | max-age 63072000"
        self.assertIn(f"| a | H1 | pass | GET {self.url} | {hsts} |", text)
        door = "301 location: https://a.example.com/"
        self.assertIn(f"| a | H7 | pass | HEAD {self.url}http | {door} |", text)
        self.assertEqual(len(re.findall(r"^\| a \| H\d \|", text, re.MULTILINE)), 7)

    def test_a_second_run_writes_a_new_file(self) -> None:
        self.audit_page(GOOD)
        self.audit_page(GOOD)
        self.assertEqual(len(self.reports()), 2)

    def test_a_name_already_taken_is_never_overwritten(self) -> None:
        folder = str(self.folder)
        with (
            mock.patch("secrets.token_hex", side_effect=["aaaaaa", "aaaaaa", "bbbbbb"]),
            mock.patch("time.strftime", return_value="2026-01-02-0304"),
        ):
            first = write_report(folder, "one")
            second = write_report(folder, "two")
        self.assertTrue(first.endswith("2026-01-02-0304-aaaaaa.md"))
        self.assertTrue(second.endswith("2026-01-02-0304-bbbbbb.md"))
        self.assertEqual(Path(first).read_text(encoding="utf-8"), "one")

    def test_out_chooses_the_folder(self) -> None:
        done = self.audit_page(GOOD, "--out", "audits/site")
        [report] = (self.folder / "audits" / "site").iterdir()
        self.assertIn(f"report audits/site/{report.name}", done.stdout)

    def test_json_carries_every_row_and_the_report_path(self) -> None:
        data = json.loads(self.audit_page(GOOD, "--json").stdout)
        self.assertEqual((data["verdict"], data["version"]), ("PASS", "0.1.0"))
        self.assertEqual(data["counts"], {"fail": 0, "error": 0, "warn": 0, "pass": 7})
        self.assertEqual(
            [list(row) for row in data["rows"]],
            [["surface", "rule", "result", "request", "answer", "detail"]] * 7,
        )
        self.assertTrue((self.folder / data["report"]).is_file())

    def test_a_header_value_can_neither_break_the_table_nor_steer_the_terminal(self) -> None:
        done = self.audit_page(
            {
                **GOOD,
                "Referrer-Policy": "a|b",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors */\x1b[2J",
            }
        )
        text = self.report_text()
        self.assertIn("referrer-policy: a\\|b", text)
        self.assertIn(r"frame-ancestors */\x1b[2j", text)
        self.assertIn(r"frame-ancestors */\x1b[2j lets any site frame the page", done.stdout)
        self.assertNotIn("\x1b", text + done.stdout)

    def test_a_header_value_is_shown_as_it_is_and_not_as_markdown(self) -> None:
        for sent, shown in (
            ("camera=*, a_b_c=(self) | x=1&y=2", r"camera=*, a_b_c=(self) \| x=1&y=2"),
            ("https://a.example/<img src=x>", "` https://a.example/<img src=x> `"),
            ("![x](https://a.example/)", "` ![x](https://a.example/) `"),
            (
                "https://a.example/* https://b.example/*",
                "` https://a.example/* https://b.example/* `",
            ),
            ("static/__tests__/a.js", "` static/__tests__/a.js `"),
            ("~a~", "` ~a~ `"),
            ("&lt;b&#62;", "` &lt;b&#62; `"),
            ("&#60;", "` &#60; `"),
            ("$a$", "` $a$ `"),
            (":zap:", "` :zap: `"),
            ("by @a, a@b", "` by @a, a@b `"),
            ("a/b#1", "` a/b#1 `"),
            ("a@b, a # b, $a, 1:2", "a@b, a # b, $a, 1:2"),
            (r"a|b\|c", r"` a\|b\\|c `"),
            ("`a` ``b``", "``` `a` ``b`` ```"),
            ("`" * 79, " ".join(["`" * 80, "`" * 79, "`" * 80])),
            ("`" * 80 + "[a](b)", "` " + r"\x60" * 80 + "[a](b) `"),  # 81 would open no code span
        ):
            row = Row("a", "H6", "pass", "GET /", sent, "present")
            with self.subTest(sent=sent):
                self.assertIn(f"| GET / | {shown} | present |", render_markdown([row], "x", "now"))

    def test_the_name_of_the_config_cannot_end_its_line(self) -> None:
        self.assertIn("- Config: a\\nb\n", render_markdown([], "a\nb", "now"))

    def test_a_name_the_terminal_cannot_show_is_escaped_there_only(self) -> None:
        name = "\u05d0\u05ea\u05e8"
        self.config({"name": name, "repo_dir": "."})
        done = run_tool(self.folder, "run", "surfaces.json", PYTHONIOENCODING="ascii")
        self.assertEqual((done.returncode, done.stderr), (2, ""))
        self.assertTrue(done.stdout.startswith(r"error G1  \u05d0\u05ea\u05e8  "), done.stdout)
        self.assertIn(f"| {name} | G1 | error |", self.report_text())


class TestAudit(unittest.TestCase):
    def test_a_surface_with_nothing_configured_has_no_rows(self) -> None:
        self.assertEqual(surface_audit.audit(surface()), [])

    def test_pages_are_asked_side_by_side_and_reported_in_order(self) -> None:
        both_waiting = threading.Barrier(2, timeout=10)  # breaks if requests come one at a time

        def page(handler: Handler) -> None:
            both_waiting.wait()
            reply(handler, 200, GOOD, b"")

        with FakeServer({"/1": page, "/2": page, "/http": DOOR}) as server:
            urls = [server.url("/1"), server.url("/2")]
            rows = surface_audit.audit(surface(urls=urls, http_url=server.url("/http")))
        self.assertEqual({row.result for row in rows}, {"pass"})
        self.assertEqual([row.request for row in rows[:12:6]], [f"GET {url}" for url in urls])
        self.assertEqual(
            [row.rule for row in rows[5:]], ["H6", "H1", "H2", "H3", "H4", "H5", "H6", "H7"]
        )


if __name__ == "__main__":
    unittest.main()
