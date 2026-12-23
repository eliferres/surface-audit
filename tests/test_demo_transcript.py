"""demo/transcript.json is replayed for real, and demo/terminal.svg is checked against it.

So the README picture cannot drift from what the tool prints. Each recorded command runs with bash
inside a fresh copy of the checkout; its combined stdout and stderr and its exit status must equal
the record, apart from the report's file name, which carries the minute and a random suffix by
design. UPDATE_DEMO_TRANSCRIPT=1 rewrites the transcript from that real run, which is the only way
it is ever regenerated.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TypedDict

from helpers import ROOT

TRANSCRIPT = ROOT / "demo" / "transcript.json"
PICTURE = ROOT / "demo" / "terminal.svg"
PLACEHOLDER = "/path/to/checkout"
NOT_COPIED = (".git", "__pycache__", "*.egg-info", "build", "dist", ".venv", "reports")
SVG = "{http://www.w3.org/2000/svg}"
REPORT_NAME = re.compile(r"reports/\d{4}-\d{2}-\d{2}-\d{4}-[0-9a-f]{6}\.md")


class Entry(TypedDict):
    """One recorded command, what it printed and its exit status."""

    cmd: str
    out: str
    status: int


def same_run(out: str) -> str:
    """The output with the report's file name, different on every run, made constant."""
    return REPORT_NAME.sub("reports/<report>.md", out)


def run_in(checkout: Path, command: str) -> Entry:
    done = subprocess.run(
        ["bash", "-c", command],
        cwd=checkout,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    out = done.stdout
    for shown in (str(checkout.resolve()), str(checkout)):  # macOS: /var is /private/var
        out = out.replace(shown, PLACEHOLDER)
    return {"cmd": command, "out": out.rstrip("\n"), "status": done.returncode}


def replay(entries: list[Entry]) -> list[Entry]:
    """Run every command in a throwaway copy and return what it really did."""
    with tempfile.TemporaryDirectory() as folder:
        checkout = Path(folder) / "surface-audit"
        shutil.copytree(ROOT, checkout, ignore=shutil.ignore_patterns(*NOT_COPIED))
        return [run_in(checkout, entry["cmd"]) for entry in entries]


def picture_rows() -> list[tuple[str, str]]:
    """Every terminal row in the picture, title bar aside, as (kind, text).

    A command row is a prompt tspan followed by the command; a wrapped command continues on a row
    of class "cmd", indented four spaces.
    """
    rows = []
    for text in ET.parse(PICTURE).getroot().iter(f"{SVG}text"):
        if text.get("font-size"):
            continue
        spans = list(text.iter(f"{SVG}tspan"))
        if spans:
            rows.append(("cmd", spans[-1].text or ""))
        elif text.get("class") == "cmd":
            rows.append(("cmd", (text.text or "")[4:]))
        else:
            rows.append(("out", text.text or ""))
    return rows


def command_chunks(command: str) -> list[str]:
    """Every tail of a command: a row of a wrapped command starts one of them."""
    words = command.split(" ")
    return [" ".join(words[start:]) for start in range(len(words))]


class TestDemoTranscript(unittest.TestCase):
    recorded: list[Entry]
    replayed: list[Entry]

    @classmethod
    def setUpClass(cls) -> None:
        cls.recorded = json.loads(TRANSCRIPT.read_text(encoding="utf-8"))
        cls.replayed = replay(cls.recorded)
        if os.environ.get("UPDATE_DEMO_TRANSCRIPT") == "1":
            TRANSCRIPT.write_text(json.dumps(cls.replayed, indent=2) + "\n", encoding="utf-8")
            cls.recorded = cls.replayed

    def test_each_command_prints_exactly_what_was_recorded(self) -> None:
        self.assertEqual(len(self.replayed), len(self.recorded))
        for want, got in zip(self.recorded, self.replayed):
            with self.subTest(command=want["cmd"]):
                self.assertEqual(same_run(got["out"]), same_run(want["out"]))
                self.assertEqual(got["status"], want["status"])

    def test_the_transcript_holds_no_machine_path(self) -> None:
        text = TRANSCRIPT.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"/(Users|home|tmp)/|/var/folders|/private/var")

    def test_every_picture_row_comes_from_the_transcript(self) -> None:
        """Each row, one trailing ellipsis aside, starts a printed line or a piece of a command."""
        sources = {
            "out": [line for entry in self.recorded for line in entry["out"].splitlines()],
            "cmd": [chunk for entry in self.recorded for chunk in command_chunks(entry["cmd"])],
        }
        rows = picture_rows()
        self.assertTrue(rows, "the picture has no rows")
        for kind, row in rows:
            shown = re.sub(r"(…| \\)$", "", row)
            with self.subTest(row=row):
                found = any(line.startswith(shown) for line in sources[kind])
                self.assertTrue(found, f"{kind} row not in the transcript")


if __name__ == "__main__":
    unittest.main()
