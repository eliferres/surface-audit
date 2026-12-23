"""The dated report file, the console lines and the JSON."""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from collections import Counter

from .rules import ERROR, FAIL, PASS, SKIP, WARN, Row
from .version import __version__

EXIT_CODES = {"PASS": 0, "FAIL": 1, "ERROR": 2}

# What GitHub's Markdown shows as something else: an escape, code, a tag, a link, a character, a
# style, a formula, an emoji, or a mention of a person or an issue.
_MARKUP = re.compile(r"[\\`<\[]|&#?\w+;|\*.*\*|~.*~|\b_|\$.*\$|:[\w+-]+:|\B@\w|#\d", re.ASCII)


def counts(rows: list[Row]) -> dict[str, int]:
    """Count the rows by result, skipped ones aside."""
    results = Counter(row.result for row in rows)
    return {result: results[result] for result in (FAIL, ERROR, WARN, PASS)}


def verdict(rows: list[Row]) -> str:
    """ERROR when any row had no answer (never a pass), else FAIL on any failure, else PASS."""
    results = {row.result for row in rows}
    return "ERROR" if ERROR in results else "FAIL" if FAIL in results else "PASS"


def exit_code(rows: list[Row]) -> int:
    """Return the exit status the verdict stands for."""
    return EXIT_CODES[verdict(rows)]


def summary(rows: list[Row]) -> str:
    """Return the verdict and the counts in one line."""
    count = counts(rows)
    return (
        f"{verdict(rows)}: {count[FAIL]} failing, {count[WARN]} warning, "
        f"{count[PASS]} passing, {count[ERROR]} errors"
    )


def printable(text: str) -> str:
    """Escape control characters: a header value must not steer a terminal or end a row."""
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in text)


def _cell(text: str) -> str:
    """Show text as it was sent, in a code span when Markdown would show something else."""
    # GitHub reads more than 80 backticks in a row as text, so a value must not need them.
    text = re.sub("`{80,}", lambda run: r"\x60" * len(run[0]), printable(text))
    escaped = text.replace("|", r"\|")  # a pipe would end the cell, even in a code span
    if not _MARKUP.search(text):
        return escaped or " "
    fence = "`" * (1 + max(map(len, re.findall("`+", text)), default=0))
    return f"{fence} {escaped} {fence}"


def render_markdown(rows: list[Row], config: str, started: str) -> str:
    """Render the report file: every row, passes included."""
    lines = [
        "# surface-audit report",
        "",
        f"- Run: {started}",
        f"- Tool: surface-audit {__version__}",
        f"- Config: {printable(config)}",
        f"- {summary(rows)}",
        "",
        "Each row can be re-run by hand. The request column is the exact method and URL sent, with "
        "no cookie and no session; database requests carry only the public key from the config, in "
        "the `apikey` header and, when the key is a JWT, as a bearer token. No row content from "
        "any table is recorded.",
        "",
        "| Surface | Rule | Result | Request | Answer | Why |",
        "|---|---|---|---|---|---|",
        *(f"| {' | '.join(map(_cell, row))} |" for row in rows),
    ]
    return "\n".join(lines) + "\n"


def _finding(row: Row) -> str:
    why = row.answer if row.result == ERROR else row.detail
    return printable(f"{row.result:<5} {row.rule}  {row.surface}  {why} ({row.request})")


def render_text(rows: list[Row], report_path: str) -> str:
    """One line per row that is not a pass, then the verdict and where the full report is."""
    findings = [_finding(row) for row in rows if row.result not in (PASS, SKIP)]
    return "\n".join([*findings, f"{summary(rows)}; report {report_path}"])


def render_json(rows: list[Row], report_path: str) -> str:
    """Render every row, with the verdict, the counts and the report's path."""
    report = {
        "version": __version__,
        "verdict": verdict(rows),
        "counts": counts(rows),
        "report": report_path,
        "rows": [row._asdict() for row in rows],
    }
    return json.dumps(report, indent=2)


def write_report(directory: str, text: str) -> str:
    """Write <directory>/<date>-<HHMM>-<6 hex>.md, never over another file; return its path."""
    os.makedirs(directory, exist_ok=True)
    minute = time.strftime("%Y-%m-%d-%H%M")
    while True:
        path = os.path.join(directory, f"{minute}-{secrets.token_hex(3)}.md")
        try:
            with open(path, "x", encoding="utf-8") as file:  # "x": fail rather than overwrite
                file.write(text)
        except FileExistsError:
            continue
        return path
