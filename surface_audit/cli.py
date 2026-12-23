"""The command line: read the config, run every rule on every surface, write the report, exit."""

from __future__ import annotations

import argparse
import os
import signal
import sys
import time
from collections.abc import Sequence
from functools import partial
from itertools import chain
from typing import NoReturn

from .config import ConfigError, Surface, load
from .database import database_rows
from .files import secret_rows, tracked_rows
from .net import in_parallel
from .report import (
    exit_code,
    printable,
    render_json,
    render_markdown,
    render_text,
    write_report,
)
from .rules import Row
from .version import __version__
from .web import http_urls, page_rows, redirect_row, refusal_row


class OutputError(Exception):
    """The report or the result could not be written: exit 2."""


def audit(surface: Surface) -> list[Row]:
    """Run every rule that the surface's config gives something to check, in rule order."""
    return [
        *chain.from_iterable(in_parallel(partial(page_rows, surface), surface.urls)),
        *in_parallel(partial(redirect_row, surface), http_urls(surface)),
        *database_rows(surface),
        *in_parallel(partial(refusal_row, surface), surface.must_refuse),
        *secret_rows(surface),
        *tracked_rows(surface),
    ]


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        """Report bad usage in one line on stderr and exit 2."""
        self.exit(2, f"{self.prog}: {message} (see --help)\n")


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """Read the command line; None means the arguments of this process."""
    description = "Read-only security checks of the public surfaces you run."
    parser = _Parser(prog="surface-audit", description=description)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(
        dest="command", metavar="run", required=True, parser_class=_Parser
    )
    run = commands.add_parser(
        "run", help="audit every surface in a config file and write a dated report"
    )
    run.add_argument("config", help="the surfaces.json file")
    run.add_argument(
        "--json", action="store_true", help="print every row as JSON instead of the summary lines"
    )
    run.add_argument(
        "--out",
        default="reports",
        metavar="DIR",
        help="folder for the dated report (default: reports, in the current directory)",
    )
    return parser.parse_args(argv)


def _run(config: str, out: str) -> tuple[list[Row], str]:
    """Audit every surface in the config and return the rows and the path of the report."""
    surfaces = load(config)  # every config problem, a service-role key included, stops here
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    rows = [row for surface in surfaces for row in audit(surface)]
    try:
        return rows, write_report(out, render_markdown(rows, config, started))
    except OSError as error:
        reason = error.strerror or error
        raise OutputError(f"cannot write the report in {out}: {reason}") from error


def _show(text: str) -> None:
    """Print the result, with what the terminal's encoding lacks shown as escapes."""
    if sys.stdout is None:  # closed from the start, as >&- does
        return
    encoding = sys.stdout.encoding or "utf-8"
    try:
        print(text.encode(encoding, "backslashreplace").decode(encoding), flush=True)
    except OSError as error:
        # The rest goes nowhere, for what Python still holds would fail again when it exits.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        raise OutputError(f"cannot write the result: {error.strerror}") from error


def _stop(message: str, code: int = 2) -> NoReturn:
    print(f"surface-audit: {printable(message)}", file=sys.stderr)
    sys.exit(code)


def main(argv: Sequence[str] | None = None) -> NoReturn:
    """Run the command line, then exit 0 (clean), 1 (findings), 2 (no verdict) or 130 (Ctrl-C)."""
    args = parse_args(argv)
    try:
        rows, path = _run(args.config, args.out)
        _show(render_json(rows, path) if args.json else render_text(rows, path))
    except (ConfigError, OutputError) as error:
        _stop(str(error))
    except KeyboardInterrupt:
        _stop("interrupted", 128 + signal.SIGINT)
    except Exception as error:  # a bug must still end in one line and exit 2, never a traceback
        _stop(f"internal error: {type(error).__name__}: {error}")
    sys.exit(exit_code(rows))
