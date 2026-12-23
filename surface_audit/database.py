"""The database rules (T1, T2): every table read through the public REST door with the public key.

PostgREST (and Supabase, which runs it) serves an OpenAPI description of the tables at its root and
answers GET /<table> with the rows the caller may see. Asking with the public anon key and no user
session is exactly what a stranger with the site's JavaScript can do, so any row that comes back is
a row the whole internet can read.
"""

from __future__ import annotations

import json
from functools import partial
from http.client import IncompleteRead
from typing import NamedTuple
from urllib.parse import quote

from .config import Surface
from .keys import jwt_claims
from .net import HOLDS_DATA, MAX_BODY, Answer, Unreachable, fetch, in_parallel
from .rules import FAIL, PASS, WARN, Row, Verdict, counted, unreachable


def key_headers(anon_key: str) -> dict[str, str]:
    """Supabase reads the key from apikey; plain PostgREST reads a JWT from the bearer header."""
    headers = {"apikey": anon_key, "Accept": "application/json"}
    if jwt_claims(anon_key) is not None:
        headers["Authorization"] = f"Bearer {anon_key}"
    return headers


class RestDoor(NamedTuple):
    """A database's public REST address, and the key the site's JavaScript carries for it."""

    root: str
    key: str

    def request(self, path: str = "") -> str:
        """Show the request as the report does."""
        return f"GET {self.root}{path} (public key, no session)"

    def get(self, path: str = "") -> Answer:
        """Ask with no session. A redirect is not followed, so the key never leaves this address."""
        headers = key_headers(self.key)
        return fetch("GET", self.root + path, headers, follow=False, read_body=True)


def _json(body: bytes) -> object:
    """Return the body as JSON, or None when it is not JSON that can be read."""
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def _described_tables(answer: Answer) -> list[str] | None:
    """Return the tables and views the OpenAPI description lists, or None when there is none."""
    description = _json(answer.body) if answer.status == 200 else None
    paths = description.get("paths") if isinstance(description, dict) else None
    if not isinstance(paths, dict):
        return None
    return [path.strip("/") for path in paths if path.strip("/") and not path.startswith("/rpc/")]


def _grade_list(answer: Answer, described: list[str] | None, configured: list[str]) -> Verdict:
    """T1: a table nobody listed is a table nobody checked."""
    if described is not None:
        tables = counted(len(described), "table")
        line = f"{answer.status}, OpenAPI description"
        return Verdict(PASS, line, f"the service lists {tables}")
    line = f"{answer.status}, no OpenAPI description"
    if configured:
        tables = counted(len(configured), "table")
        why = f"no table list from the service; checked the {tables} in the config"
        return Verdict(WARN, line, why)
    why = "no table list from the service and no tables in the config, so no table was checked"
    return Verdict(FAIL, line, why)


def _row_count(body: bytes) -> int | None:
    """Count the rows in a JSON list, or return None for any other body."""
    if len(body) == MAX_BODY and body.startswith(b"["):
        return 1  # the one row asked for, too long to be read whole
    rows = _json(body)
    return len(rows) if isinstance(rows, list) else None


def _grade_table(table: str, answer: Answer, *, public: bool) -> Verdict:
    """T2: rows for a stranger are a failure, unless the config says the table is public."""
    status = answer.status
    if status in (401, 403):
        return Verdict(PASS, str(status), f"{table}: closed to anonymous reads")
    rows = _row_count(answer.body) if status in HOLDS_DATA else None
    if rows is None:
        why = f"{table}: answered {status}, neither rows nor a refusal"
        return Verdict(WARN, str(status), why)
    line = f"{status}, {counted(rows, 'row')}"
    if not rows:
        return Verdict(PASS, line, f"{table}: closed to anonymous reads (no row came back)")
    if public:
        return Verdict(PASS, line, f"{table}: open to anonymous reads, listed in public_tables")
    return Verdict(FAIL, line, f"{table}: open to anonymous reads")


def _table_row(surface: Surface, door: RestDoor, table: str) -> Row:
    name = quote(table, safe="", errors="surrogatepass")  # JSON can spell half a character
    path = f"{name}?select=*&limit=1"
    try:
        answer = door.get(path)
        verdict = _grade_table(table, answer, public=table in surface.public_tables)
    except Unreachable as error:
        verdict = unreachable(error)
    return verdict.row(surface.name, "T2", door.request(path))


def database_rows(surface: Surface) -> list[Row]:
    """T1 for the table list, then T2 for each table. No row content is ever kept."""
    if surface.postgrest_url is None or surface.anon_key is None:
        return []
    door = RestDoor(surface.postgrest_url.rstrip("/") + "/rest/v1/", surface.anon_key)
    described = None
    try:
        answer = door.get()
    except Unreachable as error:
        listing = unreachable(error)
        if not isinstance(error.__cause__, IncompleteRead):  # nobody is there to ask for a table
            return [listing.row(surface.name, "T1", door.request())]
    else:
        described = _described_tables(answer)
        listing = _grade_list(answer, described, surface.tables)
    tables = sorted({*(described or []), *surface.tables})
    return [
        listing.row(surface.name, "T1", door.request()),
        *in_parallel(partial(_table_row, surface, door), tables),
    ]
