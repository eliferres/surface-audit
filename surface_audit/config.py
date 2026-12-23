"""Reading and checking surfaces.json before a single request is sent."""

from __future__ import annotations

import json
import os
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from .keys import bypass_reason
from .net import web_address
from .rules import HEADER_RULES


class ConfigError(Exception):
    """The config cannot be run as written: exit 2."""


class Surface(NamedTuple):
    """One surface to audit. The README's config table documents each field."""

    name: str
    urls: list[str]
    skip: list[str]
    http_url: str | None
    postgrest_url: str | None
    anon_key: str | None
    tables: list[str]
    public_tables: list[str]
    must_refuse: list[str]
    built_dir: str | None  # resolved against the config file's folder
    repo_dir: str | None


FIELDS = Surface._fields
LIST_FIELDS = ("urls", "skip", "tables", "public_tables", "must_refuse")
TEXT_FIELDS = ("http_url", "postgrest_url", "anon_key", "built_dir", "repo_dir")
CHECK_FIELDS = ("urls", "postgrest_url", "must_refuse", "built_dir", "repo_dir")

RawSurface = dict[str, Any]


def _is_text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _check_shape(raw: RawSurface) -> None:
    unknown = sorted(set(raw) - set(FIELDS))
    if unknown:
        raise ConfigError(f"unknown field {unknown[0]!r} (known: {', '.join(FIELDS)})")
    for field in LIST_FIELDS:
        value = raw.get(field, [])
        if not isinstance(value, list) or not all(map(_is_text, value)):
            raise ConfigError(f"{field} must be a list of strings")
    for field in TEXT_FIELDS:
        if field in raw and not _is_text(raw[field]):
            raise ConfigError(f"{field} must be a non-empty string")


def _check_scope(raw: RawSurface) -> None:
    if not any(raw.get(field) for field in CHECK_FIELDS):
        raise ConfigError(f"nothing to check (give at least one of {', '.join(CHECK_FIELDS)})")
    for rule in raw.get("skip", []):
        if rule not in HEADER_RULES:
            known = ", ".join(HEADER_RULES)
            raise ConfigError(f"skip names {rule!r}; only the header rules {known} can be skipped")


def _address(what: str, url: str) -> str:
    """Return the address as it will be sent, so that a report shows the exact request."""
    try:
        return web_address(url)
    except ValueError as error:
        raise ConfigError(f"{what} {error}: {url}") from None


def _addresses(raw: RawSurface, field: str) -> list[str]:
    return [_address(f"{field} entry", url) for url in raw.get(field, [])]


def _optional_address(raw: RawSurface, field: str) -> str | None:
    return _address(field, raw[field]) if field in raw else None


def _http_door(raw: RawSurface) -> str | None:
    url = _optional_address(raw, "http_url")
    if url and urlsplit(url).scheme != "http":
        raise ConfigError(f"http_url must start with http://, the door H7 asks: {url}")
    return url


def _check_database(raw: RawSurface) -> None:
    if ("postgrest_url" in raw) != ("anon_key" in raw):
        raise ConfigError("postgrest_url and anon_key go together")
    if ("tables" in raw or "public_tables" in raw) and "postgrest_url" not in raw:
        raise ConfigError("tables and public_tables need a postgrest_url")
    key = raw.get("anon_key", "")
    if not (key.isascii() and key.isprintable()):
        raise ConfigError("anon_key holds a line break or another character no key has")
    # A key that bypasses row security would turn the audit into a reader of private data.
    reason = bypass_reason(key)
    if reason:
        raise ConfigError(
            f"anon_key {reason}; give the public anon or publishable key, "
            "never a key that bypasses row security"
        )


def _folder(raw: RawSurface, field: str, base: str) -> str | None:
    """Return a folder field resolved against the config's own folder, or None when it is unset."""
    if field not in raw:
        return None
    path = os.path.normpath(os.path.join(base, raw[field]))
    if not os.path.isdir(path):
        raise ConfigError(f"{field} is not a folder: {path}")
    return path


def _surface(raw: RawSurface, base: str) -> Surface:
    """Check one surface in full and return it; the caller adds its name to any error."""
    for check in (_check_shape, _check_scope, _check_database):
        check(raw)
    return Surface(
        name=raw["name"],
        urls=_addresses(raw, "urls"),
        skip=raw.get("skip", []),
        http_url=_http_door(raw),
        postgrest_url=_optional_address(raw, "postgrest_url"),
        anon_key=raw.get("anon_key"),
        tables=raw.get("tables", []),
        public_tables=raw.get("public_tables", []),
        must_refuse=_addresses(raw, "must_refuse"),
        built_dir=_folder(raw, "built_dir", base),
        repo_dir=_folder(raw, "repo_dir", base),
    )


def _named_surface(raw: object, index: int, base: str) -> Surface:
    if not isinstance(raw, dict):
        raise ConfigError(f"surface {index} is not an object")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"surface {index} has no name")
    try:
        return _surface(raw, base)
    except ConfigError as error:
        raise ConfigError(f"surface {name!r}: {error}") from None


def _raw_surfaces(path: str) -> list[object]:
    """Read the file and return its list of surfaces, not yet checked."""
    try:
        with open(path, "rb") as file:
            text = file.read()
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error.strerror or error}") from None
    if not text.strip():
        raise ConfigError(f"{path} is empty")
    try:
        data = json.loads(text)
    except ValueError as error:  # an unknown encoding included
        raise ConfigError(f"{path} is not valid JSON: {error}") from None
    if not isinstance(data, dict) or set(data) != {"surfaces"}:
        raise ConfigError(f'{path} must be an object with one field, "surfaces"')
    surfaces = data["surfaces"]
    if not isinstance(surfaces, list) or not surfaces:
        raise ConfigError(f"{path} lists no surfaces")
    return surfaces


def load(path: str) -> list[Surface]:
    """Return every surface in the config, checked in full; any problem raises ConfigError."""
    base = os.path.dirname(path)
    surfaces = [_named_surface(raw, n, base) for n, raw in enumerate(_raw_surfaces(path), 1)]
    names = [surface.name for surface in surfaces]
    repeated = next((name for name in names if names.count(name) > 1), None)
    if repeated is not None:
        raise ConfigError(f"surface name {repeated!r} is used twice")
    return surfaces
