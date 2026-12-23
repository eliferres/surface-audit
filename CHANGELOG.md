# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Pages, tables and data routes are asked up to four at a time. The rows keep their order.
- Type hints ship with the package (`py.typed`).

### Changed

- H2 warns about a policy that does not limit scripts: one with no `script-src` or `default-src`, or one that allows scripts from any site (`*`, `https:`, `http:` or `data:`). Such a policy used to pass.
- `http_url` must start with `http://`. An `https://` address there tested the wrong door and could pass H7.
- The scan for secrets is over ten times faster on large files.

### Fixed

- Headers are graded as a browser reads them. Several policies are read together, the first of several `Strict-Transport-Security` headers decides, and a repeated `X-Frame-Options` or `nosniff` no longer fails.
- A folder under `built_dir` that cannot be opened is an error. Before, it was skipped and the scan passed.
- G1 reads the repository in `repo_dir` even when the tool runs inside another repository's git hook.
- A key-like string inside a longer word is no longer reported when the word falls on a chunk edge.
- A URL or a redirect holding a space or a non-ASCII character is escaped and requested, and a host name that cannot exist is an error row. Before, each of these stopped the run.
- A malformed URL, a key pasted with a line break and a config that is not UTF-8 are reported as configuration errors.
- The 15-second limit covers the name lookup and every address of a host.
- A connection the server drops before it answers is retried once, however it was dropped.
- Control characters in a header are escaped in the console and the report.
- A redirect to an address that is not http or https (for example `file:` or `ftp:`) is now refused and reported as unreachable. Before, a server under audit could redirect the tool to a local file, and the tool read it.

## [0.1.0] - 2026-10-12

### Added

- `surface-audit run surfaces.json`, which checks every surface in a config file and writes a dated report to `reports/`, one row per rule with the exact request and the answer that decided it.
- Header rules H1 to H6, graded pass, warn or fail: HSTS max-age, a Content-Security-Policy (with `'unsafe-inline'` or `'unsafe-eval'` for scripts as a warning), framing protection, nosniff, a referrer policy and a permissions policy.
- H7: a plain http request to each host must be redirected to https.
- T1 and T2: the tables of a PostgREST or Supabase database, listed from its OpenAPI description or the config, each asked for one row with the public key and no session; a table that answers rows fails unless the config lists it in `public_tables`.
- R1: each URL under `must_refuse` must answer 401 or 403 to a request with no session.
- S1: every file in the built site folder is scanned for a service-role token, a Supabase secret key, provider keys and private keys; the report names the file and the shape, never the value.
- G1: git must track no `.env` file (templates aside) and no `.pem`, `.key`, `.p12` or `.pfx` file.
- A config whose key bypasses row security, a JWT with the `service_role` claim or a Supabase `sb_secret_` key, is refused before any request is sent; `sb_publishable_` keys are accepted as public.
- `--json` output for CI, `--out` to choose the report folder, and exit codes 0 for clean, 1 for findings, 2 for a configuration error or a surface that did not answer.
