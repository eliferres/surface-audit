# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Pages, tables and data routes are asked up to four at a time. The rows keep their order.
- Type hints ship with the package (`py.typed`).

### Changed

- H2 grades each way for script to run by the directive that limits it: script elements by `script-src-elem`, event handlers by `script-src-attr`, `eval` by `script-src`, each with its fallbacks. A policy that does not limit one of them, or that allows scripts from any site (`*`, `https:`, `http:` or `data:`), is a warning. Only a `default-src` of `*` was one before.
- `'unsafe-inline'` no longer warns beside a nonce, a hash or `'strict-dynamic'`, because browsers then ignore it.
- `http_url` must start with `http://`. An `https://` address there tested the wrong door and could pass H7.
- An address must name its host in plain letters, which for a name with accents is its `xn--` form, and without a user name.
- The scan for secrets is over ten times faster on large files.
- Ctrl-C ends a run with one line and exit code 130, where it printed a traceback.

### Fixed

- Headers are graded as a browser reads them. Several policies are read together. The first of several `Strict-Transport-Security` headers decides, and one that repeats `max-age` or `includeSubDomains` fails. A repeated `X-Frame-Options` or `nosniff` no longer fails.
- A linked folder under `built_dir` is read, and a folder that cannot be opened is an error. Both used to be skipped, so the scan could pass a folder that holds a secret.
- A pipe or a device under `built_dir` is an error. Before, a pipe kept the scan waiting for ever.
- A table whose one row is over 10 MB fails as any open table does. Before, it was a warning.
- G1 reads the repository in `repo_dir` even when the tool runs inside another repository's git hook.
- A key-like string inside a longer word is no longer reported when the word falls on a chunk edge.
- An address or a redirect with an accent or a space in it is escaped and asked, as a browser does. Before, an accent stopped the run and a space gave an error row.
- A malformed address, a key pasted with a line break and a config in an encoding that cannot be read are reported as configuration errors. A config in UTF-16 loads.
- The 15-second limit covers the name lookup and every address of a host.
- A connection the server drops before it answers is retried once, however it was dropped.
- Rows or a table list that stop before their announced end are an error. An open table whose rows were cut off was a warning, and the run could pass.
- A malformed proxy address in the environment is an error that does not show the address. Before, its password could end up in the report. A proxy that does not speak http, such as SOCKS, is named as the reason.
- An `http://` page is asked over TLS when its proxy is an `https://` one. With `https_proxy` set as well, the proxy's login went out in the clear, and the page was never reached.
- A row shows the address that was sent. A `#` and what follows it are never sent, so they are no longer shown.
- Control characters in a header are escaped in the console and the report. The report puts a value in a code span where GitHub's Markdown would show something else, such as a picture, a tag or a mention.
- A surface name that the terminal cannot show is printed as escapes. Before, it ended the run in a traceback.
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
