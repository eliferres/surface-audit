"""Serve the two demo surfaces on 127.0.0.1:47613 while one command runs, then stop.

    python3 demo/fake_site.py python3 -m surface_audit run demo/surfaces.json

"shop" is configured well. "blog" has a short HSTS max-age, no Content-Security-Policy, no framing
rule, no referrer policy, serves plain http without a redirect, and a subscribers table that
answers rows to the public key. Exits with the command's exit status.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 47613
JSON = {"Content-Type": "application/json"}
SHOP_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
BLOG_HEADERS = {
    "Strict-Transport-Security": "max-age=15552000",
    "X-Content-Type-Options": "nosniff",
    "Permissions-Policy": "camera=()",
}

Reply = tuple[int, dict[str, str], bytes]  # status, headers, body


def openapi(*tables: str) -> Reply:
    """Describe the tables as PostgREST does at its root."""
    paths: dict[str, object] = {f"/{path}": {} for path in ("", *tables)}
    description = json.dumps({"swagger": "2.0", "paths": paths})
    return 200, {"Content-Type": "application/openapi+json"}, description.encode()


DENIED: Reply = (401, JSON, b'{"code":"42501","message":"permission denied"}')
NOT_FOUND: Reply = (404, {}, b"not found")
ROUTES: dict[str, Reply] = {
    "/shop/": (200, SHOP_HEADERS, b"<h1>Shop</h1>"),
    "/shop-http/": (301, {"Location": "https://shop.example.com/"}, b""),
    "/shop/api/orders": DENIED,
    "/shop-db/rest/v1/": openapi("orders", "profiles"),
    "/shop-db/rest/v1/orders": (200, JSON, b"[]"),
    "/shop-db/rest/v1/profiles": DENIED,
    "/blog/": (200, BLOG_HEADERS, b"<h1>Blog</h1>"),
    "/blog/api/drafts": DENIED,
    "/blog-db/rest/v1/": openapi("posts", "subscribers"),
    "/blog-db/rest/v1/posts": (200, JSON, b'[{"id":1,"title":"Hello"}]'),
    "/blog-db/rest/v1/subscribers": (200, JSON, b'[{"id":1,"email":"reader@example.com"}]'),
}


class Handler(BaseHTTPRequestHandler):
    """Answer GET and HEAD from ROUTES, whatever the query."""

    def do_GET(self) -> None:
        """Send the route's headers, and its body unless only the headers were asked for."""
        status, headers, body = ROUTES.get(self.path.split("?")[0], NOT_FOUND)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        """Answer as GET does; do_GET leaves the body out."""
        self.do_GET()

    def log_message(self, *args: object) -> None:
        """Stay quiet, so the output is the command's alone."""


def main() -> None:
    """Serve while the command given on the command line runs, then exit with its status."""
    if len(sys.argv) < 2:
        sys.exit("usage: python3 demo/fake_site.py COMMAND [ARG ...]")
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError as error:
        sys.exit(f"fake_site: cannot listen on 127.0.0.1:{PORT}: {error.strerror}")
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    try:
        status = subprocess.call(sys.argv[1:])
    finally:
        server.shutdown()
        server.server_close()
    sys.exit(status)


if __name__ == "__main__":
    main()
