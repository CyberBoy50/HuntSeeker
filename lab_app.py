#!/usr/bin/env python3
"""
HuntSeeker lab app — ONLY for testing on your own machine.
DO NOT run this on a public server, and NEVER point HuntSeeker at a
real website you do not own.

A tiny stdlib http.server app on http://127.0.0.1:8765 with intentional
vulnerabilities so the HuntSeeker runner can be proven against it:

    /               -> index, lists the endpoints
    /search?q=...   -> VULNERABLE, reflected XSS (input echoed unescaped)
    /go?url=...     -> VULNERABLE, open redirect (302 to the url parameter)
    /set-cookie     -> sets a session cookie with NO flags (no HttpOnly,
                       no Secure, no SameSite) — for the cookie check
    /safe?q=...     -> SAFE, input HTML-escaped, security headers sent

Every response intentionally OMITS security headers (except /safe, which
sends them), so the header check has something to find.

Run:
    python3 lab_app.py
    # then, in another terminal:
    python3 huntseeker.py run --url http://127.0.0.1:8765/
"""

import html
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"
PORT = 8765


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def _send(self, status, body, extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = dict(urllib.parse.parse_qsl(parsed.query))

        if parsed.path == "/":
            self._send(200, (
                "<h1>HuntSeeker Lab (local only)</h1>"
                "<ul>"
                "<li><a href='/search?q=Cyber'>/search?q=Cyber</a> — vulnerable, reflected XSS</li>"
                "<li><a href='/go?url=https://example.com'>/go?url=...</a> — vulnerable, open redirect</li>"
                "<li><a href='/set-cookie'>/set-cookie</a> — sets a cookie with no flags</li>"
                "<li><a href='/safe?q=Cyber'>/safe?q=Cyber</a> — safe, escaped + headers</li>"
                "</ul>"
                "<p>Vulnerable test: /search?q=&lt;b&gt;test&lt;/b&gt; — "
                "if the tag comes back unescaped, the input is reflected raw.</p>"
            ))
        elif parsed.path == "/search":
            # VULNERABLE ON PURPOSE (lab only): input echoed unescaped.
            q = query.get("q", "Guest")
            self._send(200, f"<h1>Search results for {q}</h1><p>No results.</p>")
        elif parsed.path == "/go":
            # VULNERABLE ON PURPOSE (lab only): redirects to a raw parameter.
            target = query.get("url", "/")
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif parsed.path == "/set-cookie":
            # Cookie with NO flags on purpose (lab only).
            self._send(200, "<h1>Cookie set</h1>",
                       extra_headers={"Set-Cookie": "session=lab12345; Path=/"})
        elif parsed.path == "/safe":
            # SAFE: input escaped, and security headers sent.
            q = query.get("q", "Guest")
            self._send(200, f"<h1>Search results for {html.escape(q)}</h1>",
                       extra_headers={
                           "Content-Security-Policy": "default-src 'self'",
                           "X-Frame-Options": "DENY",
                           "X-Content-Type-Options": "nosniff",
                           "Referrer-Policy": "no-referrer",
                           "Permissions-Policy": "camera=(), microphone=()",
                       })
        else:
            self._send(404, "<h1>404 Not Found</h1><p>Nothing here.</p>")


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), LabHandler)
    print(f"HuntSeeker lab running on http://{HOST}:{PORT}/ (local only)")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
