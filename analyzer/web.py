"""Local web front end: python -m analyzer.web

Listens on the loopback interface only, so passwords never leave this computer.
Requests are not logged and nothing is stored.
"""

import argparse
import json
import sys
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

from analyzer.cli import DEFAULT_LENGTH, MAX_LENGTH, MIN_LENGTH, generate_password
from analyzer.scorer import analyze

HOST = "127.0.0.1"
DEFAULT_PORT = 8899
MAX_PASSWORD_LENGTH = 1024
MAX_BODY_BYTES = 16 * 1024

PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


class Handler(BaseHTTPRequestHandler):
    timeout = 10  # Drop clients that stall.

    def log_message(self, format: str, *args: object) -> None:
        """Keep the terminal free of request data."""

    def _send(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: HTTPStatus, data: dict) -> None:
        self._send(status, json.dumps(data).encode(), "application/json")

    def _local_request(self) -> bool:
        """Reject other sites, including DNS names rebound to this machine."""
        port = self.server.server_address[1]
        hosts = {f"{HOST}:{port}", f"localhost:{port}"}
        origin = self.headers.get("Origin")
        return self.headers.get("Host") in hosts and (
            origin is None or origin in {f"http://{host}" for host in hosts}
        )

    def do_GET(self) -> None:
        if not self._local_request():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden."})
        elif self.path in PAGES:
            name, content_type = PAGES[self.path]
            body = (resources.files("analyzer") / "static" / name).read_bytes()
            self._send(HTTPStatus.OK, body, content_type)
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_POST(self) -> None:
        # Requiring JSON stops other sites from posting with a plain form.
        if not self._local_request() or (
            self.headers.get("Content-Type") != "application/json"
        ):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden."})
            return
        data = self._read_json()
        if data is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request."})
        elif self.path == "/api/analyze":
            self._analyze(data)
        elif self.path == "/api/generate":
            self._generate(data)
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def _read_json(self) -> dict | None:
        try:
            size = int(self.headers.get("Content-Length", ""))
            if not 0 < size <= MAX_BODY_BYTES:
                return None
            data = json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):  # Never report the body back.
            return None
        return data if isinstance(data, dict) else None

    def _analyze(self, data: dict) -> None:
        password = data.get("password")
        if not isinstance(password, str) or not (
            0 < len(password) <= MAX_PASSWORD_LENGTH
        ):
            message = f"Enter a password of 1 to {MAX_PASSWORD_LENGTH} characters."
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": message})
            return
        self._send_json(HTTPStatus.OK, asdict(analyze(password)))

    def _generate(self, data: dict) -> None:
        length = data.get("length", DEFAULT_LENGTH)
        if type(length) is not int or not MIN_LENGTH <= length <= MAX_LENGTH:
            message = f"Length must be from {MIN_LENGTH} to {MAX_LENGTH}."
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": message})
            return
        self._send_json(HTTPStatus.OK, {"password": generate_password(length)})


def make_server(port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((HOST, port), Handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m analyzer.web", description="Run the local web interface."
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    try:
        server = make_server(args.port)
    except (OSError, OverflowError):
        print(f"error: cannot use port {args.port}; try --port.", file=sys.stderr)
        return 1
    with server:
        print(f"Open http://{HOST}:{server.server_address[1]} (Ctrl+C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
