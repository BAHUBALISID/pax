"""Integration test proving Python SDK shares libpax C++20/C core engine."""

from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "bindings" / "python"))

from pax_net import Client  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        body = f"py:{self.path}:{self.headers.get('User-Agent', '')}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = self.rfile.read(length)
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main() -> int:
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with Client(os.environ.get("PAX_LIB_PATH")) as client:
            caps = client.capabilities()
            assert "curl_version" in caps and "pax_version" in caps

            r1 = client.get(f"{base}/ping")
            assert r1.ok and r1.http_status == 200
            assert r1.text.startswith("py:/ping:pax/")
            assert "nodes" in r1.execution_graph

            r2 = client.post(f"{base}/json", json_body={"hello": "pax"})
            assert r2.ok and r2.http_status == 201
            assert r2.json() == {"hello": "pax"}

            batch = client.execute_batch([f"{base}/a", f"{base}/b", f"{base}/c"], max_concurrency=3)
            assert len(batch) == 3
            assert all(res.ok and res.http_status == 200 for res in batch)
            print("Python binding shared-core test PASSED")
            return 0
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
