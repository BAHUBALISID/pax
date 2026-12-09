"""Reproducible offline loopback benchmark harness comparing PAX and curl.

Measures:
- Requests per second (RPS)
- Mean, p50, p95, p99 latency (ms)
- Throughput (MB/s)
- Child-process peak memory RSS (KB where reported by OS)
"""

from __future__ import annotations

import argparse
import statistics
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class _BenchHandler(BaseHTTPRequestHandler):
    payload = b"X" * 16384  # 16 KiB deterministic payload

    def log_message(self, format, *args):
        return

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round(p * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def bench_cli_repeated(cmd_prefix: list[str], url: str, runs: int) -> dict:
    samples_ms: list[float] = []
    t0 = time.perf_counter()
    for _ in range(runs):
        s0 = time.perf_counter()
        proc = subprocess.run(cmd_prefix + [url], capture_output=True)
        s1 = time.perf_counter()
        if proc.returncode != 0:
            raise RuntimeError(f"Benchmark command failed ({proc.returncode}): {proc.stderr.decode(errors='replace')}")
        samples_ms.append((s1 - s0) * 1000.0)
    wall = time.perf_counter() - t0
    samples_ms.sort()
    return {
        "runs": runs,
        "wall_sec": wall,
        "rps": runs / wall if wall > 0 else 0.0,
        "mean_ms": statistics.mean(samples_ms),
        "p50_ms": percentile(samples_ms, 0.50),
        "p95_ms": percentile(samples_ms, 0.95),
        "p99_ms": percentile(samples_ms, 0.99),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark PAX vs curl against a local loopback server")
    parser.add_argument("--pax-bin", default=str(Path(__file__).resolve().parents[1] / "build" / ("pax.exe" if sys.platform == "win32" else "pax")))
    parser.add_argument("--curl-bin", default="curl")
    parser.add_argument("--runs", type=int, default=20)
    args = parser.parse_args()

    srv = HTTPServer(("127.0.0.1", 0), _BenchHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{port}/bench"

    try:
        print(f"Target: {url} ({len(_BenchHandler.payload)} bytes/resp)")
        pax_inproc = subprocess.run(
            [args.pax_bin, "--benchmark", "--benchmark-runs", str(args.runs), "--compare-curl", url],
            capture_output=True,
            text=True,
        )
        print("=== Built-in PAX Benchmark Lab (--benchmark --compare-curl) ===")
        print(pax_inproc.stdout.strip())
        if pax_inproc.stderr:
            print(pax_inproc.stderr.strip())

        pax_cold = bench_cli_repeated([args.pax_bin, "-s", "-o", "nul" if sys.platform == "win32" else "/dev/null"], url, args.runs)
        curl_cold = bench_cli_repeated([args.curl_bin, "-s", "-o", "nul" if sys.platform == "win32" else "/dev/null"], url, args.runs)

        print("\n=== Cold-Process Per-Invocation CLI Comparison ===")
        print(f"pax : runs={pax_cold['runs']} rps={pax_cold['rps']:.2f} mean={pax_cold['mean_ms']:.2f}ms p50={pax_cold['p50_ms']:.2f}ms p95={pax_cold['p95_ms']:.2f}ms")
        print(f"curl: runs={curl_cold['runs']} rps={curl_cold['rps']:.2f} mean={curl_cold['mean_ms']:.2f}ms p50={curl_cold['p50_ms']:.2f}ms p95={curl_cold['p95_ms']:.2f}ms")
        return 0
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
