# PAX — Smart Optimized Networking

> **Less Configuration. More Performance.**

PAX is a next-generation, high-performance C++20 networking engine, `curl`-compatible CLI, and unified C / C++ / Python / Node.js SDK platform with an **always-active Intelligence Engine**, **Execution Graph telemetry**, **security-by-default safeguards**, and **built-in replay, diff, diagnostic, and benchmark tooling**.

---

## Why PAX?

- **Automatic Request Intelligence (Always Active):** Automatically applies safe HTTP/2 multiplexing, connection & TLS session pooling, DNS caching, smart compression negotiation (`zstd`/`br`/`gzip`), jittered retry policies on transient errors, and strict security defaults—while honoring every explicit user flag or header.
- **Broad `curl` CLI Familiarity:** Supports familiar `curl` workflows (`-X`, `-H`, `-d`, `-F`, `-i`, `-I`, `-L`, `-k`/`-sk`, `-o`, `-O`, `-b`, `-c`, `-u`, `-x`, `-w`, `-K`, `--parallel`, `--trace`, and more — tracked honestly in [`COMPATIBILITY.md`](COMPATIBILITY.md)).
- **Shared Core Across Everything:** One compiled C++20 engine (`libpax_core` + `libpax` C ABI) powers the CLI, C/C++ SDKs, Python SDK, and Node.js SDK.
- **Innovative Diagnostics & Labs:**
  - `--diagnose`: Translates DNS, TCP, Proxy, TLS, Protocol, and HTTP failures into pinpoint root causes and security/WAF insights.
  - `--graph`: Emits deterministic stage-by-stage Execution Graph timings (`Validate` -> `Intelligence` -> `DNS` -> `Connect` -> `TLS` -> `TTFB` -> `Transfer`).
  - `--record` / `--replay`: Network Replay Lab capturing secret-redacted interactions for deterministic offline testing.
  - `--diff`: Request Diff comparing status, headers, body, and latency across URLs or cassettes.
  - `--benchmark`: Reproducible latency (`p50`/`p95`/`p99`), throughput, RPS, and optional comparison against `curl`.

---

## Quick Examples

```bash
# Automatic intelligent GET (pooling, H2/compression/TLS 1.2+ enabled automatically)
pax https://example.com

# Show response headers (-i), headers-only (-I), follow redirects (-L)
pax -i https://example.com
pax -I https://example.com
pax -L https://example.com

# Insecure local dev TLS shorthand (-sk / -k)
pax -sk https://localhost:8443

# JSON POST, multipart file upload, custom trace & failure diagnostics
pax -X POST -H "Content-Type: application/json" -d '{"hello":"world"}' https://example.com
pax -F "file=@report.pdf" https://example.com/upload
pax --trace trace.log --diagnose https://example.com

# Parallel transfers & repeatable benchmarking
pax --parallel --parallel-max 20 https://example.com/a https://example.com/b
pax --benchmark https://example.com
```

---

## Documentation

- [Architecture Specification (`ARCHITECTURE.md`)](ARCHITECTURE.md)
- [Engineering Roadmap (`ROADMAP.md`)](ROADMAP.md)
- [curl & Protocol Compatibility Matrix (`COMPATIBILITY.md`)](COMPATIBILITY.md)
- [Security Policy & Threat Model (`SECURITY.md`)](SECURITY.md)
- [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Dependencies & License Inventory (`DEPENDENCIES.md`)](DEPENDENCIES.md)

---

## Build From Source

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DPAX_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for platform packages and sanitizer presets.
