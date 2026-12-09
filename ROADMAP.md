# PAX Engineering Roadmap

This roadmap governs incremental implementation of **PAX (Smart Optimized Networking)**. Milestones advance strictly after compilation, unit/integration/failure-case tests, sanitizer validation (where supported on host/CI), and honest updates to `COMPATIBILITY.md`.

---

## Milestone 0 — Architecture, Governance & Build Infrastructure
- [x] Inspect repository, `curl` feature reference, and RFC specifications (9110/9112/9113/9114/8446/6265).
- [x] Author `ARCHITECTURE.md`, `ROADMAP.md`, `COMPATIBILITY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `DEPENDENCIES.md`.
- [x] Configure CMake C++20 build system, strict warning flags, sanitizer presets (`ASan`/`UBSan`), GoogleTest integration, and CI workflow.

## Milestone 1 — Core Engine, Security, Intelligence v1, Libcurl Transport & HTTP CLI MVP
- **Goal:** Working `libpax_core`, `<pax/pax.h>` C ABI, `pax` CLI, and loopback HTTP/TLS test suite.
- **Status:** Core deliverables implemented and verified (27/27 GoogleTest unit + HTTP/TLS loopback tests passing under both Release and Clang ASan+UBSan).
- **Deliverables:**
  - `pax::SecurityValidator` (URL validation, CRLF/header-injection rejection, path sanitization, automatic credential redaction, cross-origin redirect credential stripping).
  - `pax::IntelligenceEngine` v1 (Header policy, Protocol negotiation, TLS policy, DNS cache & resolver pins, Connection/Session manager, Compression policy, Retry policy with jitter & `Retry-After`, Resource scheduler, Response analyzer).
  - `pax::ExecutionGraph` & `pax::diagnostics::DiagnosticAnalyzer` (`--diagnose`).
  - `pax::transport::LibcurlBackend` (`CURL`, `CURLM` HTTP/2 multiplexing, `CURLSH` connection/DNS/TLS/cookie sharing, TLS session metadata, proxy tunneling, streaming write/read callbacks).
  - `pax` CLI covering core HTTP workflows (`GET/POST/PUT/DELETE/PATCH/HEAD`, `-X`, `-H`, `-d`, `--data-raw`, `--data-urlencode`, `-F`, `-T`, `-i`, `-I`, `-L`, `-k/-sk`, `-u`, `-A`, `-e`, `-b`, `-c`, `-o`, `-O`, `-r`, `-C -`, `-s/-S`, `-v`, `-w`, `-m`, `--connect-timeout`, `--retry`, `-x`, `-U`, `--noproxy`, `--cacert`, `--cert`, `--key`, `--resolve`, `--limit-rate`, `-K/--config`, `--trace`, `--diagnose`).
  - GoogleTest unit tests + deterministic loopback TCP/HTTP test server + failure-case tests (timeouts, bad TLS/cert mismatch, malformed URLs, header injection rejection, retry recovery, redirect credential stripping).

## Milestone 2 — Parallel Transfers, Adaptive Transport, Caching & Multi-URL Workflows
- **Goal:** High-throughput parallel engine and adaptive transport telemetry.
- **Deliverables:**
  - `pax::scheduler::TransferScheduler` driving bounded concurrency (`--parallel`, `--parallel-max`) via non-blocking `CURLM*` event loop (`curl_multi_poll`).
  - Adaptive Transport tracker (per-origin RTT, TTFB, stall/fallback decisions between HTTP/2 and HTTP/1.1, H3 upgrade probing when `nghttp3`/`quiche` enabled).
  - `--next` request sequencing, `.paxrc`/`.curlrc` config discovery, `--compressed` smart negotiation across `zstd/br/gzip/deflate`, conditional caching (`ETag`/`Last-Modified`), `--write-out %{json}` & full timing breakdown.

## Milestone 3 — Innovative Labs, Observability & Plugin Ecosystem
- **Goal:** Differentiated engineering tooling built cleanly on top of the core engine.
- **Deliverables:**
  - **Network Replay Lab (`--record`, `--replay`):** Redacted deterministic HTTP interaction cassettes + in-core `ReplayTransportBackend`.
  - **Request Diff (`--diff`):** Automated structural & timing comparison between two URLs or live vs recorded responses.
  - **Benchmark Lab (`--benchmark`, `--benchmark-runs`, `--compare-curl`):** Reproducible warmup + measured runs outputting p50/p95/p99 latency, throughput, RPS, and optional side-by-side comparison against the system `curl` executable.
  - **Authorized Security & WAF Diagnostics:** Transparent inspection of security headers (HSTS, CSP, XFO, CORS) and standard challenge/rate-limit headers (429, WAF vendor signatures) without circumvention.
  - **Observability Exporter (`--metrics-json`, `--otel-trace`):** Structured NDJSON logs and Execution Graph span traces.
  - **Plugin System (`--plugin`):** Stable `pax_plugin_v1` C ABI (`dlopen`/`LoadLibrary`) with lifecycle hooks and reference sample plugin.

## Milestone 4 — Language SDKs (C, C++, Python, Node.js)
- **Goal:** Unified multi-language developer experience sharing `libpax`.
- **Deliverables:**
  - Shared library target (`pax_shared`) with symbol visibility export rules.
  - Python package (`bindings/python/pax_net`) wrapping `libpax` via `ctypes` / CFFI with Pythonic `Client`, `Request`, `Response`, `ExecutionGraph`, and `pytest` suite.
  - Node.js package (`bindings/node`) wrapping `libpax` (native N-API / shared-core wrapper) with TypeScript definitions and test suite.

## Milestone 5 — Extended Protocol Adapters & Pluggable Backends
- **Goal:** Broad `curl` non-HTTP protocol parity and modern QUIC/HTTP3 runtime support.
- **Deliverables:**
  - Explicit protocol adapter layer (`ws`/`wss` RFC 6455 support, `ftp`/`ftps`, `sftp`/`scp` when `libssh2` present, `smtp`/`smtps`, `imap`/`imaps`, `pop3`/`pop3s`, `ldap`/`ldaps`, `mqtt`/`mqtts`).
  - Capability discovery (`pax --version`, `pax --capabilities`) dynamically reporting available protocols and TLS/HTTP3 libraries rather than claiming unsupported protocols statically.
  - Benchmark & evaluate native async socket / QUIC backend interface against `LibcurlBackend`.

## Milestone 6 — Fuzzing, Continuous Profiling & Release Packaging
- **Goal:** Long-term maintainability and production release readiness.
- **Deliverables:**
  - Fuzz harnesses (URL parser, header sanitizer, CLI parser, Replay cassette JSON, response status/header parser).
  - Static analysis (`clang-tidy`, `cppcheck`) & sanitizer gates (`ASan`, `UBSan`, `TSan`).
  - Cross-platform release packaging (Linux `.tar.gz`/Debian, Windows `.zip`, macOS Homebrew formula).
