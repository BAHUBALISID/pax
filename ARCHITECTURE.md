# PAX Architecture Specification

**PAX** (**Smart Optimized Networking**) — *Less Configuration. More Performance.*

PAX is a C++20 networking engine, `curl`-compatible CLI, and multi-language SDK platform built around a single shared core library (`libpax_core` / `libpax`). Every transfer automatically passes through an always-active Intelligence Engine, emits a deterministic Execution Graph, enforces security-by-default invariants, and executes on a replaceable Transport Backend.

---

## 1. Architectural Principles

1. **Single Shared Core:** The CLI (`pax`), C API (`<pax/pax.h>`), C++20 SDK (`<pax/client.hpp>`), Python package, and Node.js package execute through the same compiled core library. No shadow HTTP client implementations exist per language.
2. **Always-Active Intelligence, Zero Surprise Overrides:** Safe networking optimizations (connection pooling, HTTP/2 multiplexing, TLS 1.2+/1.3 defaults, compression negotiation, DNS cache reuse, idempotent transient backoff) run automatically unless the user explicitly overrides them (`-H`, `--http1.1`, `--no-compressed`, `--retry`, etc.).
3. **Predictable `curl` Compatibility + Honest Reporting:** Flags match `curl` semantics wherever implemented, and unsupported flags fail explicitly rather than being silently ignored.
4. **Security-by-Default Without Deception:** Strict certificate/hostname verification, automatic credential redaction, cross-origin redirect credential stripping, and CRLF header validation are mandatory. PAX does not fabricate TLS/browser fingerprints or bypass CAPTCHAs/access controls.
5. **Replaceable Transport Layer:** Transport implementations sit behind `pax::ITransportBackend`. The initial production backend wraps `libcurl` (`easy` + `multi` + `share`), enabling rapid protocol coverage while isolating backends for native QUIC/HTTP3 or async `io_uring`/IOCP engines later.

---

## 2. System Topology

```mermaid
flowchart TD
    CLI["pax CLI (curl-compatible + labs)"] --> Core
    CPP["C++20 SDK"] --> Core
    CABI["C ABI (libpax)"] --> Core
    PY["Python Binding"] --> CABI
    NODE["Node.js Binding"] --> CABI

    subgraph Core["PAX Shared Core Engine"]
        direction TB
        Sec["Security & Input Validator\n(URL, CRLF Header, Redirect Auth Strip, Path Guard)"]
        Intel["Always-Active Intelligence Engine\n(10 Policy Submodules)"]
        Sched["Transfer & Resource Scheduler\n(Multi-Transfer Pool, Backpressure, Cancel, Rate Limit)"]
        Graph["Execution Graph & Observability\n(Stage Timings, Traces, Metrics, Structured Logs)"]
        Labs["Innovative Subsystems\n(Replay Lab, Request Diff, Benchmark Lab, Diagnostics)"]
        Plugins["Plugin Manager\n(pax_plugin_v1 C ABI / Hooks)"]
        Adapters["Protocol Adapter Registry\n(HTTP/S, WS, FTP, SFTP, Mail, MQTT, LDAP)"]
        Transport["ITransportBackend + Capability Discovery\n(LibcurlBackend: Easy / Multi / Share + Future Backends)"]

        Sec --> Intel --> Plugins --> Sched --> Adapters --> Transport
        Transport --> Graph --> Labs
    end
```

---

## 3. Core Subsystems (18-Module Breakdown)

| # | Subsystem | Header / Namespace | Responsibility |
|---|-----------|--------------------|----------------|
| 1 | **Core Engine** | `pax::Engine` | Owns lifecycle, runtime capabilities, shared handles, execution entry points (`execute`, `execute_batch`), and graceful shutdown. |
| 2 | **Request & Response** | `pax::Request`, `pax::Response` | Immutable/value-typed transfer specification, headers (case-insensitive preserved order), form/multipart parts, streamed or buffered body, peer/TLS metadata, stage timings. |
| 3 | **Protocol Adapters** | `pax::protocols::AdapterRegistry` | Capability inspection (`curl_version_info` / runtime feature probe), scheme normalization, protocol-specific defaults and validation (HTTP/1.x/2/3, WS/WSS, FTP/FTPS, SFTP/SCP, SMTP/IMAP/POP3, LDAP, MQTT, FILE). |
| 4 | **Transport Backends** | `pax::transport::ITransportBackend` | Pluggable async/sync transfer driver. `LibcurlBackend` uses persistent `CURLM*` (HTTP/2 multiplexing via `CURLPIPE_MULTIPLEX`) and `CURLSH*` (shared DNS, cookie, TLS session, and connection pools guarded by `std::shared_mutex` / mutexes). Mock/Replay backends share the identical interface. |
| 5 | **TLS Subsystem** | `pax::tls` | Enforces TLS >= 1.2 by default, system/custom CA discovery, mTLS (`--cert`/`--key`), cipher/version reporting, peer cert extraction, and explicit opt-in tracking when `-k`/`--insecure` is passed. |
| 6 | **DNS Cache & Controls** | `pax::dns` | In-memory normalized host cache with TTL metrics, `--resolve` and `--connect-to` explicit pinned socket routing, IPv4/IPv6 family constraints (`-4`/`-6`). |
| 7 | **Proxy Subsystem** | `pax::proxy` | HTTP/HTTPS/SOCKS4/SOCKS4a/SOCKS5 proxy parsing, `NO_PROXY` CIDR/domain matching, `--proxytunnel` enforcement, proxy credential isolation & redaction. |
| 8 | **Session & Cookies** | `pax::session` | RFC 6265 cookie matching/storage, isolated in-memory or file-backed cookie jars (`-b`/`-c`) written atomically with restrictive permissions (`0600` on POSIX), redirect-safe cookie scoping. |
| 9 | **Authentication** | `pax::auth` | Basic, Digest, Bearer, NTLM/Negotiate policy wrappers, credential redaction in debug/trace sinks, strict cross-origin credential stripping during redirects (preserving `--location-trusted` explicit opt-in). |
| 10 | **Compression** | `pax::compression` | Capability-aware `Accept-Encoding` negotiation (`zstd, br, gzip, deflate`), safe transparent decode handling, explicit skip for range/raw binary expectations when conflicting. |
| 11 | **Cache** | `pax::cache` | Response metadata & conditional request support (`ETag` / `If-None-Match`, `Last-Modified` / `If-Modified-Since`) and Replay Lab indexed lookup store. |
| 12 | **Transfer Manager** | `pax::transfer` | Single & concurrent batch coordinator (`--parallel`, `--parallel-max`), streaming callbacks, range/resumable downloads (`-r`, `-C -`), progress notifications, cancellation tokens. |
| 13 | **Intelligence Engine** | `pax::intelligence` | Ten cooperative submodules computing an immutable `ExecutionPlan` + `IntelligenceNotes` before dispatch and refining post-response behavior (adaptive protocol hints & retry decisions). |
| 14 | **Resource Scheduler** | `pax::scheduler` | Bounded concurrency semaphore, token-bucket rate limiter (`--limit-rate`), priority/connection-aware scheduling, backpressure propagation, and clean abort on cancellation. |
| 15 | **Diagnostics** | `pax::diagnostics` | Deterministic stage-failure analyzer translating low-level error codes/errno/TLS verification errors into structured `DiagnosticReport` findings (`DNS`, `TCP`, `Proxy`, `TLS`, `Protocol`, `HTTP`, `Timeout`, `Redirect`, plus authorized security-header/WAF indicators). |
| 16 | **Observability** | `pax::observability` | Structured NDJSON event emission, Execution Graph exporter (ASCII timeline & JSON), latency breakdowns (`dns`, `connect`, `tls`, `ttfb`, `transfer`, `total` in microseconds), counters & trace redaction. |
| 17 | **Plugin Manager** | `pax::plugins` | Dynamic & static plugin registration (`pax_plugin_v1` ABI): pre-request policy inspection, post-response telemetry hooks, custom diagnostic analyzers. |
| 18 | **SDK Bindings** | `include/pax/`, `bindings/` | Stable `extern "C"` C ABI (`pax_engine_t`, `pax_request_t`, `pax_response_t`), idiomatic C++20 wrapper, Python package, and Node.js wrapper. |

---

## 4. Always-Active Intelligence Engine Pipeline

Every request follows a deterministic, auditable decision pipeline rather than ad-hoc global flags:

```
User Request
   │
   ▼
[1. SecurityValidator] ── rejects control chars/CRLF headers, invalid schemes, unsafe output paths
   │
   ▼
[2. IntelligenceEngine::plan(req, ctx)]
   ├── HeaderPolicy       : fills safe Accept / User-Agent / Content-Type only when omitted; normalizes H2/H3 forbidden headers
   ├── ProtocolNegotiator : checks server hints (AdaptiveTransport), ALPN capability & explicit --http* overrides
   ├── TlsPolicy          : sets >= TLS 1.2 floor, prefers TLS 1.3, enforces peer+host verification unless -k/-sk
   ├── DnsPolicy          : resolves cache hints, honors --resolve / --connect-to / -4 / -6
   ├── ConnectionPolicy   : attaches shared pool + multiplexing key (host:port:scheme:proxy)
   ├── SessionManager     : attaches scoped cookies from jar (if configured)
   ├── CompressionPolicy  : enables Accept-Encoding + auto-decode unless explicit raw mode
   ├── RetryPolicy        : configures jittered backoff for idempotent/explicit transient errors (502/503/504/429/connect)
   └── SchedulerPolicy    : assigns concurrency slot, backpressure ceiling & byte-rate cap
   │
   ▼
[3. ExecutionGraph] ──── records microsecond timestamps & outcomes per stage
```

### Design Invariant: Respecting Explicit User Intent
The Intelligence Engine marks every synthesized decision with `DecisionOrigin::Auto` vs `DecisionOrigin::UserExplicit`. Any header provided via `-H`, protocol forced via `--http1.1`, disabled compression, or explicit `-A` completely overrides auto-tuning and logs the active override in trace/diagnostic output.

---

## 5. Execution Graph Data Model

Each transfer emits an ordered `ExecutionGraph` containing nodes:
1. `ValidateInput`
2. `IntelligencePlan`
3. `DnsLookup`
4. `TcpConnect`
5. `ProxyTunnel` (if proxied)
6. `TlsHandshake` (if TLS scheme)
7. `ProtocolNegotiation`
8. `RequestDispatch`
9. `FirstByteWait` (TTFB)
10. `PayloadTransfer`
11. `ResponseDecode`
12. `ResponseAnalyze`
13. `RetryBackoff` (0..N per attempt)
14. `Complete`

Each node records: `status` (`Ok`, `Skipped`, `Failed`), `duration_us`, `attempt_index`, and redacted human-readable detail. This powers `--trace`, `--diagnose`, `--write-out %{json}`, and Observability JSON output simultaneously.

---

## 6. Thread Safety & Memory Discipline

- **Buffer Reuse:** Transfer bodies stream directly into caller sinks or pre-sized exponential byte buffers without redundant intermediate copies.
- **Shared Pool Synchronization:** The `LibcurlBackend` wraps `CURLSH` lock callbacks (`CURL_LOCK_DATA_DNS`, `CURL_LOCK_DATA_SSL_SESSION`, `CURL_LOCK_DATA_COOKIE`, `CURL_LOCK_DATA_CONNECT`) using an array of dedicated `std::mutex` instances indexed by `curl_lock_data`.
- **Exception Boundary:** The C++ core uses explicit `Result<T>` (`std::expected`-equivalent in C++20) for operational network/parse failures, and the C ABI catches any internal exceptions at the ABI boundary, converting them into `pax_status_t` + thread-safe `pax_error_message()`.
