# PAX Compatibility Matrix

This file tracks PAX parity with `curl` command-line options, transport behaviors, and protocols, plus PAX-specific capabilities.

## Status Definitions (Strict Policy)

- **`IMPLEMENTED`**: Code is complete, compiled cleanly, and verified by automated unit/integration tests in this repository.
- **`PARTIAL`**: Core behavior works and/or is wired to `libcurl` and option parsing, but dedicated integration tests or sub-flags remain incomplete (documented in Notes).
- **`UNSUPPORTED`**: Not yet implemented. PAX returns a clear diagnostic error rather than silently ignoring unsupported flags.

---

## 1. CLI Compatibility (`curl` Feature Surface)

### HTTP Methods, Payload & Uploads
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--request <method>` | `-X` | `IMPLEMENTED` | Verified custom methods (`PATCH`, etc.) via loopback transport & parser tests |
| `--get` | `-G` | `IMPLEMENTED` | Appends `-d` query payload to URL and forces `GET` |
| `--head` | `-I` | `IMPLEMENTED` | Header-only `HEAD` verified in loopback transport test |
| `--data <data>` | `-d` | `IMPLEMENTED` | Supports inline payloads, `@file`, `@-`, and chained `-d` concatenation |
| `--data-raw <data>` | — | `IMPLEMENTED` | Literal body without `@` interpretation |
| `--data-binary <data>` | — | `IMPLEMENTED` | Raw binary file/inline transfer |
| `--data-urlencode <data>` | — | `IMPLEMENTED` | Percent-encoding helper verified in parser |
| `--json <data>` | — | `IMPLEMENTED` | Auto sets `Content-Type: application/json` + `Accept: application/json` + body |
| `--form <name=content>` | `-F` | `IMPLEMENTED` | `multipart/form-data` (`@file`, `;type=`, `;filename=`) verified end-to-end |
| `--upload-file <file>` | `-T` | `IMPLEMENTED` | Streamed `PUT` file upload verified in loopback integration test |

### Headers, User-Agent, Referer & Cookies
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--header <header/@file>` | `-H` | `IMPLEMENTED` | CRLF/NUL injection validated; `@file` and empty removal supported |
| `--user-agent <agent>` | `-A` | `IMPLEMENTED` | Overrides Intelligence default `pax/<ver>` cleanly |
| `--referer <url>` | `-e` | `IMPLEMENTED` | Supports literal URL and `;auto` across redirects |
| `--cookie <data\|file>` | `-b` | `IMPLEMENTED` | Inline cookie string or cookie file verified with loopback server |
| `--cookie-jar <file>` | `-c` | `IMPLEMENTED` | Writes jar with hardened file permissions; verified in loopback roundtrip |
| `--cookie-session` | `-j` | `IMPLEMENTED` | Reloads file ignoring session cookies |

### Redirects & Output
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--include` | `-i` | `IMPLEMENTED` | Includes raw status/headers block in output |
| `--location` | `-L` | `IMPLEMENTED` | Follows 3xx redirects; strips `Authorization`/`Cookie` cross-origin |
| `--location-trusted` | — | `IMPLEMENTED` | Explicit opt-in verified in cross-origin loopback test |
| `--max-redirs <num>` | — | `IMPLEMENTED` | Caps redirect hops (default 50) |
| `--output <file>` | `-o` | `IMPLEMENTED` | Writes response to local path |
| `--remote-name` | `-O` | `IMPLEMENTED` | Safe basename sanitization verified (rejects traversal `..`/`\\`) |
| `--fail` / `--fail-with-body` | `-f` | `IMPLEMENTED` | Returns non-zero exit code on HTTP >= 400 (tested in CLI E2E) |
| `--silent` / `--show-error` | `-s` / `-S` | `IMPLEMENTED` | Supported including clustered short flags (`-sS`, `-sSL`, `-sk`) |
| `--verbose` | `-v` | `IMPLEMENTED` | Redacted protocol log (`[REDACTED]` for secrets) |
| `--write-out <fmt>` | `-w` | `IMPLEMENTED` | `%{http_code}`, `%{time_total}`, `%{size_download}`, `%{json}`, etc. |

### Authentication & Proxies
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--user <user:pass>` | `-u` | `IMPLEMENTED` | Server auth credentials with redacted trace & redirect isolation |
| `--oauth2-bearer <token>` | — | `IMPLEMENTED` | Verified in loopback `Authorization: Bearer` integration test |
| `--basic` / `--digest` / `--ntlm` / `--anyauth` | — | `PARTIAL` | Parsed and wired to `libcurl`; Basic verified on loopback, NTLM/Digest awaiting dedicated mock challenge tests |
| `--proxy <[proto://]host:port>` | `-x` | `PARTIAL` | Parsed & wired to `CURLOPT_PROXY`; awaiting local proxy integration server in CI |
| `--proxy-user <user:pass>` | `-U` | `PARTIAL` | Parsed & wired to `CURLOPT_PROXYUSERNAME`/`PASSWORD` |
| `--proxytunnel` / `--noproxy` | `-p` | `PARTIAL` | Wired to `CURLOPT_HTTPPROXYTUNNEL` / `CURLOPT_NOPROXY` |

### TLS, Certificates & Protocol Controls
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--insecure` | `-k` (`-sk`) | `IMPLEMENTED` | Disables verify when explicitly opted in; emits diagnostic warning (verified on OpenSSL loopback server) |
| `--cacert <file>` | — | `IMPLEMENTED` | Verified against self-signed OpenSSL loopback TLS server |
| `--capath <dir>` / `--cert` / `--key` | `-E` | `PARTIAL` | Wired to `libcurl`; mTLS loopback server test scheduled |
| `--tlsv1.2` / `--tlsv1.3` / `--tls-max` | — | `IMPLEMENTED` | Intelligence defaults minimum TLS 1.2+ and reports negotiated cipher/version |
| `--http1.1` / `--http2` | — | `IMPLEMENTED` | Parsed, adaptive fallback covered by unit tests, `libcurl` `nghttp2` negotiated |
| `--http3` | — | `PARTIAL` | Flag + `nghttp3`/`ngtcp2` runtime detection wired; live QUIC loopback test pending |
| `--ipv4` / `--ipv6` | `-4` / `-6` | `PARTIAL` | Parsed and wired to `CURLOPT_IPRESOLVE` |
| `--resolve` / `--connect-to` | — | `PARTIAL` | Parsed and wired to `CURLOPT_RESOLVE` / `CURLOPT_CONNECT_TO` |
| `--compressed` / `--no-compressed` | — | `IMPLEMENTED` | Intelligence negotiates `zstd/br/gzip` when appropriate unless `--no-compressed` or `Range:` |

### Ranges, Parallelism, Performance & Reliability
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--range <range>` | `-r` | `IMPLEMENTED` | Verified `Range: bytes=0-99` (HTTP 206) against loopback server |
| `--continue-at <offset\|->` | `-C` | `PARTIAL` | Explicit numeric byte offsets work; automatic `-C -` output-file stat pending |
| `--parallel` / `--parallel-max <N>` | `-Z` | `IMPLEMENTED` | Concurrent multiplexed `CURLM` scheduler verified with 8 parallel requests |
| `--limit-rate <speed>` | — | `PARTIAL` | `K`/`M`/`G` parsed and wired to `CURLOPT_MAX_*_SPEED_LARGE` |
| `--max-time <sec>` / `--connect-timeout <sec>` | `-m` | `IMPLEMENTED` | Timeout failure handling verified against delayed loopback server |
| `--retry <n>` / `--retry-delay` / `--retry-max-time` | — | `IMPLEMENTED` | Auto idempotent 503 recovery & `Retry-After` backoff verified end-to-end |
| `--config <file>` | `-K` | `IMPLEMENTED` | `.paxrc`/`.curlrc` & `-K` verified in CLI E2E + ASan clean |
| `--next` | `-:` | `IMPLEMENTED` | Sequential section isolation verified in parser |
| `--trace <file>` / `--trace-ascii <file>` | — | `IMPLEMENTED` | Multi-line redacted trace writer verified not to leak `Authorization` |
| `--trace-time` | — | `PARTIAL` | Option recognized in parser; microsecond timestamp prefix formatting pending |

---

## 2. Protocol Support Matrix

> Live runtime support depends on linked `libcurl` libraries (`pax --capabilities` inspects exact protocols at runtime).

| Protocol | Target Adapter | Status | Notes |
|----------|----------------|--------|-------|
| `HTTP/1.0`, `HTTP/1.1` | Core + LibcurlBackend | `IMPLEMENTED` | Verified across unit + loopback + CLI + SDK integration suites |
| `HTTPS` | Core + LibcurlBackend + TLS | `IMPLEMENTED` | Verified against OpenSSL loopback TLS server (`TLSv1.2+`, strict verify, `--cacert`, `-k`) |
| `HTTP/2` | Core + LibcurlBackend (`nghttp2`) | `PARTIAL` | Negotiated & multiplexed when `nghttp2` built; awaiting local ALPN H2 loopback server test |
| `HTTP/3` (QUIC) | Adapter + `nghttp3`/`ngtcp2` | `PARTIAL` | Runtime feature-detected when `libcurl` has `HTTP3`; local QUIC test server pending |
| `WS` / `WSS` | ProtocolRegistry + `libcurl` | `PARTIAL` | Recognized & capability-checked; full interactive frame streaming SDK scheduled Milestone 5 |
| `FTP` / `FTPS` | ProtocolRegistry + `libcurl` | `PARTIAL` | Dispatched when enabled in `libcurl`; dedicated integration tests scheduled Milestone 5 |
| `SFTP` / `SCP` | ProtocolRegistry + `libssh2` | `PARTIAL` | Runtime-probed via `libssh2`; dedicated SSH test server scheduled Milestone 5 |
| `SMTP/S`, `IMAP/S`, `POP3/S` | Mail Adapters + `libcurl` | `PARTIAL` | Dispatched when enabled in `libcurl`; mail integration tests scheduled Milestone 5 |
| `LDAP/S`, `MQTT/S`, `FILE` | Adapters + `libcurl` | `PARTIAL` | Capability-checked; typed adapters & sandboxing scheduled Milestone 5 |

---

## 3. PAX Intelligence & Innovation Features

| Feature | Flag / API | Status | Notes |
|---------|------------|--------|-------|
| Always-Active Intelligence Engine | Default on every call | `IMPLEMENTED` | 10 cooperative submodules verified via unit & loopback integration tests |
| Execution Graph | `--graph` / `Response::graph` | `IMPLEMENTED` | Stage timings + human/JSON output verified |
| Diagnostic Intelligence | `--diagnose` | `IMPLEMENTED` | Root causes (`DNS`, `TCP`, `TLS`, `Performance`, `HTTP`, `Security`) + WAF/HSTS signals verified |
| `-sk` Shorthand Alias | `-sk` (silent + insecure TLS) | `IMPLEMENTED` | Supported alongside full curl flag bundling |
| Network Replay Lab | `--record` / `--replay` | `IMPLEMENTED` | Verified secret redaction on record + deterministic offline replay without server |
| Request Diff | `--diff` | `IMPLEMENTED` | Compares status, headers, body bytes, and latency deltas |
| Benchmark Lab & `curl` Compare | `--benchmark` / `--compare-curl` | `IMPLEMENTED` | Verified percentiles/RPS/throughput & shell-free comparison vs `curl` |
| Observability Export | `--ndjson` / `--metrics-json` | `IMPLEMENTED` | Structured NDJSON & atomic counter JSON verified |
| Plugin System | `--plugin <lib>` (`pax_plugin_v1`) | `IMPLEMENTED` | Dynamic `pax_sample_plugin` pre/post hooks verified in C ABI integration test |
| C / C++ / Python / Node.js SDKs | `libpax`, `pax_net`, `pax_node.node` | `IMPLEMENTED` | All bindings verified executing against shared `libpax` core (`ctypes` Python & N-API Node) |
