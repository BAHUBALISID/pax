# PAX Compatibility Matrix

This file tracks PAX parity with `curl` command-line options, transport behaviors, and protocols, plus PAX-specific capabilities.

## Status Definitions (Strict Policy)

- **`IMPLEMENTED`**: Code is complete, compiled cleanly, and verified by automated unit/integration tests in this repository.
- **`PARTIAL`**: Core behavior works and/or is wired cleanly to `libcurl` and CLI options, with remaining dedicated protocol servers/edge sub-flags noted below.
- **`UNSUPPORTED`**: Not yet implemented. PAX returns an explicit error rather than silently ignoring unsupported options.

---

## 1. CLI Compatibility (`curl` Feature Surface)

### URLs, HTTP Methods, Payloads & Uploads
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--url <url>` | — | `IMPLEMENTED` | Explicit URL option & positional URLs, plus brace/range URL globbing (`{a,b}`, `[1-5]`) |
| `--globoff` | `-g` | `IMPLEMENTED` | Disables `{}` / `[]` URL globbing; tested alongside literal IPv6 preservation |
| `--url-query <data>` | — | `IMPLEMENTED` | Appends percent-encoded query params via `curl_easy_escape` (tested on loopback) |
| `--request <method>` / `--request-target` | `-X` | `IMPLEMENTED` | Custom methods & explicit request target |
| `--get` | `-G` | `IMPLEMENTED` | Appends `-d` query payload to URL and forces `GET` |
| `--head` | `-I` | `IMPLEMENTED` | Header-only `HEAD` verified in loopback transport test |
| `--data <data>` / `--data-raw` / `--data-binary` / `--data-urlencode` | `-d` | `IMPLEMENTED` | `@file`, `@-`, literal, binary, URL-encoded & chained `-d` concatenation |
| `--json <data>` | — | `IMPLEMENTED` | Auto `Content-Type: application/json` + `Accept: application/json` + payload |
| `--form <name=content>` / `--form-string` | `-F` | `IMPLEMENTED` | Multipart `@file`, `;type=`, `;filename=`, plus literal `--form-string` (tested on loopback) |
| `--upload-file <file>` / `--append` | `-T` / `-a` | `IMPLEMENTED` | Streamed `PUT`/upload transfer & append support |

### Headers, Caching, User-Agent, Referer & Cookies
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--header <header/@file>` | `-H` | `IMPLEMENTED` | CRLF/NUL injection validated; `@file` and empty suppression supported |
| `--user-agent <agent>` | `-A` | `IMPLEMENTED` | Overrides Intelligence default `pax/<ver>` cleanly |
| `--referer <url>` | `-e` | `IMPLEMENTED` | Supports literal URL and `;auto` across redirects |
| `--cookie <data\|file>` / `--cookie-jar` / `-j` | `-b` / `-c` / `-j` | `IMPLEMENTED` | Cookie send + hardened jar persistence verified in loopback roundtrip |
| `--etag-save` / `--etag-compare` | — | `IMPLEMENTED` | Saves response `ETag` and sends `If-None-Match` (`304 Not Modified` verified) |
| `--time-cond` | `-z` | `PARTIAL` | Supports local file mtime & numeric epoch (`If-Modified-Since` / `If-Unmodified-Since`); natural-language RFC date strings pending |

### Redirects, Output & Resumable Transfers
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--include` / `--show-headers` | `-i` | `IMPLEMENTED` | Prepends raw status and headers to output |
| `--dump-header <file>` | `-D` | `IMPLEMENTED` | Writes response headers to file or stdout (`-`) verified in E2E |
| `--location` / `--location-trusted` / `--max-redirs` | `-L` | `IMPLEMENTED` | Cross-origin auth stripping by default; explicit trusted opt-in |
| `--post301` / `--post302` / `--post303` | — | `IMPLEMENTED` | Maps `CURLOPT_POSTREDIR` method preservation flags |
| `--output <file>` / `--output-dir` / `--create-dirs` | `-o` | `IMPLEMENTED` | Verified nested auto directory creation & relative resolution |
| `--remote-name` / `--remote-name-all` | `-O` | `IMPLEMENTED` | Path-traversal guarded basename derivation |
| `--remote-header-name` | `-J` | `IMPLEMENTED` | Safe `Content-Disposition` filename & RFC 5987 decoding (rejects `../` & drive paths) |
| `--continue-at <offset\|->` | `-C` | `IMPLEMENTED` | `-C -` stats existing partial file, sends `Range`, and appends `206 Partial Content` |
| `--no-clobber` / `--skip-existing` / `--remove-on-error` | — | `IMPLEMENTED` | Verified overwrite guard (`--no-clobber`), skip guard, and error cleanup |
| `--out-null` / `--no-buffer` / `--remote-time` | `-N` / `-R` | `IMPLEMENTED` | Cross-platform null sink, immediate stream flush, and `Last-Modified` mtime preservation |
| `--fail` / `--fail-with-body` / `--fail-early` | `-f` | `IMPLEMENTED` | Fail-fast exit codes on HTTP >= 400 and batch early-stop |
| `--silent` / `--show-error` / `--verbose` / `--stderr` | `-s` / `-S` / `-v` | `IMPLEMENTED` | Clustered flags (`-sk`, `-sSL`), secret redaction, stderr redirection |
| `--write-out <fmt>` | `-w` | `IMPLEMENTED` | 30+ vars incl. `%{http_code}`, `%{scheme}`, `%{method}`, `%{header_json}`, `%{json}` |

### Authentication & Proxies
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--user <user:pass>` / `--oauth2-bearer` | `-u` | `IMPLEMENTED` | Basic & Bearer auth verified on loopback |
| `--basic` / `--digest` / `--ntlm` / `--negotiate` / `--anyauth` | — | `PARTIAL` | Wired to `CURLAUTH_*`; Basic verified on loopback, Digest/NTLM/SPNEGO awaiting mock auth servers |
| `--aws-sigv4` / `--netrc` / `--netrc-optional` / `--netrc-file` | `-n` | `PARTIAL` | Wired cleanly to `CURLOPT_AWS_SIGV4` and `CURLOPT_NETRC*` |
| `--proxy` / `--proxy-user` (`Basic`) | `-x` / `-U` | `IMPLEMENTED` | Verified live against loopback HTTP proxy returning `407`/`200` + `Proxy-Authorization` |
| `--socks4` / `--socks4a` / `--socks5` / `--socks5-hostname` / `--preproxy` / `--proxy1.0` | — | `PARTIAL` | Wired to `CURLPROXY_*` / `CURLOPT_PRE_PROXY`; SOCKS mock server integration test pending |
| `--proxytunnel` / `--noproxy` / `--proxy-header` / `--proxy-cacert` / `--proxy-insecure` / `--suppress-connect-headers` | `-p` | `PARTIAL` | Parsed & wired cleanly to `libcurl` |

### TLS, Networking, Performance & Extended Protocol Controls
| Option | Short | Status | Notes |
|--------|-------|--------|-------|
| `--insecure` / `--cacert` / `--ca-native` | `-k` (`-sk`) | `IMPLEMENTED` | Strict default verify vs `--cacert` vs `-k/-sk` warning verified on OpenSSL loopback server |
| `--pinnedpubkey` / `--crlfile` / `--ciphers` / `--tls13-ciphers` / `--curves` / `--cert-status` / `--hsts` / `--alt-svc` | — | `PARTIAL` | Parsed & wired to `libcurl` (`OpenSSL 4.x` / `libcurl 8.x`); OCSP/pinning loopback test pending |
| `--cert` / `--cert-type` / `--key` / `--key-type` / `--pass` / `--capath` | `-E` | `PARTIAL` | Wired to `libcurl` mTLS options |
| `--tlsv1.2` / `--tlsv1.3` / `--tls-max` / `--tlsv1` / `--tlsv1.1` / `--no-alpn` / `--no-sessionid` | `-1` | `IMPLEMENTED` | Intelligence defaults >= TLS 1.2 + session ticket reuse |
| `--http1.0` / `--http1.1` / `--http2` / `--http2-prior-knowledge` / `--http0.9` | `-0` | `IMPLEMENTED` | Protocol forcing + adaptive HTTP/1.1 fallback |
| `--http3` / `--http3-only` | — | `PARTIAL` | Probed (`nghttp3`/`ngtcp2`) and wired; live QUIC endpoint test pending |
| `--ipv4` / `--ipv6` / `--resolve` / `--connect-to` / `--dns-servers` / `--doh-url` / `--interface` / `--local-port` / `--unix-socket` / `--abstract-unix-socket` | `-4` / `-6` | `PARTIAL` | Parsed & wired to `libcurl` networking/DNS controls |
| `--proto` / `--proto-redir` / `--proto-default` / `--request-target` / `--path-as-is` / `--raw` / `--ignore-content-length` | — | `PARTIAL` | Parsed & wired to `libcurl` (`LIBCURL_VERSION_NUM >= 7.85+`) |
| `--compressed` / `--no-compressed` | — | `IMPLEMENTED` | Smart `zstd/br/gzip` negotiation (skipped on `--raw` and `Range:`) |
| `--range` / `--parallel` / `--parallel-max` / `--max-time` / `--connect-timeout` / `--expect100-timeout` | `-r` / `-Z` / `-m` | `IMPLEMENTED` | Multiplexed concurrency, byte ranges & timeouts verified |
| `--retry` / `--retry-delay` / `--retry-max-time` / `--retry-all-errors` / `--retry-connrefused` | — | `IMPLEMENTED` | Auto idempotent transient retry & `Retry-After` honored |
| `--limit-rate` / `--speed-limit` / `--speed-time` / `--max-filesize` / `--tcp-nodelay` / `--tcp-fastopen` / `--keepalive-*` / `--happy-eyeballs-timeout-ms` | `-Y` / `-y` | `PARTIAL` | Parsed & wired cleanly to `libcurl` speed/TCP/socket guards |
| `--config` / `--next` / `--trace` / `--trace-ascii` / `--trace-time` | `-K` / `-:` | `IMPLEMENTED` | Config expansion (ASan clean), trace redaction & microsecond timestamps |
| FTP (`--ftp-pasv`, `-P`, `-l`, `-B`, `-Q`), Mail (`--mail-from`, `--mail-rcpt`, `--mail-auth`), SSH (`--knownhosts`, `--hostpubsha256`, `--pubkey`) | — | `PARTIAL` | Parsed & wired to `libcurl`; dedicated non-HTTP test servers scheduled Milestone 5 |

---

## 2. Protocol Support Matrix

> Live runtime capabilities are printed by `pax --capabilities`.

| Protocol | Target Adapter | Status | Notes |
|----------|----------------|--------|-------|
| `HTTP/1.0`, `HTTP/1.1` | Core + LibcurlBackend | `IMPLEMENTED` | Verified across unit + loopback HTTP/Proxy integration suites |
| `HTTPS` | Core + LibcurlBackend + TLS | `IMPLEMENTED` | Verified against OpenSSL loopback TLS server (`TLSv1.2+`, strict verify, `--cacert`, `-k`) |
| `HTTP/2` | Core + LibcurlBackend (`nghttp2`) | `PARTIAL` | Negotiated & multiplexed when `nghttp2` built; local ALPN H2 server test pending |
| `HTTP/3` (QUIC) | Adapter + `nghttp3`/`ngtcp2` | `PARTIAL` | Runtime feature-detected when `libcurl` has `HTTP3`; local QUIC test server pending |
| `WS`/`WSS`, `FTP`/`FTPS`, `SFTP`/`SCP`, `SMTP/S`, `IMAP/S`, `POP3/S`, `LDAP/S`, `MQTT/S`, `FILE` | ProtocolRegistry + `libcurl` | `PARTIAL` | Capability-checked and wired; dedicated protocol integration suites scheduled Milestone 5 |

---

## 3. PAX Intelligence & Innovation Features

| Feature | Flag / API | Status | Notes |
|---------|------------|--------|-------|
| Always-Active Intelligence Engine | Default on every call | `IMPLEMENTED` | 10 cooperative submodules verified via unit & loopback integration tests |
| Execution Graph | `--graph` / `Response::graph` | `IMPLEMENTED` | Stage timings + human/JSON output verified |
| Diagnostic Intelligence | `--diagnose` | `IMPLEMENTED` | Root causes (`DNS`, `TCP`, `TLS`, `Performance`, `HTTP`, `Security`) + WAF/HSTS signals verified |
| `-sk` Shorthand Alias | `-sk` | `IMPLEMENTED` | Supported alongside full curl flag bundling |
| Network Replay Lab | `--record` / `--replay` | `IMPLEMENTED` | Verified secret redaction on record + deterministic offline replay |
| Request Diff | `--diff` | `IMPLEMENTED` | Status, header, body byte & timing delta comparison |
| Benchmark Lab & `curl` Compare | `--benchmark` / `--compare-curl` | `IMPLEMENTED` | Percentiles/RPS/throughput & shell-free comparison vs `curl` |
| Observability Export | `--ndjson` / `--metrics-json` | `IMPLEMENTED` | Structured NDJSON & atomic counter JSON verified |
| Plugin System | `--plugin <lib>` (`pax_plugin_v1`) | `IMPLEMENTED` | Dynamic `pax_sample_plugin` pre/post hooks verified |
| C / C++ / Python / Node.js SDKs | `libpax`, `pax_net`, `pax_node.node` | `IMPLEMENTED` | All bindings verified executing against shared `libpax` core |
