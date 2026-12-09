# Security Policy & Architecture (`SECURITY.md`)

PAX is designed as a security-first networking platform. Safe defaults are non-optional unless a user passes an explicit opt-in flag for local debugging or authorized testing.

---

## 1. Security-by-Default Invariants

1. **TLS Verification Enabled by Default**
   - Peer certificate verification and hostname matching (`CURLOPT_SSL_VERIFYPEER`, `CURLOPT_SSL_VERIFYHOST`) are strictly enabled on all encrypted transfers.
   - Minimum TLS version is floored at **TLS 1.2** (preferring **TLS 1.3**). Legacy SSLv3 / TLS 1.0 / TLS 1.1 are rejected by default.
   - Insecure bypass (`-k`, `--insecure`, or `-sk`) requires explicit invocation and records an `insecure_tls_override` warning in traces and diagnostic reports.

2. **Automatic Credential Redaction**
   - Secrets (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, bearer tokens, and URL-embedded `user:password@` credentials) are automatically masked as `[REDACTED]` in:
     - `--verbose` (`-v`) output
     - `--trace` / `--trace-ascii` logs
     - Diagnostic error summaries
     - Observability logs
     - **Network Replay Lab** recorded cassettes (before touching disk)

3. **Redirect Credential Protection**
   - When following redirects (`-L` / `--location`), credentials from `-u`/`--user` or explicit `Authorization` headers are **stripped when redirected to a different `(scheme, host, port)` origin**, matching modern `curl` security guarantees unless `--location-trusted` is explicitly requested.
   - HTTPS-to-HTTP protocol downgrades strip sensitive credentials and cookies automatically and surface a diagnostic warning.

4. **Header & URL Validation (Injection Prevention)**
   - Every user-supplied URL, header name, and header value is validated before dispatch:
     - Null bytes (`\0`), CR (`\r`), and LF (`\n`) characters inside headers or request targets are **rejected immediately** to prevent HTTP header/request splitting (CRLF injection).
     - Schemes outside the compiled allow-list / protocol adapter registry are rejected.
     - Malformed percent-encoding or control characters trigger an immediate validation failure with stage `ValidateInput` recorded in the Execution Graph.

5. **Safe File & Cookie Storage**
   - `-O` (`--remote-name`) sanitizes derived filenames via strict basename extraction, rejecting `..`, directory separators, Windows drive letters, and reserved names.
   - Cookie jars written via `-c` / `--cookie-jar` use restrictive owner-only file permissions (`0600` on POSIX) and atomic temp-file replacement where supported.

6. **Proxy Authentication Isolation**
   - Proxy credentials (`-U` / proxy URL userinfo) are isolated to the proxy handshake and never forwarded to origin targets unless intentionally sent via non-tunneled HTTP proxy semantics.

---

## 2. Authorized Security Testing Scope (Strict Ethical Boundaries)

PAX supports authorized security diagnostics and site reliability troubleshooting:
- TLS certificate chain inspection, expiry warnings, cipher & protocol version visibility.
- Response security header assessment (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, CORS configuration indicators).
- Transparent detection and reporting of HTTP rate-limiting (`429`, `Retry-After`), WAF responses, and anti-bot challenge headers so authorized operators understand why traffic was blocked.

**Explicit Non-Goals (Prohibited by Design):**
- No automatic CAPTCHA solving or challenge-bypass automation.
- No unauthorized access-control or firewall circumvention.
- No fabricated browser impersonation or forged TLS fingerprint spoofing.

---

## 3. Assurance Pipeline

- **Compiler Hardening:** `-Wall -Wextra -Wpedantic` (and `-D_FORTIFY_SOURCE=2`, stack-protector where supported).
- **Dynamic Sanitizers:** Debug/CI test suites run under AddressSanitizer (`-fsanitize=address`) and UndefinedBehaviorSanitizer (`-fsanitize=undefined`), plus ThreadSanitizer (`TSan`) for concurrent scheduler tests.
- **Static Analysis & Dependency Auditing:** Periodic `clang-tidy`, `cppcheck`, and version inventory tracking in [`DEPENDENCIES.md`](DEPENDENCIES.md).
- **Fuzz Testing (Milestone 6):** LibFuzzer targets for URL parser, CLI flag parser, header sanitizer, and Replay cassette JSON reader.

---

## 4. Reporting a Vulnerability

If you discover a security issue in PAX:
1. **Do not** open a public issue with exploit details for unpatched vulnerabilities.
2. Open a private GitHub Security Advisory on `https://github.com/BAHUBALISID/pax/security/advisories` or contact the maintainer with reproduction steps, version, and platform details.
3. We aim to acknowledge reports within 72 hours and coordinate fixes prior to disclosure.
