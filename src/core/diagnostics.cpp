#include "pax/diagnostics.hpp"

namespace pax::diagnostics {

DiagnosticReport DiagnosticAnalyzer::analyze(
    const Request& req,
    const Response& res,
    const std::vector<std::string>& intelligence_notes
) {
    DiagnosticReport report;
    report.intelligence_notes = intelligence_notes;
    report.success = res.ok() && (res.http_status == 0 || res.http_status < 400);

    if (req.tls.insecure_explicit) {
        report.findings.push_back(DiagnosticFinding{
            "Security",
            "warning",
            "TLS certificate and hostname verification explicitly disabled (-k / -sk).",
            "Provide a CA bundle via --cacert or enable standard certificate verification outside local testing."
        });
    }

    switch (res.status) {
        case StatusCode::SecurityViolation:
            report.findings.push_back(DiagnosticFinding{
                "Security", "error", res.error_message,
                "Remove control characters/CRLF bytes or unsafe path/scheme inputs before retrying."
            });
            break;
        case StatusCode::DnsFailure:
            report.findings.push_back(DiagnosticFinding{
                "DNS", "error",
                "DNS resolution failed: " + res.error_message,
                "Check hostname spelling, local resolver connectivity, or test with --resolve / -4 / -6."
            });
            break;
        case StatusCode::ConnectFailure:
            report.findings.push_back(DiagnosticFinding{
                "TCP", "error",
                "TCP connection failed: " + res.error_message,
                "Verify destination port is listening, firewall/security group allows ingress, or inspect local server health."
            });
            break;
        case StatusCode::TlsFailure:
            report.findings.push_back(DiagnosticFinding{
                "TLS", "error",
                "TLS handshake or peer certificate validation failed: " + res.error_message,
                "Verify certificate SAN/CN, trust store (--cacert), or TLS >= 1.2 compatibility."
            });
            break;
        case StatusCode::ProxyFailure:
            report.findings.push_back(DiagnosticFinding{
                "Proxy", "error",
                "Proxy handshake or authentication failed: " + res.error_message,
                "Verify -x proxy URL, -U credentials, or --noproxy exclusions."
            });
            break;
        case StatusCode::Timeout:
            report.findings.push_back(DiagnosticFinding{
                "Performance", "error",
                "Transfer exceeded timeout threshold: " + res.error_message,
                "Increase --connect-timeout / -m or check upstream TTFB latency."
            });
            break;
        case StatusCode::ProtocolError:
            report.findings.push_back(DiagnosticFinding{
                "Protocol", "error",
                "Protocol framing or HTTP/2 stream error: " + res.error_message,
                "Retry with --http1.1 to isolate HTTP/2 proxy or server framing bugs."
            });
            break;
        case StatusCode::Ok:
            break;
        default:
            if (!res.error_message.empty()) {
                report.findings.push_back(DiagnosticFinding{
                    "Core", "error", res.error_message, "Inspect --trace output for low-level transfer events."
                });
            }
            break;
    }

    if (res.http_status == 401 || res.http_status == 403 || res.http_status == 407) {
        report.findings.push_back(DiagnosticFinding{
            "HTTP", "warning",
            "Endpoint rejected authorization/access with HTTP " + std::to_string(res.http_status),
            "Verify authorized credentials, token scope, or origin IP allowlist; PAX does not bypass access controls."
        });
    } else if (res.http_status == 429) {
        auto ra = res.find_header("Retry-After");
        report.findings.push_back(DiagnosticFinding{
            "HTTP", "warning",
            "Rate limited by upstream (HTTP 429)" + (ra ? ("; Retry-After=" + *ra) : ""),
            "Reduce concurrency (--parallel-max) or honor Retry-After backoff."
        });
    } else if (res.http_status >= 500) {
        report.findings.push_back(DiagnosticFinding{
            "HTTP", "error",
            "Upstream server error HTTP " + std::to_string(res.http_status),
            "Check upstream server logs or allow safe idempotent retries."
        });
    }

    // Security header audit for HTTP/HTTPS responses
    if (res.http_status > 0) {
        static constexpr const char* kSecurityHeaders[] = {
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy"
        };
        for (const char* name : kSecurityHeaders) {
            if (auto val = res.find_header(name)) {
                report.security_headers[name] = *val;
            }
        }

        // Transparent WAF / rate-limit / challenge signaling (authorized diagnostics only)
        if (auto cf_mitigated = res.find_header("cf-mitigated")) {
            report.waf_or_challenge_signals.push_back("cf-mitigated: " + *cf_mitigated);
        }
        if (auto cf_ray = res.find_header("cf-ray"); cf_ray && (res.http_status == 403 || res.http_status == 429 || res.http_status == 503)) {
            report.waf_or_challenge_signals.push_back("Cloudflare WAF/edge mitigation header present (cf-ray)");
        }
        if (auto server = res.find_header("server")) {
            const std::string low = to_lower_ascii(*server);
            if ((low.find("cloudflare") != std::string::npos ||
                 low.find("akamai") != std::string::npos ||
                 low.find("awselb") != std::string::npos) &&
                (res.http_status == 403 || res.http_status == 429)) {
                report.waf_or_challenge_signals.push_back("Edge/WAF server signature on restricted response: " + *server);
            }
        }
        if (auto ra = res.find_header("retry-after")) {
            report.waf_or_challenge_signals.push_back("Retry-After: " + *ra);
        }
    }

    if (res.timing.ttfb_us > 1'000'000 && res.ok()) {
        report.findings.push_back(DiagnosticFinding{
            "Performance", "info",
            "High TTFB detected (" + std::to_string(res.timing.ttfb_us / 1000) + " ms).",
            "Time spent waiting for server first byte exceeds 1s; backend compute or cold cache likely."
        });
    }

    return report;
}

} // namespace pax::diagnostics
