#include "pax/types.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace pax {

const char* status_code_name(StatusCode code) noexcept {
    switch (code) {
        case StatusCode::Ok: return "OK";
        case StatusCode::InvalidArgument: return "INVALID_ARGUMENT";
        case StatusCode::SecurityViolation: return "SECURITY_VIOLATION";
        case StatusCode::DnsFailure: return "DNS_FAILURE";
        case StatusCode::ConnectFailure: return "CONNECT_FAILURE";
        case StatusCode::TlsFailure: return "TLS_FAILURE";
        case StatusCode::ProxyFailure: return "PROXY_FAILURE";
        case StatusCode::Timeout: return "TIMEOUT";
        case StatusCode::ProtocolError: return "PROTOCOL_ERROR";
        case StatusCode::Unsupported: return "UNSUPPORTED";
        case StatusCode::Cancelled: return "CANCELLED";
        case StatusCode::IoError: return "IO_ERROR";
        case StatusCode::InternalError: return "INTERNAL_ERROR";
    }
    return "UNKNOWN";
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string trim_ascii(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return std::string(s.substr(start, end - start));
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string ExecutionGraphData::to_human_string() const {
    std::ostringstream oss;
    oss << "Execution Graph (" << request_id << "):\n";
    for (const auto& n : nodes) {
        oss << "  [attempt " << n.attempt << "] "
            << n.stage << " -> " << n.status
            << " (" << n.duration_us << " us)";
        if (!n.detail.empty()) {
            oss << " : " << n.detail;
        }
        oss << "\n";
    }
    return oss.str();
}

std::string ExecutionGraphData::to_json() const {
    std::ostringstream oss;
    oss << "{\"request_id\":\"" << json_escape(request_id) << "\",\"nodes\":[";
    for (size_t i = 0; i < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if (i > 0) oss << ',';
        oss << "{\"stage\":\"" << json_escape(n.stage) << "\","
            << "\"status\":\"" << json_escape(n.status) << "\","
            << "\"duration_us\":" << n.duration_us << ","
            << "\"attempt\":" << n.attempt << ","
            << "\"detail\":\"" << json_escape(n.detail) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

std::string DiagnosticReport::to_human_string() const {
    std::ostringstream oss;
    oss << "=== PAX Diagnostic Report ===\n";
    oss << "Overall Status: " << (success ? "HEALTHY" : "ISSUE DETECTED") << "\n";
    if (!intelligence_notes.empty()) {
        oss << "\nIntelligence Engine Decisions:\n";
        for (const auto& note : intelligence_notes) {
            oss << "  - " << note << "\n";
        }
    }
    if (!findings.empty()) {
        oss << "\nFindings:\n";
        for (const auto& f : findings) {
            oss << "  [" << f.severity << "] (" << f.category << ") " << f.summary << "\n";
            if (!f.recommendation.empty()) {
                oss << "     Action: " << f.recommendation << "\n";
            }
        }
    }
    if (!waf_or_challenge_signals.empty()) {
        oss << "\nWAF / Challenge Signals Observed:\n";
        for (const auto& sig : waf_or_challenge_signals) {
            oss << "  - " << sig << "\n";
        }
    }
    if (!security_headers.empty()) {
        oss << "\nSecurity Header Posture:\n";
        for (const auto& [k, v] : security_headers) {
            oss << "  - " << k << ": " << v << "\n";
        }
    }
    return oss.str();
}

std::string DiagnosticReport::to_json() const {
    std::ostringstream oss;
    oss << "{\"success\":" << (success ? "true" : "false") << ",\"findings\":[";
    for (size_t i = 0; i < findings.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "{\"category\":\"" << json_escape(findings[i].category) << "\","
            << "\"severity\":\"" << json_escape(findings[i].severity) << "\","
            << "\"summary\":\"" << json_escape(findings[i].summary) << "\","
            << "\"recommendation\":\"" << json_escape(findings[i].recommendation) << "\"}";
    }
    oss << "],\"intelligence_notes\":[";
    for (size_t i = 0; i < intelligence_notes.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "\"" << json_escape(intelligence_notes[i]) << "\"";
    }
    oss << "],\"waf_or_challenge_signals\":[";
    for (size_t i = 0; i < waf_or_challenge_signals.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "\"" << json_escape(waf_or_challenge_signals[i]) << "\"";
    }
    oss << "],\"security_headers\":{";
    size_t idx = 0;
    for (const auto& [k, v] : security_headers) {
        if (idx++ > 0) oss << ',';
        oss << "\"" << json_escape(k) << "\":\"" << json_escape(v) << "\"";
    }
    oss << "}}";
    return oss.str();
}

std::optional<std::string> Response::find_header(std::string_view name) const {
    const std::string target = to_lower_ascii(name);
    for (auto it = headers.rbegin(); it != headers.rend(); ++it) {
        if (to_lower_ascii(it->name) == target) {
            return it->value;
        }
    }
    return std::nullopt;
}

std::string Response::body_as_string() const {
    return std::string(reinterpret_cast<const char*>(body.data()), body.size());
}

std::string Response::to_json_summary() const {
    std::ostringstream oss;
    oss << "{"
        << "\"status\":\"" << status_code_name(status) << "\","
        << "\"status_code\":" << static_cast<int>(status) << ","
        << "\"http_code\":" << http_status << ","
        << "\"http_connect\":" << connect_code << ","
        << "\"http_version\":\"" << json_escape(http_version_used) << "\","
        << "\"method\":\"" << json_escape(effective_method) << "\","
        << "\"scheme\":\"" << json_escape(scheme_used) << "\","
        << "\"url_effective\":\"" << json_escape(effective_url) << "\","
        << "\"redirect_url\":\"" << json_escape(redirect_url) << "\","
        << "\"remote_ip\":\"" << json_escape(remote_ip) << "\","
        << "\"remote_port\":" << remote_port << ","
        << "\"local_ip\":\"" << json_escape(local_ip) << "\","
        << "\"local_port\":" << local_port << ","
        << "\"num_connects\":" << num_connects << ","
        << "\"num_headers\":" << headers.size() << ","
        << "\"num_redirects\":" << redirect_count << ","
        << "\"ssl_verify_result\":" << ssl_verify_result << ","
        << "\"size_download\":" << bytes_downloaded << ","
        << "\"size_upload\":" << bytes_uploaded << ","
        << "\"size_header\":" << size_header << ","
        << "\"size_request\":" << size_request << ","
        << "\"time_namelookup\":" << (timing.dns_us / 1000000.0) << ","
        << "\"time_connect\":" << (timing.connect_us / 1000000.0) << ","
        << "\"time_appconnect\":" << (timing.tls_us / 1000000.0) << ","
        << "\"time_pretransfer\":" << (timing.pretransfer_us / 1000000.0) << ","
        << "\"time_redirect\":" << (timing.redirect_us / 1000000.0) << ","
        << "\"time_starttransfer\":" << (timing.ttfb_us / 1000000.0) << ","
        << "\"time_total\":" << (timing.total_us / 1000000.0) << ","
        << "\"error_message\":\"" << json_escape(error_message) << "\""
        << "}";
    return oss.str();
}

bool RuntimeCapabilities::supports_protocol(std::string_view scheme) const {
    const std::string lower = to_lower_ascii(scheme);
    for (const auto& p : protocols) {
        if (to_lower_ascii(p) == lower) {
            return true;
        }
    }
    return false;
}

std::string RuntimeCapabilities::to_json() const {
    std::ostringstream oss;
    oss << "{"
        << "\"pax_version\":\"" << json_escape(pax_version) << "\","
        << "\"curl_version\":\"" << json_escape(curl_version) << "\","
        << "\"ssl_version\":\"" << json_escape(ssl_version) << "\","
        << "\"features\":{"
        << "\"http2\":" << (http2 ? "true" : "false") << ","
        << "\"http3\":" << (http3 ? "true" : "false") << ","
        << "\"ipv6\":" << (ipv6 ? "true" : "false") << ","
        << "\"async_dns\":" << (async_dns ? "true" : "false") << ","
        << "\"libz\":" << (libz ? "true" : "false") << ","
        << "\"brotli\":" << (brotli ? "true" : "false") << ","
        << "\"zstd\":" << (zstd ? "true" : "false") << ","
        << "\"libssh2\":" << (libssh2 ? "true" : "false")
        << "},\"protocols\":[";
    for (size_t i = 0; i < protocols.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "\"" << json_escape(protocols[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

std::string RuntimeCapabilities::to_human_string() const {
    std::ostringstream oss;
    oss << "pax " << pax_version << " (Smart Optimized Networking)\n";
    oss << "Transport Backend: libcurl/" << curl_version << "\n";
    oss << "TLS Backend: " << (ssl_version.empty() ? "none" : ssl_version) << "\n";
    oss << "Features: "
        << (http2 ? "HTTP2 " : "")
        << (http3 ? "HTTP3 " : "")
        << (ipv6 ? "IPv6 " : "")
        << (async_dns ? "AsynchDNS " : "")
        << (libz ? "libz " : "")
        << (brotli ? "brotli " : "")
        << (zstd ? "zstd " : "")
        << (libssh2 ? "libssh2 " : "") << "\n";
    oss << "Protocols:";
    for (const auto& p : protocols) {
        oss << " " << p;
    }
    oss << "\n";
    return oss.str();
}

} // namespace pax
