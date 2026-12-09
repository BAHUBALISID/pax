#include "pax/security.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <regex>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace pax::security {

namespace {

int default_port_for_scheme(std::string_view scheme) noexcept {
    if (scheme == "http" || scheme == "ws") return 80;
    if (scheme == "https" || scheme == "wss") return 443;
    if (scheme == "ftp") return 21;
    if (scheme == "ftps") return 990;
    if (scheme == "sftp" || scheme == "scp") return 22;
    if (scheme == "smtp") return 25;
    if (scheme == "smtps") return 465;
    if (scheme == "imap") return 143;
    if (scheme == "imaps") return 993;
    if (scheme == "pop3") return 110;
    if (scheme == "pop3s") return 995;
    if (scheme == "ldap") return 389;
    if (scheme == "ldaps") return 636;
    if (scheme == "mqtt") return 1883;
    if (scheme == "mqtts") return 8883;
    return 0;
}

bool is_tchar(unsigned char c) noexcept {
    if (std::isalnum(c)) return true;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

bool is_allowed_scheme(std::string_view scheme) noexcept {
    static constexpr std::string_view kSchemes[] = {
        "http", "https", "ws", "wss", "ftp", "ftps",
        "sftp", "scp", "smtp", "smtps", "imap", "imaps",
        "pop3", "pop3s", "ldap", "ldaps", "mqtt", "mqtts", "file"
    };
    for (auto s : kSchemes) {
        if (scheme == s) return true;
    }
    return false;
}

} // namespace

bool SecurityValidator::has_crlf_or_null(std::string_view value) noexcept {
    for (unsigned char c : value) {
        if (c == '\0' || c == '\r' || c == '\n') {
            return true;
        }
    }
    return false;
}

bool SecurityValidator::is_valid_header_name(std::string_view name) noexcept {
    if (name.empty()) return false;
    for (unsigned char c : name) {
        if (!is_tchar(c)) return false;
    }
    return true;
}

Error SecurityValidator::validate_header(std::string_view name, std::string_view value) {
    if (!is_valid_header_name(name)) {
        return {StatusCode::SecurityViolation,
                "Invalid HTTP header field name rejected (must conform to RFC 9110 token syntax)",
                "ValidateInput",
                0};
    }
    if (has_crlf_or_null(value)) {
        return {StatusCode::SecurityViolation,
                "Header injection attempt detected: CR, LF, or NUL bytes are forbidden in header values",
                "ValidateInput",
                0};
    }
    return {};
}

ParsedOrigin SecurityValidator::parse_origin(std::string_view url) {
    ParsedOrigin out;
    if (url.empty()) return out;

    const auto scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos || scheme_end == 0) {
        return out;
    }

    for (size_t i = 0; i < scheme_end; ++i) {
        const unsigned char c = static_cast<unsigned char>(url[i]);
        if (!(std::isalnum(c) || c == '+' || c == '-' || c == '.')) {
            return out;
        }
    }

    out.scheme = to_lower_ascii(url.substr(0, scheme_end));
    if (out.scheme == "file") {
        out.host = "localhost";
        out.port = 0;
        out.valid = true;
        return out;
    }

    const size_t auth_start = scheme_end + 3;
    size_t auth_end = url.find_first_of("/?#", auth_start);
    if (auth_end == std::string_view::npos) auth_end = url.size();
    std::string_view authority = url.substr(auth_start, auth_end - auth_start);
    if (authority.empty()) return out;

    const auto at_pos = authority.rfind('@');
    if (at_pos != std::string_view::npos) {
        authority = authority.substr(at_pos + 1);
    }
    if (authority.empty()) return out;

    if (authority.front() == '[') {
        const auto close_bracket = authority.find(']');
        if (close_bracket == std::string_view::npos) return out;
        out.host = to_lower_ascii(authority.substr(0, close_bracket + 1));
        if (close_bracket + 1 < authority.size()) {
            if (authority[close_bracket + 1] != ':') return out;
            auto port_sv = authority.substr(close_bracket + 2);
            if (port_sv.empty()) return out;
            int p = 0;
            for (unsigned char c : port_sv) {
                if (!std::isdigit(c)) return out;
                p = p * 10 + (c - '0');
                if (p > 65535) return out;
            }
            out.port = p;
        }
    } else {
        const auto colon_pos = authority.rfind(':');
        if (colon_pos != std::string_view::npos) {
            out.host = to_lower_ascii(authority.substr(0, colon_pos));
            auto port_sv = authority.substr(colon_pos + 1);
            if (port_sv.empty()) return out;
            int p = 0;
            for (unsigned char c : port_sv) {
                if (!std::isdigit(c)) return out;
                p = p * 10 + (c - '0');
                if (p > 65535) return out;
            }
            out.port = p;
        } else {
            out.host = to_lower_ascii(authority);
        }
    }

    if (out.host.empty()) return out;
    if (out.port == 0) {
        out.port = default_port_for_scheme(out.scheme);
    }
    out.valid = true;
    return out;
}

Error SecurityValidator::validate_request(const Request& req, const RuntimeCapabilities* caps) {
    if (req.url.empty()) {
        return {StatusCode::InvalidArgument, "Target URL must not be empty", "ValidateInput", 0};
    }

    for (unsigned char c : req.url) {
        if (c < 0x20 || c == 0x7f || c == ' ') {
            return {StatusCode::SecurityViolation,
                    "URL contains control characters or unencoded whitespace",
                    "ValidateInput",
                    0};
        }
    }

    if (req.url.find("://") == std::string::npos) {
        return {StatusCode::InvalidArgument,
                "URL must specify a valid scheme (e.g., https://example.com)",
                "ValidateInput",
                0};
    }

    const ParsedOrigin origin = parse_origin(req.url);
    if (!origin.valid) {
        return {StatusCode::InvalidArgument, "Malformed target URL authority or port", "ValidateInput", 0};
    }

    if (!is_allowed_scheme(origin.scheme)) {
        return {StatusCode::SecurityViolation,
                "Disallowed or unknown URI scheme: " + origin.scheme,
                "ValidateInput",
                0};
    }

    if (caps != nullptr && !caps->protocols.empty() && !caps->supports_protocol(origin.scheme)) {
        return {StatusCode::Unsupported,
                "Protocol '" + origin.scheme + "' is not enabled in the active transport build",
                "ValidateInput",
                0};
    }

    if (!req.method.empty()) {
        if (has_crlf_or_null(req.method) || !is_valid_header_name(req.method)) {
            return {StatusCode::SecurityViolation,
                    "Invalid HTTP method token rejected",
                    "ValidateInput",
                    0};
        }
    }

    for (const auto& h : req.headers) {
        if (auto err = validate_header(h.name, h.value); !err.ok()) {
            return err;
        }
    }

    if (req.user_agent && has_crlf_or_null(*req.user_agent)) {
        return {StatusCode::SecurityViolation,
                "Invalid User-Agent header contains CR/LF/NUL",
                "ValidateInput",
                0};
    }
    if (req.referer && has_crlf_or_null(*req.referer)) {
        return {StatusCode::SecurityViolation,
                "Invalid Referer header contains CR/LF/NUL",
                "ValidateInput",
                0};
    }

    if (req.remote_name) {
        auto fname = derive_safe_remote_filename(req.url);
        if (!fname.ok()) return fname.error;
    }

    if (!req.proxy.url.empty() && has_crlf_or_null(req.proxy.url)) {
        return {StatusCode::SecurityViolation, "Invalid proxy URL contains CR/LF/NUL", "ValidateInput", 0};
    }

    return {};
}

bool SecurityValidator::is_sensitive_header(std::string_view name) noexcept {
    const std::string lower = to_lower_ascii(trim_ascii(name));
    return lower == "authorization" ||
           lower == "proxy-authorization" ||
           lower == "cookie" ||
           lower == "set-cookie" ||
           lower == "x-api-key" ||
           lower == "x-auth-token" ||
           lower == "api-key" ||
           lower == "x-access-token" ||
           lower == "x-csrf-token";
}

std::string SecurityValidator::redact_header_value(std::string_view name, std::string_view value) {
    if (is_sensitive_header(name)) {
        return "[REDACTED]";
    }
    return std::string(value);
}

std::string SecurityValidator::redact_url(std::string_view url) {
    const auto scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) {
        return std::string(url);
    }
    const size_t auth_start = scheme_end + 3;
    size_t auth_end = url.find_first_of("/?#", auth_start);
    if (auth_end == std::string_view::npos) auth_end = url.size();

    std::string_view authority = url.substr(auth_start, auth_end - auth_start);
    const auto at_pos = authority.rfind('@');
    if (at_pos == std::string_view::npos) {
        return std::string(url);
    }

    std::string out;
    out.reserve(url.size());
    out.append(url.substr(0, auth_start));
    out.append("[REDACTED]@");
    out.append(authority.substr(at_pos + 1));
    out.append(url.substr(auth_end));
    return out;
}

namespace {
std::string redact_single_trace_line(std::string s) {
    const auto colon = s.find(':');
    if (colon != std::string::npos) {
        std::string_view maybe_name = std::string_view(s).substr(0, colon);
        std::string trimmed = trim_ascii(maybe_name);
        if (trimmed.rfind("> ", 0) == 0 || trimmed.rfind("< ", 0) == 0 || trimmed.rfind("* ", 0) == 0) {
            trimmed = trim_ascii(std::string_view(trimmed).substr(2));
        }
        if (SecurityValidator::is_sensitive_header(trimmed)) {
            return s.substr(0, colon + 1) + " [REDACTED]";
        }
    }
    static const std::regex url_creds_re(R"((https?|ftp|ftps|ws|wss|sftp)://[^/\s:@]+:[^/\s@]+@)",
                                         std::regex::icase);
    return std::regex_replace(s, url_creds_re, "$1://[REDACTED]@");
}
} // namespace

std::string SecurityValidator::redact_trace_line(std::string_view line) {
    if (line.find('\n') == std::string_view::npos) {
        return redact_single_trace_line(std::string(line));
    }
    std::string result;
    result.reserve(line.size());
    size_t pos = 0;
    while (pos <= line.size()) {
        const auto nl = line.find('\n', pos);
        const size_t end = (nl == std::string_view::npos) ? line.size() : nl;
        std::string sub(line.substr(pos, end - pos));
        const bool had_cr = !sub.empty() && sub.back() == '\r';
        if (had_cr) sub.pop_back();
        result.append(redact_single_trace_line(std::move(sub)));
        if (had_cr) result.push_back('\r');
        if (nl == std::string_view::npos) break;
        result.push_back('\n');
        pos = nl + 1;
    }
    return result;
}

Result<std::string> SecurityValidator::derive_safe_remote_filename(std::string_view url) {
    const auto scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) {
        return Result<std::string>::failure(StatusCode::InvalidArgument, "Invalid URL for remote filename");
    }
    const size_t path_search_start = scheme_end + 3;
    const auto first_slash = url.find('/', path_search_start);
    if (first_slash == std::string_view::npos) {
        return Result<std::string>::failure(
            StatusCode::InvalidArgument, "Remote URL has no path component for -O/--remote-name");
    }

    std::string_view path_part = url.substr(first_slash);
    const auto qm = path_part.find_first_of("?#");
    if (qm != std::string_view::npos) {
        path_part = path_part.substr(0, qm);
    }

    const auto last_slash = path_part.rfind('/');
    if (last_slash == std::string_view::npos || last_slash + 1 >= path_part.size()) {
        return Result<std::string>::failure(
            StatusCode::InvalidArgument, "Remote file name has zero length for -O/--remote-name");
    }

    std::string candidate(path_part.substr(last_slash + 1));
    if (candidate == "." || candidate == ".." ||
        candidate.find('\\') != std::string::npos ||
        candidate.find(':') != std::string::npos ||
        has_crlf_or_null(candidate)) {
        return Result<std::string>::failure(
            StatusCode::SecurityViolation,
            "Unsafe remote filename rejected to prevent path traversal");
    }

    std::filesystem::path p(candidate);
    std::string base = p.filename().string();
    if (base.empty() || base == "." || base == "..") {
        return Result<std::string>::failure(
            StatusCode::SecurityViolation, "Invalid sanitized remote filename");
    }
    return Result<std::string>::success(std::move(base));
}

Result<std::string> SecurityValidator::extract_safe_content_disposition_filename(std::string_view header_val) {
    if (header_val.empty()) {
        return Result<std::string>::failure(StatusCode::InvalidArgument, "Empty Content-Disposition header");
    }
    const std::string lower = to_lower_ascii(header_val);
    std::string extracted;

    auto extract_param = [&](std::string_view key) -> std::string {
        const size_t pos = lower.find(key);
        if (pos == std::string::npos) return {};
        size_t val_start = pos + key.size();
        while (val_start < header_val.size() && std::isspace(static_cast<unsigned char>(header_val[val_start]))) {
            ++val_start;
        }
        if (val_start >= header_val.size()) return {};
        if (header_val[val_start] == '"') {
            ++val_start;
            const size_t q = header_val.find('"', val_start);
            if (q == std::string_view::npos) return {};
            return std::string(header_val.substr(val_start, q - val_start));
        }
        size_t end = header_val.find(';', val_start);
        if (end == std::string_view::npos) end = header_val.size();
        return trim_ascii(header_val.substr(val_start, end - val_start));
    };

    extracted = extract_param("filename*=");
    if (!extracted.empty()) {
        // Handle RFC 5987 charset''encoded_name
        const auto quote2 = extracted.find("''");
        if (quote2 != std::string::npos) {
            extracted = extracted.substr(quote2 + 2);
        }
        std::string decoded;
        for (size_t i = 0; i < extracted.size(); ++i) {
            if (extracted[i] == '%' && i + 2 < extracted.size() &&
                std::isxdigit(static_cast<unsigned char>(extracted[i + 1])) &&
                std::isxdigit(static_cast<unsigned char>(extracted[i + 2]))) {
                auto hex = [](char c) -> int {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                    return c - 'A' + 10;
                };
                decoded.push_back(static_cast<char>((hex(extracted[i + 1]) << 4) | hex(extracted[i + 2])));
                i += 2;
            } else {
                decoded.push_back(extracted[i]);
            }
        }
        extracted = std::move(decoded);
    } else {
        extracted = extract_param("filename=");
    }

    if (extracted.empty() || extracted == "." || extracted == ".." ||
        extracted.find('/') != std::string::npos ||
        extracted.find('\\') != std::string::npos ||
        extracted.find(':') != std::string::npos ||
        has_crlf_or_null(extracted)) {
        return Result<std::string>::failure(
            StatusCode::SecurityViolation,
            "Unsafe Content-Disposition filename rejected to prevent path traversal");
    }
    return Result<std::string>::success(std::move(extracted));
}

bool SecurityValidator::is_cross_origin_redirect(std::string_view from_url, std::string_view to_url) {
    const auto a = parse_origin(from_url);
    const auto b = parse_origin(to_url);
    if (!a.valid || !b.valid) return true;
    return !(a == b);
}

bool SecurityValidator::is_scheme_downgrade(std::string_view from_url, std::string_view to_url) {
    const auto a = parse_origin(from_url);
    const auto b = parse_origin(to_url);
    if (!a.valid || !b.valid) return true;
    return (a.scheme == "https" && b.scheme == "http") ||
           (a.scheme == "wss" && b.scheme == "ws") ||
           (a.scheme == "ftps" && b.scheme == "ftp");
}

std::vector<Header> SecurityValidator::filter_redirect_headers(
    const std::vector<Header>& headers,
    std::string_view from_url,
    std::string_view to_url,
    bool location_trusted
) {
    const bool cross_origin = is_cross_origin_redirect(from_url, to_url);
    const bool downgrade = is_scheme_downgrade(from_url, to_url);

    if (!cross_origin && !downgrade) {
        return headers;
    }

    std::vector<Header> filtered;
    filtered.reserve(headers.size());
    for (const auto& h : headers) {
        const std::string lower = to_lower_ascii(trim_ascii(h.name));
        if (lower == "cookie") {
            continue;
        }
        if (lower == "authorization" || lower == "proxy-authorization") {
            if (downgrade || !location_trusted) {
                continue;
            }
        }
        filtered.push_back(h);
    }
    return filtered;
}

bool SecurityValidator::harden_sensitive_file_permissions(const std::string& path) {
    if (path.empty()) return false;
#ifndef _WIN32
    return ::chmod(path.c_str(), S_IRUSR | S_IWUSR) == 0;
#else
    std::error_code ec;
    std::filesystem::permissions(
        path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace,
        ec
    );
    return !ec;
#endif
}

} // namespace pax::security
