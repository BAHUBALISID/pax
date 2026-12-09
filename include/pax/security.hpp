#pragma once

#include "pax/types.hpp"

#include <string>
#include <string_view>

namespace pax::security {

struct ParsedOrigin {
    std::string scheme;
    std::string host;
    int port = 0;
    bool valid = false;

    bool operator==(const ParsedOrigin& other) const noexcept {
        return valid && other.valid && scheme == other.scheme && host == other.host && port == other.port;
    }
};

class SecurityValidator {
public:
    /// Validates request URL syntax, scheme constraints, header injection (CRLF/null), and output path safety.
    [[nodiscard]] static Error validate_request(const Request& req, const RuntimeCapabilities* caps = nullptr);

    [[nodiscard]] static bool has_crlf_or_null(std::string_view value) noexcept;
    [[nodiscard]] static bool is_valid_header_name(std::string_view name) noexcept;
    [[nodiscard]] static Error validate_header(std::string_view name, std::string_view value);

    /// Validates URL format and extracts normalized (scheme, host, port).
    [[nodiscard]] static ParsedOrigin parse_origin(std::string_view url);
    [[nodiscard]] static bool is_sensitive_header(std::string_view name) noexcept;

    /// Redacts sensitive header values (Authorization, Cookie, API keys, tokens) for logs/traces/replay.
    [[nodiscard]] static std::string redact_header_value(std::string_view name, std::string_view value);

    /// Redacts embedded user:pass@ credentials from URLs before logging or replay persistence.
    [[nodiscard]] static std::string redact_url(std::string_view url);

    /// Redacts sensitive patterns inside arbitrary verbose/trace text lines.
    [[nodiscard]] static std::string redact_trace_line(std::string_view line);

    /// Derives a safe local filename for `-O` (`--remote-name`), stripping traversal and directory components.
    [[nodiscard]] static Result<std::string> derive_safe_remote_filename(std::string_view url);

    /// Parses and validates a `Content-Disposition` header filename for `-J` (`--remote-header-name`),
    /// stripping traversal (`..`), slashes, drive prefixes, and control bytes.
    [[nodiscard]] static Result<std::string> extract_safe_content_disposition_filename(std::string_view header_val);

    /// Returns true if moving from `from_url` to `to_url` crosses scheme/host/port origin boundaries.
    [[nodiscard]] static bool is_cross_origin_redirect(std::string_view from_url, std::string_view to_url);

    /// Returns true if moving from `https://` to `http://`.
    [[nodiscard]] static bool is_scheme_downgrade(std::string_view from_url, std::string_view to_url);

    /// Strips sensitive headers when crossing origin boundaries unless location_trusted is enabled.
    [[nodiscard]] static std::vector<Header> filter_redirect_headers(
        const std::vector<Header>& headers,
        std::string_view from_url,
        std::string_view to_url,
        bool location_trusted
    );

    /// Sets restrictive owner-only permissions (0600 on POSIX, ACL/readonly checks on Windows) for sensitive jars.
    [[nodiscard]] static bool harden_sensitive_file_permissions(const std::string& path);
};

} // namespace pax::security
