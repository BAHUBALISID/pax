#include "pax/cli.hpp"

#include <sstream>

namespace pax::cli {

std::string WriteOutFormatter::format(
    std::string_view pattern,
    const Request& req,
    const Response& res
) {
    (void)req;
    std::ostringstream oss;

    auto resolve_var = [&](std::string_view name) -> std::string {
        if (name == "http_code" || name == "response_code") {
            return std::to_string(res.http_status);
        }
        if (name == "url_effective") {
            return res.effective_url;
        }
        if (name == "http_version") {
            return res.http_version_used;
        }
        if (name == "remote_ip") {
            return res.remote_ip;
        }
        if (name == "remote_port") {
            return std::to_string(res.remote_port);
        }
        if (name == "num_redirects") {
            return std::to_string(res.redirect_count);
        }
        if (name == "size_download") {
            return std::to_string(res.bytes_downloaded);
        }
        if (name == "size_upload") {
            return std::to_string(res.bytes_uploaded);
        }
        if (name == "time_namelookup") {
            return std::to_string(static_cast<double>(res.timing.dns_us) / 1'000'000.0);
        }
        if (name == "time_connect") {
            return std::to_string(static_cast<double>(res.timing.connect_us) / 1'000'000.0);
        }
        if (name == "time_appconnect") {
            return std::to_string(static_cast<double>(res.timing.tls_us) / 1'000'000.0);
        }
        if (name == "time_pretransfer") {
            return std::to_string(static_cast<double>(res.timing.pretransfer_us) / 1'000'000.0);
        }
        if (name == "time_starttransfer") {
            return std::to_string(static_cast<double>(res.timing.ttfb_us) / 1'000'000.0);
        }
        if (name == "time_total") {
            return std::to_string(static_cast<double>(res.timing.total_us) / 1'000'000.0);
        }
        if (name == "speed_download") {
            const double sec = static_cast<double>(res.timing.total_us) / 1'000'000.0;
            const double bps = sec > 0.0 ? (static_cast<double>(res.bytes_downloaded) / sec) : 0.0;
            return std::to_string(bps);
        }
        if (name == "content_type") {
            return res.find_header("Content-Type").value_or("");
        }
        if (name == "errormsg") {
            return res.error_message;
        }
        if (name == "json") {
            return res.to_json_summary();
        }
        return "";
    };

    for (size_t i = 0; i < pattern.size(); ++i) {
        if (pattern[i] == '\\' && i + 1 < pattern.size()) {
            char next = pattern[i + 1];
            if (next == 'n') { oss << '\n'; ++i; continue; }
            if (next == 't') { oss << '\t'; ++i; continue; }
            if (next == 'r') { oss << '\r'; ++i; continue; }
        }
        if (pattern[i] == '%' && i + 1 < pattern.size() && pattern[i + 1] == '{') {
            const auto close = pattern.find('}', i + 2);
            if (close != std::string_view::npos) {
                const auto var_name = pattern.substr(i + 2, close - (i + 2));
                oss << resolve_var(var_name);
                i = close;
                continue;
            }
        }
        oss << pattern[i];
    }

    return oss.str();
}

} // namespace pax::cli
