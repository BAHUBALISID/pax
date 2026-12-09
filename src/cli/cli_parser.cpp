#include "pax/cli.hpp"
#include "pax/security.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace pax::cli {

namespace {

std::string url_encode(std::string_view input) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(input.size() * 3);
    for (unsigned char c : input) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else if (c == ' ') {
            out += "%20";
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        }
    }
    return out;
}

std::optional<int64_t> parse_rate_bytes_per_sec(std::string_view s) {
    if (s.empty()) return std::nullopt;
    std::string num(s);
    int64_t mult = 1;
    char last = static_cast<char>(std::tolower(static_cast<unsigned char>(num.back())));
    if (!std::isdigit(static_cast<unsigned char>(last))) {
        num.pop_back();
        if (last == 'k') mult = 1024;
        else if (last == 'm') mult = 1024 * 1024;
        else if (last == 'g') mult = 1024LL * 1024LL * 1024LL;
        else return std::nullopt;
    }
    try {
        const double val = std::stod(num);
        if (val < 0.0) return std::nullopt;
        return static_cast<int64_t>(val * static_cast<double>(mult));
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<int64_t> parse_seconds_to_ms(std::string_view s) {
    try {
        const double val = std::stod(std::string(s));
        if (val < 0.0) return std::nullopt;
        return static_cast<int64_t>(val * 1000.0);
    } catch (...) {
        return std::nullopt;
    }
}

Result<std::vector<uint8_t>> read_file_or_literal_data(std::string_view raw, bool interpret_at) {
    if (interpret_at && !raw.empty() && raw.front() == '@') {
        const std::string path(raw.substr(1));
        if (path == "-") {
            std::ostringstream ss;
            ss << std::cin.rdbuf();
            std::string s = ss.str();
            return Result<std::vector<uint8_t>>::success(std::vector<uint8_t>(s.begin(), s.end()));
        }
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs) {
            return Result<std::vector<uint8_t>>::failure(StatusCode::IoError, "Unable to read data file: " + path);
        }
        std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        return Result<std::vector<uint8_t>>::success(std::move(data));
    }
    return Result<std::vector<uint8_t>>::success(std::vector<uint8_t>(raw.begin(), raw.end()));
}

void append_body_data(Request& req, const std::vector<uint8_t>& chunk) {
    if (req.has_explicit_body && !req.body.empty()) {
        req.body.push_back('&');
    }
    req.body.insert(req.body.end(), chunk.begin(), chunk.end());
    req.has_explicit_body = true;
}

bool parse_header_line(std::string_view raw, Header& out_hdr) {
    const auto colon = raw.find(':');
    if (colon != std::string_view::npos) {
        out_hdr.name = trim_ascii(raw.substr(0, colon));
        out_hdr.value = trim_ascii(raw.substr(colon + 1));
        return !out_hdr.name.empty();
    }
    const auto semi = raw.find(';');
    if (semi != std::string_view::npos) {
        out_hdr.name = trim_ascii(raw.substr(0, semi));
        out_hdr.value = "";
        return !out_hdr.name.empty();
    }
    return false;
}

FormPart parse_form_part(std::string_view expr) {
    FormPart part;
    const auto eq = expr.find('=');
    if (eq == std::string_view::npos) {
        part.name = std::string(expr);
        return part;
    }
    part.name = std::string(expr.substr(0, eq));
    std::string_view rest = expr.substr(eq + 1);

    // Split optional `;type=...;filename=...` metadata
    std::vector<std::string_view> segments;
    size_t start = 0;
    while (start <= rest.size()) {
        auto semi = rest.find(';', start);
        if (semi == std::string_view::npos) {
            segments.push_back(rest.substr(start));
            break;
        }
        segments.push_back(rest.substr(start, semi - start));
        start = semi + 1;
    }
    std::string_view main_val = segments.empty() ? std::string_view{} : segments[0];
    if (!main_val.empty() && main_val.front() == '@') {
        part.is_file = true;
        part.file_path = std::string(main_val.substr(1));
    } else {
        part.value = std::string(main_val);
    }
    for (size_t i = 1; i < segments.size(); ++i) {
        auto seg = trim_ascii(segments[i]);
        if (seg.rfind("type=", 0) == 0) {
            part.content_type = seg.substr(5);
        } else if (seg.rfind("filename=", 0) == 0) {
            part.filename = seg.substr(9);
        }
    }
    return part;
}

void split_userpass(std::string_view raw, std::string& user, std::string& pass) {
    const auto colon = raw.find(':');
    if (colon == std::string_view::npos) {
        user = std::string(raw);
        pass.clear();
    } else {
        user = std::string(raw.substr(0, colon));
        pass = std::string(raw.substr(colon + 1));
    }
}

std::string normalize_url_input(std::string_view url) {
    if (url.find("://") == std::string_view::npos && url.find(':') == std::string_view::npos) {
        return "http://" + std::string(url);
    }
    return std::string(url);
}

std::vector<std::string> discover_rc_args(const std::vector<std::string>& cli_args) {
    for (const auto& a : cli_args) {
        if (a == "-q" || a == "--disable") {
            return {};
        }
    }
    std::vector<std::string> candidates;
    if (const char* pax_home = std::getenv("PAX_HOME")) {
        candidates.push_back(std::string(pax_home) + "/.paxrc");
    }
    if (const char* home = std::getenv("HOME")) {
        candidates.push_back(std::string(home) + "/.paxrc");
        candidates.push_back(std::string(home) + "/.curlrc");
    }
#ifdef _WIN32
    if (const char* profile = std::getenv("USERPROFILE")) {
        candidates.push_back(std::string(profile) + "\\.paxrc");
        candidates.push_back(std::string(profile) + "\\.curlrc");
    }
#endif
    for (const auto& path : candidates) {
        if (std::filesystem::exists(path)) {
            auto parsed = ArgParser::parse_config_file(path);
            if (parsed.ok()) return *parsed.value;
        }
    }
    return {};
}

} // namespace

std::string ArgParser::help_text() {
    return R"(PAX — Smart Optimized Networking (Less Configuration. More Performance.)

Usage: pax [options...] <url...>

Every transfer automatically uses the active PAX Intelligence Engine
(connection pooling, HTTP/2 multiplexing, TLS >= 1.2 verification,
DNS cache sharing, compression negotiation, and idempotent transient retries).

Common curl-Compatible Options:
  -X, --request <method>        Custom request method (GET, POST, PUT, DELETE, ...)
  -G, --get                     Put -d data into URL query string and use GET
  -I, --head                    Fetch headers only (HEAD)
  -i, --include                 Include response status and headers in output
  -H, --header <header/@file>   Pass custom header(s) to server
  -d, --data <data>             Send POST data (@file or @- supported)
      --data-raw <data>         Send literal data (without @ interpretation)
      --data-binary <data>      Send exact binary data (@file preserved as-is)
      --data-urlencode <data>   URL-encode data parameter
      --json <data>             Send JSON payload + Content-Type/Accept headers
  -F, --form <name=content>     Multipart form upload (@file;type=...;filename=...)
  -T, --upload-file <file>      Upload local file via PUT
  -L, --location                Follow HTTP 3xx redirects (origin-safe auth strip)
      --location-trusted        Forward credentials across redirect origins
      --max-redirs <num>        Maximum redirect hops (default 50)
  -k, -sk, --insecure           Allow insecure TLS server certs for local debugging
      --cacert <file>           Custom CA certificate bundle
      --cert <file>             Client mTLS certificate
      --key <file>              Client mTLS private key
      --tlsv1.2 / --tlsv1.3     Enforce minimum TLS version
  -u, --user <user:pass>        Server authentication credentials
      --oauth2-bearer <token>   Bearer token authorization
  -x, --proxy <url>             Use HTTP/HTTPS/SOCKS proxy
  -U, --proxy-user <user:pass>  Proxy credentials
      --noproxy <hosts>         Comma-separated hosts bypassing proxy
  -b, --cookie <data|file>      Send cookies or load cookie file
  -c, --cookie-jar <file>       Persist cookies to secure owner-only file
  -o, --output <file>           Write response body to file
  -O, --remote-name             Write to sanitized remote filename in cwd
  -r, --range <range>           Byte range request
  -C, --continue-at <off|->     Resume transfer offset
  -A, --user-agent <agent>      Explicit User-Agent header
  -e, --referer <url>           Referer URL (;auto supported)
  -s, --silent                  Mute progress/errors unless -S given
  -S, --show-error              Show errors even with -s
  -v, --verbose                 Verbose redacted protocol interaction log
  -f, --fail                    Fail with non-zero exit code on HTTP >= 400
  -w, --write-out <format>      Print formatted metrics (%{http_code}, %{json}, ...)
  -m, --max-time <seconds>      Total transfer timeout
      --connect-timeout <sec>   Connection timeout
      --retry <num>             Max retries on transient errors
      --retry-delay <sec>       Delay between retries
      --retry-max-time <sec>    Max time budget for retries
  -Z, --parallel                Fetch multiple URLs concurrently
      --parallel-max <num>      Maximum concurrent transfers (default 50)
      --limit-rate <speed>      Throttle bandwidth (e.g. 500K, 2M)
      --compressed / --no-compressed
      --http1.1 / --http2 / --http3
  -4, --ipv4 / -6, --ipv6       Force IPv4 or IPv6
      --resolve <host:port:ip>  Override DNS resolution
  -K, --config <file>           Read arguments from config file
      --next                    Reset options for next request
      --trace <file>            Write redacted full protocol trace log

PAX Intelligence, Diagnostics & Lab Tools:
      --diagnose                Emit root-cause Failure & Security Header report
      --graph                   Print stage-by-stage Execution Graph timings
      --record <cassette.json>  Record redacted exchange to Replay Lab cassette
      --replay <cassette.json>  Deterministically replay saved cassette offline
      --diff                    Compare two URLs (or --replay vs live URL)
      --benchmark               Run repeatable latency/throughput benchmark
      --benchmark-runs <N>      Number of measured benchmark iterations (default 10)
      --compare-curl            Compare benchmark directly against local curl binary
      --plugin <shared_lib>     Load pax_plugin_v1 dynamic plugin
      --capabilities            Print runtime protocols, TLS, HTTP2/3 capabilities
      --metrics-json            Print engine aggregate metrics JSON
      --ndjson                  Emit structured NDJSON telemetry line to stderr
  -h, --help                    Display this help message
  -V, --version                 Display PAX version and linked libraries
)";
}

Result<std::vector<std::string>> ArgParser::parse_config_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) {
        return Result<std::vector<std::string>>::failure(
            StatusCode::IoError, "Unable to open config file: " + path);
    }

    std::vector<std::string> tokens;
    std::string line;
    while (std::getline(ifs, line)) {
        std::string trimmed = trim_ascii(line);
        if (trimmed.empty() || trimmed.front() == '#') continue;

        // Parse KEY [=|:| ] VALUE supporting quoted values
        std::string key;
        std::string val;
        bool has_val = false;

        if (trimmed.front() == '-') {
            // Standard CLI form on config line
            std::istringstream iss(trimmed);
            std::string tok;
            while (iss >> tok) tokens.push_back(tok);
            continue;
        }

        size_t i = 0;
        while (i < trimmed.size() && !std::isspace(static_cast<unsigned char>(trimmed[i])) &&
               trimmed[i] != '=' && trimmed[i] != ':') {
            key.push_back(trimmed[i++]);
        }
        while (i < trimmed.size() && (std::isspace(static_cast<unsigned char>(trimmed[i])) ||
               trimmed[i] == '=' || trimmed[i] == ':')) {
            ++i;
        }
        if (i < trimmed.size()) {
            has_val = true;
            if (trimmed[i] == '"' || trimmed[i] == '\'') {
                const char quote = trimmed[i++];
                while (i < trimmed.size() && trimmed[i] != quote) {
                    if (trimmed[i] == '\\' && i + 1 < trimmed.size()) ++i;
                    val.push_back(trimmed[i++]);
                }
            } else {
                val = trim_ascii(std::string_view(trimmed).substr(i));
            }
        }

        if (!key.empty()) {
            tokens.push_back((key.size() == 1 ? "-" : "--") + key);
            if (has_val) tokens.push_back(val);
        }
    }
    return Result<std::vector<std::string>>::success(std::move(tokens));
}

CliOptions ArgParser::parse(const std::vector<std::string>& raw_args, bool load_default_rc) {
    CliOptions opts;
    std::vector<std::string> args;
    if (load_default_rc) {
        auto rc_args = discover_rc_args(raw_args);
        args.insert(args.end(), rc_args.begin(), rc_args.end());
    }
    args.insert(args.end(), raw_args.begin(), raw_args.end());

    Request current;
    std::vector<Request> completed_sections;
    std::vector<std::string> pending_urls;
    bool json_mode = false;
    bool next_section_after_empty = false;

    auto flush_section = [&]() {
        if (pending_urls.empty()) {
            if (!current.url.empty()) {
                completed_sections.push_back(current);
            }
        } else {
            for (const auto& u : pending_urls) {
                Request clone = current;
                clone.url = u;
                completed_sections.push_back(std::move(clone));
            }
            pending_urls.clear();
        }
        current = Request{};
        json_mode = false;
        next_section_after_empty = false;
    };

    auto need_value = [&](size_t& idx, std::string_view flag, std::string& out_val) -> bool {
        if (idx + 1 >= args.size()) {
            opts.error_message = "Option '" + std::string(flag) + "' requires an argument";
            return false;
        }
        out_val = args[++idx];
        return true;
    };

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string arg = args[i];

        if (arg == "-q" || arg == "--disable") {
            continue;
        }
        if (arg == "-h" || arg == "--help") {
            opts.action = CliAction::ShowHelp;
            return opts;
        }
        if (arg == "-V" || arg == "--version") {
            opts.action = CliAction::ShowVersion;
            return opts;
        }
        if (arg == "--capabilities") {
            opts.action = CliAction::ShowCapabilities;
            return opts;
        }
        if (arg == "--next" || arg == "-:") {
            flush_section();
            continue;
        }
        if (arg == "--") {
            for (size_t j = i + 1; j < args.size(); ++j) {
                pending_urls.push_back(normalize_url_input(args[j]));
            }
            break;
        }

        // Long options or exact `--`
        if (arg.rfind("--", 0) == 0) {
            std::string opt = arg;
            std::optional<std::string> eq_val;
            const auto eq_pos = arg.find('=');
            if (eq_pos != std::string::npos) {
                opt = arg.substr(0, eq_pos);
                eq_val = arg.substr(eq_pos + 1);
            }
            auto get_val = [&](std::string& out_val) -> bool {
                if (eq_val.has_value()) {
                    out_val = *eq_val;
                    return true;
                }
                return need_value(i, opt, out_val);
            };

            if (opt == "--request") {
                if (!get_val(current.method)) return opts;
            } else if (opt == "--get") {
                current.get_with_data = true;
            } else if (opt == "--head") {
                current.head_only = true;
            } else if (opt == "--include") {
                current.include_headers_in_output = true;
            } else if (opt == "--header") {
                std::string hv;
                if (!get_val(hv)) return opts;
                if (!hv.empty() && hv.front() == '@') {
                    std::ifstream hfs(hv.substr(1));
                    if (!hfs) {
                        opts.error_message = "Unable to open header file: " + hv.substr(1);
                        return opts;
                    }
                    std::string line;
                    while (std::getline(hfs, line)) {
                        if (trim_ascii(line).empty()) continue;
                        Header parsed;
                        if (!parse_header_line(line, parsed)) {
                            opts.error_message = "Malformed header line in file: " + line;
                            return opts;
                        }
                        current.headers.push_back(std::move(parsed));
                    }
                } else {
                    Header parsed;
                    if (!parse_header_line(hv, parsed)) {
                        opts.error_message = "Malformed header (expected 'Name: value'): " + hv;
                        return opts;
                    }
                    current.headers.push_back(std::move(parsed));
                }
            } else if (opt == "--user-agent") {
                std::string ua;
                if (!get_val(ua)) return opts;
                current.user_agent = ua;
            } else if (opt == "--referer") {
                std::string ref;
                if (!get_val(ref)) return opts;
                if (ref.size() >= 5 && ref.substr(ref.size() - 5) == ";auto") {
                    current.referer_auto = true;
                    ref.erase(ref.size() - 5);
                }
                if (!ref.empty()) current.referer = ref;
            } else if (opt == "--data" || opt == "--data-ascii") {
                std::string dv;
                if (!get_val(dv)) return opts;
                auto chunk = read_file_or_literal_data(dv, true);
                if (!chunk.ok()) {
                    opts.error_message = chunk.error.message;
                    return opts;
                }
                append_body_data(current, *chunk.value);
            } else if (opt == "--data-raw") {
                std::string dv;
                if (!get_val(dv)) return opts;
                auto chunk = read_file_or_literal_data(dv, false);
                append_body_data(current, *chunk.value);
            } else if (opt == "--data-binary") {
                std::string dv;
                if (!get_val(dv)) return opts;
                auto chunk = read_file_or_literal_data(dv, true);
                if (!chunk.ok()) {
                    opts.error_message = chunk.error.message;
                    return opts;
                }
                append_body_data(current, *chunk.value);
            } else if (opt == "--data-urlencode") {
                std::string dv;
                if (!get_val(dv)) return opts;
                std::string encoded;
                const auto eq = dv.find('=');
                if (eq != std::string::npos) {
                    encoded = dv.substr(0, eq + 1) + url_encode(std::string_view(dv).substr(eq + 1));
                } else {
                    encoded = url_encode(dv);
                }
                append_body_data(current, std::vector<uint8_t>(encoded.begin(), encoded.end()));
            } else if (opt == "--json") {
                std::string dv;
                if (!get_val(dv)) return opts;
                auto chunk = read_file_or_literal_data(dv, true);
                if (!chunk.ok()) {
                    opts.error_message = chunk.error.message;
                    return opts;
                }
                current.body = *chunk.value;
                current.has_explicit_body = true;
                json_mode = true;
            } else if (opt == "--form") {
                std::string fv;
                if (!get_val(fv)) return opts;
                current.form_parts.push_back(parse_form_part(fv));
            } else if (opt == "--upload-file") {
                if (!get_val(current.upload_file_path)) return opts;
            } else if (opt == "--location") {
                current.follow_redirects = true;
            } else if (opt == "--location-trusted") {
                current.follow_redirects = true;
                current.location_trusted = true;
            } else if (opt == "--max-redirs") {
                std::string v;
                if (!get_val(v)) return opts;
                try { current.max_redirects = std::stoi(v); } catch (...) {
                    opts.error_message = "Invalid --max-redirs integer: " + v;
                    return opts;
                }
            } else if (opt == "--insecure") {
                current.tls.insecure_explicit = true;
            } else if (opt == "--cacert") {
                if (!get_val(current.tls.ca_bundle_path)) return opts;
            } else if (opt == "--capath") {
                if (!get_val(current.tls.ca_path)) return opts;
            } else if (opt == "--cert") {
                if (!get_val(current.tls.client_cert_path)) return opts;
            } else if (opt == "--key") {
                if (!get_val(current.tls.client_key_path)) return opts;
            } else if (opt == "--pass") {
                if (!get_val(current.tls.client_key_password)) return opts;
            } else if (opt == "--tlsv1.2") {
                current.tls.min_version = TlsVersion::Tls1_2;
            } else if (opt == "--tlsv1.3") {
                current.tls.min_version = TlsVersion::Tls1_3;
            } else if (opt == "--tls-max") {
                std::string v;
                if (!get_val(v)) return opts;
                if (v == "1.2") current.tls.max_version = TlsVersion::Tls1_2;
                else if (v == "1.3") current.tls.max_version = TlsVersion::Tls1_3;
                else {
                    opts.error_message = "Unsupported --tls-max value (expected 1.2 or 1.3): " + v;
                    return opts;
                }
            } else if (opt == "--http1.1") {
                current.http_version = HttpVersionPreference::Http1_1;
            } else if (opt == "--http2") {
                current.http_version = HttpVersionPreference::Http2;
            } else if (opt == "--http3") {
                current.http_version = HttpVersionPreference::Http3;
            } else if (opt == "--ipv4") {
                current.ip_resolve = IpResolveMode::IPv4;
            } else if (opt == "--ipv6") {
                current.ip_resolve = IpResolveMode::IPv6;
            } else if (opt == "--resolve") {
                std::string v;
                if (!get_val(v)) return opts;
                current.resolve_entries.push_back(v);
            } else if (opt == "--connect-to") {
                std::string v;
                if (!get_val(v)) return opts;
                current.connect_to_entries.push_back(v);
            } else if (opt == "--compressed") {
                current.compressed = true;
            } else if (opt == "--no-compressed") {
                current.compressed = false;
            } else if (opt == "--user") {
                std::string v;
                if (!get_val(v)) return opts;
                split_userpass(v, current.auth.username, current.auth.password);
                if (current.auth.scheme == AuthScheme::None) current.auth.scheme = AuthScheme::Basic;
            } else if (opt == "--basic") {
                current.auth.scheme = AuthScheme::Basic;
            } else if (opt == "--digest") {
                current.auth.scheme = AuthScheme::Digest;
            } else if (opt == "--ntlm") {
                current.auth.scheme = AuthScheme::Ntlm;
            } else if (opt == "--anyauth") {
                current.auth.scheme = AuthScheme::Any;
            } else if (opt == "--oauth2-bearer") {
                std::string tok;
                if (!get_val(tok)) return opts;
                current.auth.scheme = AuthScheme::Bearer;
                current.auth.bearer_token = tok;
            } else if (opt == "--proxy") {
                if (!get_val(current.proxy.url)) return opts;
            } else if (opt == "--proxy-user") {
                std::string v;
                if (!get_val(v)) return opts;
                split_userpass(v, current.proxy.username, current.proxy.password);
            } else if (opt == "--noproxy") {
                if (!get_val(current.proxy.no_proxy)) return opts;
            } else if (opt == "--proxytunnel") {
                current.proxy.http_tunnel = true;
            } else if (opt == "--cookie") {
                if (!get_val(current.cookies.inline_or_file)) return opts;
            } else if (opt == "--cookie-jar") {
                if (!get_val(current.cookies.cookie_jar_path)) return opts;
            } else if (opt == "--junk-session-cookies") {
                current.cookies.new_session = true;
            } else if (opt == "--range") {
                if (!get_val(current.range)) return opts;
            } else if (opt == "--continue-at") {
                std::string v;
                if (!get_val(v)) return opts;
                if (v == "-") current.resume_from = 0; // Requires auto stat of existing output file
                else {
                    try { current.resume_from = std::stoll(v); } catch (...) {
                        opts.error_message = "Invalid --continue-at offset: " + v;
                        return opts;
                    }
                }
            } else if (opt == "--output") {
                if (!get_val(current.output_path)) return opts;
            } else if (opt == "--remote-name") {
                current.remote_name = true;
            } else if (opt == "--fail") {
                current.fail_on_http_error = true;
            } else if (opt == "--fail-with-body") {
                current.fail_on_http_error = true;
                current.fail_with_body = true;
            } else if (opt == "--silent") {
                opts.silent = true;
            } else if (opt == "--show-error") {
                opts.show_error = true;
            } else if (opt == "--verbose") {
                current.verbose = true;
            } else if (opt == "--trace") {
                if (!get_val(current.trace_file)) return opts;
                current.trace_enabled = true;
            } else if (opt == "--trace-ascii") {
                if (!get_val(current.trace_file)) return opts;
                current.trace_enabled = true;
                current.trace_ascii = true;
            } else if (opt == "--trace-time") {
                current.trace_time = true;
            } else if (opt == "--write-out") {
                if (!get_val(opts.write_out_format)) return opts;
            } else if (opt == "--max-time") {
                std::string v;
                if (!get_val(v)) return opts;
                auto ms = parse_seconds_to_ms(v);
                if (!ms) { opts.error_message = "Invalid --max-time: " + v; return opts; }
                current.max_time_ms = *ms;
            } else if (opt == "--connect-timeout") {
                std::string v;
                if (!get_val(v)) return opts;
                auto ms = parse_seconds_to_ms(v);
                if (!ms) { opts.error_message = "Invalid --connect-timeout: " + v; return opts; }
                current.connect_timeout_ms = *ms;
            } else if (opt == "--limit-rate") {
                std::string v;
                if (!get_val(v)) return opts;
                auto bps = parse_rate_bytes_per_sec(v);
                if (!bps) { opts.error_message = "Invalid --limit-rate: " + v; return opts; }
                current.max_recv_speed_bps = *bps;
                current.max_send_speed_bps = *bps;
            } else if (opt == "--retry") {
                std::string v;
                if (!get_val(v)) return opts;
                try { current.retry.max_retries = std::stoi(v); } catch (...) {
                    opts.error_message = "Invalid --retry count: " + v;
                    return opts;
                }
            } else if (opt == "--retry-delay") {
                std::string v;
                if (!get_val(v)) return opts;
                auto ms = parse_seconds_to_ms(v);
                if (!ms) { opts.error_message = "Invalid --retry-delay: " + v; return opts; }
                current.retry.retry_delay_ms = *ms;
            } else if (opt == "--retry-max-time") {
                std::string v;
                if (!get_val(v)) return opts;
                auto ms = parse_seconds_to_ms(v);
                if (!ms) { opts.error_message = "Invalid --retry-max-time: " + v; return opts; }
                current.retry.retry_max_time_ms = *ms;
            } else if (opt == "--retry-all-errors") {
                current.retry.retry_all_errors = true;
            } else if (opt == "--retry-connrefused") {
                current.retry.retry_connrefused = true;
            } else if (opt == "--parallel") {
                opts.parallel = true;
            } else if (opt == "--parallel-max") {
                std::string v;
                if (!get_val(v)) return opts;
                try { opts.parallel_max = static_cast<size_t>(std::stoul(v)); } catch (...) {
                    opts.error_message = "Invalid --parallel-max: " + v;
                    return opts;
                }
            } else if (opt == "--config") {
                std::string cfg;
                if (!get_val(cfg)) return opts;
                auto parsed = parse_config_file(cfg);
                if (!parsed.ok()) {
                    opts.error_message = parsed.error.message;
                    return opts;
                }
                args.insert(args.begin() + static_cast<ptrdiff_t>(i + 1), parsed.value->begin(), parsed.value->end());
            } else if (opt == "--diagnose" || opt == "--security-audit") {
                opts.diagnose = true;
                if (opt == "--security-audit") opts.security_audit = true;
            } else if (opt == "--graph") {
                opts.show_graph = true;
            } else if (opt == "--metrics-json") {
                opts.metrics_json = true;
            } else if (opt == "--ndjson") {
                opts.verbose_ndjson = true;
            } else if (opt == "--record") {
                if (!get_val(opts.record_path)) return opts;
            } else if (opt == "--replay") {
                if (!get_val(opts.replay_path)) return opts;
                if (opts.action == CliAction::Transfer) opts.action = CliAction::Replay;
            } else if (opt == "--diff") {
                opts.action = CliAction::Diff;
            } else if (opt == "--benchmark") {
                opts.action = CliAction::Benchmark;
            } else if (opt == "--benchmark-runs") {
                std::string v;
                if (!get_val(v)) return opts;
                try { opts.benchmark_runs = static_cast<size_t>(std::stoul(v)); } catch (...) {
                    opts.error_message = "Invalid --benchmark-runs: " + v;
                    return opts;
                }
            } else if (opt == "--compare-curl") {
                opts.compare_curl = true;
            } else if (opt == "--plugin") {
                std::string p;
                if (!get_val(p)) return opts;
                opts.plugin_paths.push_back(p);
            } else {
                opts.error_message = "Unsupported or unknown option: " + opt;
                return opts;
            }
            continue;
        }

        // Short flags (including bundles like `-sk`, `-sSL`, or attached args like `-XPOST`, `-m5`)
        if (arg.size() >= 2 && arg.front() == '-') {
            for (size_t k = 1; k < arg.size(); ++k) {
                const char ch = arg[k];
                auto take_short_val = [&](std::string& out_val) -> bool {
                    if (k + 1 < arg.size()) {
                        out_val = arg.substr(k + 1);
                        k = arg.size(); // consumed rest of arg
                        return true;
                    }
                    std::string fl = std::string("-") + ch;
                    return need_value(i, fl, out_val);
                };

                switch (ch) {
                    case 'X': if (!take_short_val(current.method)) return opts; break;
                    case 'G': current.get_with_data = true; break;
                    case 'I': current.head_only = true; break;
                    case 'i': current.include_headers_in_output = true; break;
                    case 'L': current.follow_redirects = true; break;
                    case 'k': current.tls.insecure_explicit = true; break;
                    case 's': opts.silent = true; break;
                    case 'S': opts.show_error = true; break;
                    case 'v': current.verbose = true; break;
                    case 'f': current.fail_on_http_error = true; break;
                    case 'O': current.remote_name = true; break;
                    case 'p': current.proxy.http_tunnel = true; break;
                    case 'j': current.cookies.new_session = true; break;
                    case '4': current.ip_resolve = IpResolveMode::IPv4; break;
                    case '6': current.ip_resolve = IpResolveMode::IPv6; break;
                    case 'Z': opts.parallel = true; break;
                    case 'H': {
                        std::string hv;
                        if (!take_short_val(hv)) return opts;
                        Header parsed;
                        if (!parse_header_line(hv, parsed)) {
                            opts.error_message = "Malformed -H header (expected 'Name: value'): " + hv;
                            return opts;
                        }
                        current.headers.push_back(std::move(parsed));
                        break;
                    }
                    case 'd': {
                        std::string dv;
                        if (!take_short_val(dv)) return opts;
                        auto chunk = read_file_or_literal_data(dv, true);
                        if (!chunk.ok()) { opts.error_message = chunk.error.message; return opts; }
                        append_body_data(current, *chunk.value);
                        break;
                    }
                    case 'F': {
                        std::string fv;
                        if (!take_short_val(fv)) return opts;
                        current.form_parts.push_back(parse_form_part(fv));
                        break;
                    }
                    case 'T': if (!take_short_val(current.upload_file_path)) return opts; break;
                    case 'A': {
                        std::string ua;
                        if (!take_short_val(ua)) return opts;
                        current.user_agent = ua;
                        break;
                    }
                    case 'e': {
                        std::string rf;
                        if (!take_short_val(rf)) return opts;
                        if (rf.size() >= 5 && rf.substr(rf.size() - 5) == ";auto") {
                            current.referer_auto = true;
                            rf.erase(rf.size() - 5);
                        }
                        if (!rf.empty()) current.referer = rf;
                        break;
                    }
                    case 'u': {
                        std::string up;
                        if (!take_short_val(up)) return opts;
                        split_userpass(up, current.auth.username, current.auth.password);
                        if (current.auth.scheme == AuthScheme::None) current.auth.scheme = AuthScheme::Basic;
                        break;
                    }
                    case 'x': if (!take_short_val(current.proxy.url)) return opts; break;
                    case 'U': {
                        std::string pu;
                        if (!take_short_val(pu)) return opts;
                        split_userpass(pu, current.proxy.username, current.proxy.password);
                        break;
                    }
                    case 'b': if (!take_short_val(current.cookies.inline_or_file)) return opts; break;
                    case 'c': if (!take_short_val(current.cookies.cookie_jar_path)) return opts; break;
                    case 'o': if (!take_short_val(current.output_path)) return opts; break;
                    case 'r': if (!take_short_val(current.range)) return opts; break;
                    case 'C': {
                        std::string cv;
                        if (!take_short_val(cv)) return opts;
                        if (cv == "-") current.resume_from = 0;
                        else {
                            try { current.resume_from = std::stoll(cv); } catch (...) {
                                opts.error_message = "Invalid -C offset: " + cv;
                                return opts;
                            }
                        }
                        break;
                    }
                    case 'E': if (!take_short_val(current.tls.client_cert_path)) return opts; break;
                    case 'w': if (!take_short_val(opts.write_out_format)) return opts; break;
                    case 'm': {
                        std::string mv;
                        if (!take_short_val(mv)) return opts;
                        auto ms = parse_seconds_to_ms(mv);
                        if (!ms) { opts.error_message = "Invalid -m seconds: " + mv; return opts; }
                        current.max_time_ms = *ms;
                        break;
                    }
                    case 'K': {
                        std::string cfg;
                        if (!take_short_val(cfg)) return opts;
                        auto parsed = parse_config_file(cfg);
                        if (!parsed.ok()) { opts.error_message = parsed.error.message; return opts; }
                        args.insert(args.begin() + static_cast<ptrdiff_t>(i + 1),
                                    parsed.value->begin(), parsed.value->end());
                        break;
                    }
                    default:
                        opts.error_message = std::string("Unsupported or unknown short option: -") + ch;
                        return opts;
                }
            }
            continue;
        }

        // Apply --json default headers before flushing section
        if (json_mode) {
            auto has_hdr = [&](std::string_view n) {
                const auto low = to_lower_ascii(n);
                for (const auto& h : current.headers) {
                    if (to_lower_ascii(h.name) == low) return true;
                }
                return false;
            };
            if (!has_hdr("Content-Type")) current.headers.push_back({"Content-Type", "application/json"});
            if (!has_hdr("Accept")) current.headers.push_back({"Accept", "application/json"});
        }

        // Positional URL argument
        pending_urls.push_back(normalize_url_input(arg));
    }

    if (json_mode) {
        auto has_hdr = [&](std::string_view n) {
            const auto low = to_lower_ascii(n);
            for (const auto& h : current.headers) {
                if (to_lower_ascii(h.name) == low) return true;
            }
            return false;
        };
        if (!has_hdr("Content-Type")) current.headers.push_back({"Content-Type", "application/json"});
        if (!has_hdr("Accept")) current.headers.push_back({"Accept", "application/json"});
    }

    flush_section();
    opts.requests = std::move(completed_sections);
    return opts;
}

} // namespace pax::cli
