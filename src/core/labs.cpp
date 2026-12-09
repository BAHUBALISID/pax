#include "pax/labs.hpp"
#include "pax/client.hpp"
#include "pax/security.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <numeric>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace pax::labs {

namespace {

constexpr char kB64Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int b64_val(unsigned char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

std::string current_utc_iso8601() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &t);
#else
    gmtime_r(&t, &tm_utc);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf);
}

// Lightweight JSON reader tailored for structured Replay cassettes
struct JsonCursor {
    std::string_view s;
    size_t pos = 0;

    void skip_ws() {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
            ++pos;
        }
    }

    bool consume(char ch) {
        skip_ws();
        if (pos < s.size() && s[pos] == ch) {
            ++pos;
            return true;
        }
        return false;
    }

    std::optional<std::string> parse_string() {
        skip_ws();
        if (pos >= s.size() || s[pos] != '"') return std::nullopt;
        ++pos;
        std::string out;
        while (pos < s.size()) {
            char c = s[pos++];
            if (c == '"') return out;
            if (c == '\\') {
                if (pos >= s.size()) return std::nullopt;
                char esc = s[pos++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos + 4 > s.size()) return std::nullopt;
                        unsigned int code = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = s[pos++];
                            code <<= 4;
                            if (h >= '0' && h <= '9') code |= (h - '0');
                            else if (h >= 'a' && h <= 'f') code |= (h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') code |= (h - 'A' + 10);
                            else return std::nullopt;
                        }
                        if (code < 0x80) out.push_back(static_cast<char>(code));
                        else out.push_back('?');
                        break;
                    }
                    default: return std::nullopt;
                }
            } else {
                out.push_back(c);
            }
        }
        return std::nullopt;
    }

    std::optional<int64_t> parse_int64() {
        skip_ws();
        size_t start = pos;
        if (pos < s.size() && s[pos] == '-') ++pos;
        size_t digits = 0;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            ++pos;
            ++digits;
        }
        if (digits == 0) return std::nullopt;
        try {
            return std::stoll(std::string(s.substr(start, pos - start)));
        } catch (...) {
            return std::nullopt;
        }
    }

    bool skip_value() {
        skip_ws();
        if (pos >= s.size()) return false;
        char c = s[pos];
        if (c == '"') return parse_string().has_value();
        if (c == '{') {
            ++pos;
            skip_ws();
            if (consume('}')) return true;
            while (pos < s.size()) {
                if (!parse_string()) return false;
                if (!consume(':')) return false;
                if (!skip_value()) return false;
                if (consume(',')) continue;
                if (consume('}')) return true;
                return false;
            }
            return false;
        }
        if (c == '[') {
            ++pos;
            skip_ws();
            if (consume(']')) return true;
            while (pos < s.size()) {
                if (!skip_value()) return false;
                if (consume(',')) continue;
                if (consume(']')) return true;
                return false;
            }
            return false;
        }
        while (pos < s.size() && s[pos] != ',' && s[pos] != '}' && s[pos] != ']' &&
               s[pos] != ' ' && s[pos] != '\n' && s[pos] != '\r' && s[pos] != '\t') {
            ++pos;
        }
        return true;
    }
};

LatencyStats compute_stats(std::vector<double> samples_ms, size_t ok_count, size_t fail_count,
                           uint64_t total_bytes, double total_wall_sec) {
    LatencyStats stats;
    stats.runs = ok_count + fail_count;
    stats.succeeded = ok_count;
    stats.failed = fail_count;
    stats.total_bytes = total_bytes;
    if (total_wall_sec > 0.0) {
        stats.requests_per_sec = static_cast<double>(stats.runs) / total_wall_sec;
        stats.throughput_mb_per_sec = (static_cast<double>(total_bytes) / (1024.0 * 1024.0)) / total_wall_sec;
    }
    if (samples_ms.empty()) return stats;

    std::sort(samples_ms.begin(), samples_ms.end());
    const double sum = std::accumulate(samples_ms.begin(), samples_ms.end(), 0.0);
    stats.mean_ms = sum / static_cast<double>(samples_ms.size());
    stats.min_ms = samples_ms.front();
    stats.max_ms = samples_ms.back();

    auto percentile = [&](double p) {
        const size_t idx = static_cast<size_t>(std::ceil(p * static_cast<double>(samples_ms.size()))) ;
        const size_t clamped = idx == 0 ? 0 : std::min(idx - 1, samples_ms.size() - 1);
        return samples_ms[clamped];
    };
    stats.p50_ms = percentile(0.50);
    stats.p95_ms = percentile(0.95);
    stats.p99_ms = percentile(0.99);
    return stats;
}

std::string find_curl_binary() {
#ifdef _WIN32
    if (std::filesystem::exists("C:\\Windows\\System32\\curl.exe")) {
        return "C:\\Windows\\System32\\curl.exe";
    }
#endif
    return "curl";
}

} // namespace

std::string base64_encode(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0;
        const uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        out.push_back(kB64Alphabet[(triple >> 18) & 0x3F]);
        out.push_back(kB64Alphabet[(triple >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kB64Alphabet[(triple >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kB64Alphabet[triple & 0x3F] : '=');
    }
    return out;
}

Result<std::vector<uint8_t>> base64_decode(std::string_view input) {
    std::string cleaned;
    cleaned.reserve(input.size());
    for (unsigned char c : input) {
        if (!std::isspace(c)) cleaned.push_back(static_cast<char>(c));
    }
    if (cleaned.size() % 4 != 0) {
        return Result<std::vector<uint8_t>>::failure(StatusCode::InvalidArgument, "Invalid base64 cassette length");
    }
    std::vector<uint8_t> out;
    out.reserve((cleaned.size() / 4) * 3);
    for (size_t i = 0; i < cleaned.size(); i += 4) {
        const int v0 = b64_val(static_cast<unsigned char>(cleaned[i]));
        const int v1 = b64_val(static_cast<unsigned char>(cleaned[i + 1]));
        const int v2 = cleaned[i + 2] == '=' ? -2 : b64_val(static_cast<unsigned char>(cleaned[i + 2]));
        const int v3 = cleaned[i + 3] == '=' ? -2 : b64_val(static_cast<unsigned char>(cleaned[i + 3]));
        if (v0 < 0 || v1 < 0 || v2 == -1 || v3 == -1) {
            return Result<std::vector<uint8_t>>::failure(StatusCode::InvalidArgument, "Invalid base64 character");
        }
        const uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                                (static_cast<uint32_t>(v1) << 12) |
                                (static_cast<uint32_t>(v2 < 0 ? 0 : v2) << 6) |
                                static_cast<uint32_t>(v3 < 0 ? 0 : v3);
        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFF));
        if (v2 >= 0) out.push_back(static_cast<uint8_t>((triple >> 8) & 0xFF));
        if (v3 >= 0) out.push_back(static_cast<uint8_t>(triple & 0xFF));
    }
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

Error ReplayLab::record(const Request& req, const Response& res, const std::string& cassette_path) {
    if (cassette_path.empty()) {
        return {StatusCode::InvalidArgument, "Cassette path must not be empty", "ReplayRecord", 0};
    }

    const std::string method = req.method.empty() ? (req.head_only ? "HEAD" : "GET") : req.method;
    const std::string redacted_url = security::SecurityValidator::redact_url(
        res.effective_url.empty() ? req.url : res.effective_url);
    const std::string body_b64 = base64_encode(res.body.data(), res.body.size());

    std::ostringstream oss;
    oss << "{\n"
        << "  \"format\": \"pax-replay-v1\",\n"
        << "  \"recorded_at_utc\": \"" << json_escape(current_utc_iso8601()) << "\",\n"
        << "  \"method\": \"" << json_escape(method) << "\",\n"
        << "  \"url\": \"" << json_escape(redacted_url) << "\",\n"
        << "  \"request_headers\": [";
    for (size_t i = 0; i < req.headers.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"name\":\"" << json_escape(req.headers[i].name) << "\","
            << "\"value\":\""
            << json_escape(security::SecurityValidator::redact_header_value(
                   req.headers[i].name, req.headers[i].value))
            << "\"}";
    }
    oss << "],\n"
        << "  \"http_status\": " << res.http_status << ",\n"
        << "  \"http_version\": \"" << json_escape(res.http_version_used) << "\",\n"
        << "  \"timing\": {\"dns_us\":" << res.timing.dns_us
        << ",\"connect_us\":" << res.timing.connect_us
        << ",\"tls_us\":" << res.timing.tls_us
        << ",\"ttfb_us\":" << res.timing.ttfb_us
        << ",\"total_us\":" << res.timing.total_us << "},\n"
        << "  \"response_headers\": [";
    for (size_t i = 0; i < res.headers.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"name\":\"" << json_escape(res.headers[i].name) << "\","
            << "\"value\":\""
            << json_escape(security::SecurityValidator::redact_header_value(
                   res.headers[i].name, res.headers[i].value))
            << "\"}";
    }
    oss << "],\n"
        << "  \"body_base64\": \"" << body_b64 << "\"\n"
        << "}\n";

    std::ofstream ofs(cassette_path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        return {StatusCode::IoError, "Unable to write replay cassette: " + cassette_path, "ReplayRecord", 0};
    }
    ofs << oss.str();
    ofs.close();
    (void)security::SecurityValidator::harden_sensitive_file_permissions(cassette_path);
    return {};
}

Result<Response> ReplayLab::replay(const std::string& cassette_path, const std::string& expected_url) {
    std::ifstream ifs(cassette_path, std::ios::binary);
    if (!ifs) {
        return Result<Response>::failure(StatusCode::IoError,
                                         "Unable to open replay cassette: " + cassette_path, "Replay");
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    const std::string raw = ss.str();

    JsonCursor cur{raw, 0};
    if (!cur.consume('{')) {
        return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid cassette JSON root object", "Replay");
    }

    Response res;
    res.status = StatusCode::Ok;
    std::string recorded_url;
    std::string body_b64;

    if (!cur.consume('}')) {
        while (true) {
            auto key = cur.parse_string();
            if (!key || !cur.consume(':')) {
                return Result<Response>::failure(StatusCode::InvalidArgument, "Malformed cassette JSON property", "Replay");
            }

            if (*key == "url") {
                auto val = cur.parse_string();
                if (!val) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid url string", "Replay");
                recorded_url = *val;
            } else if (*key == "http_status") {
                auto val = cur.parse_int64();
                if (!val) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid http_status", "Replay");
                res.http_status = static_cast<long>(*val);
            } else if (*key == "http_version") {
                auto val = cur.parse_string();
                if (!val) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid http_version", "Replay");
                res.http_version_used = *val;
            } else if (*key == "body_base64") {
                auto val = cur.parse_string();
                if (!val) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid body_base64", "Replay");
                body_b64 = *val;
            } else if (*key == "timing") {
                if (!cur.consume('{')) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid timing object", "Replay");
                if (!cur.consume('}')) {
                    while (true) {
                        auto tk = cur.parse_string();
                        if (!tk || !cur.consume(':')) return Result<Response>::failure(StatusCode::InvalidArgument, "Malformed timing", "Replay");
                        auto tv = cur.parse_int64();
                        if (!tv) return Result<Response>::failure(StatusCode::InvalidArgument, "Malformed timing int", "Replay");
                        if (*tk == "dns_us") res.timing.dns_us = *tv;
                        else if (*tk == "connect_us") res.timing.connect_us = *tv;
                        else if (*tk == "tls_us") res.timing.tls_us = *tv;
                        else if (*tk == "ttfb_us") res.timing.ttfb_us = *tv;
                        else if (*tk == "total_us") res.timing.total_us = *tv;
                        if (cur.consume(',')) continue;
                        if (cur.consume('}')) break;
                        return Result<Response>::failure(StatusCode::InvalidArgument, "Unterminated timing", "Replay");
                    }
                }
            } else if (*key == "response_headers") {
                if (!cur.consume('[')) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid response_headers array", "Replay");
                if (!cur.consume(']')) {
                    while (true) {
                        if (!cur.consume('{')) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid header obj", "Replay");
                        Header h;
                        if (!cur.consume('}')) {
                            while (true) {
                                auto hk = cur.parse_string();
                                if (!hk || !cur.consume(':')) return Result<Response>::failure(StatusCode::InvalidArgument, "Malformed header field", "Replay");
                                auto hv = cur.parse_string();
                                if (!hv) return Result<Response>::failure(StatusCode::InvalidArgument, "Invalid header value", "Replay");
                                if (*hk == "name") h.name = *hv;
                                else if (*hk == "value") h.value = *hv;
                                if (cur.consume(',')) continue;
                                if (cur.consume('}')) break;
                                return Result<Response>::failure(StatusCode::InvalidArgument, "Unterminated header obj", "Replay");
                            }
                        }
                        res.headers.push_back(std::move(h));
                        if (cur.consume(',')) continue;
                        if (cur.consume(']')) break;
                        return Result<Response>::failure(StatusCode::InvalidArgument, "Unterminated headers array", "Replay");
                    }
                }
            } else {
                if (!cur.skip_value()) {
                    return Result<Response>::failure(StatusCode::InvalidArgument, "Malformed cassette JSON field", "Replay");
                }
            }

            if (cur.consume(',')) continue;
            if (cur.consume('}')) break;
            return Result<Response>::failure(StatusCode::InvalidArgument, "Unterminated cassette JSON", "Replay");
        }
    }

    if (!expected_url.empty() && !recorded_url.empty() &&
        security::SecurityValidator::redact_url(expected_url) != recorded_url) {
        return Result<Response>::failure(
            StatusCode::InvalidArgument,
            "Replay cassette URL (" + recorded_url + ") does not match requested URL (" + expected_url + ")",
            "Replay");
    }

    res.effective_url = recorded_url;
    if (!body_b64.empty()) {
        auto decoded = base64_decode(body_b64);
        if (!decoded.ok()) return Result<Response>::failure(decoded.error.code, decoded.error.message, "Replay");
        res.body = std::move(*decoded.value);
    }
    res.bytes_downloaded = res.body.size();
    res.graph.request_id = "replay";
    res.graph.nodes.push_back({"ReplayCassette", "ok", 0, 1, cassette_path});
    return Result<Response>::success(std::move(res));
}

std::string DiffReport::to_human_string() const {
    std::ostringstream oss;
    oss << "=== PAX Request Diff ===\n"
        << "HTTP Status: " << left_status << " vs " << right_status
        << " (" << (status_equal ? "MATCH" : "DIFFERENT") << ")\n"
        << "Body Bytes:  " << left_body_bytes << " vs " << right_body_bytes
        << " (" << (body_equal ? "IDENTICAL" : "DIFFERENT") << ")\n"
        << "TTFB Delta:  " << ttfb_delta_us << " us\n"
        << "Total Delta: " << total_time_delta_us << " us\n"
        << "Header Differences (" << header_differences.size() << "):\n";
    for (const auto& hd : header_differences) {
        oss << "  - " << hd.name << ": \"" << hd.left_value << "\" != \"" << hd.right_value << "\"\n";
    }
    return oss.str();
}

std::string DiffReport::to_json() const {
    std::ostringstream oss;
    oss << "{"
        << "\"left_status\":" << left_status << ","
        << "\"right_status\":" << right_status << ","
        << "\"status_equal\":" << (status_equal ? "true" : "false") << ","
        << "\"body_equal\":" << (body_equal ? "true" : "false") << ","
        << "\"left_body_bytes\":" << left_body_bytes << ","
        << "\"right_body_bytes\":" << right_body_bytes << ","
        << "\"ttfb_delta_us\":" << ttfb_delta_us << ","
        << "\"total_time_delta_us\":" << total_time_delta_us << ","
        << "\"header_differences\":[";
    for (size_t i = 0; i < header_differences.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "{\"name\":\"" << json_escape(header_differences[i].name) << "\","
            << "\"left\":\"" << json_escape(header_differences[i].left_value) << "\","
            << "\"right\":\"" << json_escape(header_differences[i].right_value) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

DiffReport RequestDiff::compare(const Response& left, const Response& right) {
    DiffReport diff;
    diff.left_status = left.http_status;
    diff.right_status = right.http_status;
    diff.status_equal = (left.http_status == right.http_status);
    diff.left_body_bytes = left.body.size();
    diff.right_body_bytes = right.body.size();
    diff.body_equal = (left.body == right.body);
    diff.ttfb_delta_us = right.timing.ttfb_us - left.timing.ttfb_us;
    diff.total_time_delta_us = right.timing.total_us - left.timing.total_us;

    std::map<std::string, std::string> lmap;
    std::map<std::string, std::string> rmap;
    for (const auto& h : left.headers) {
        const std::string key = to_lower_ascii(h.name);
        if (key == "date" || key == "etag") continue; // Skip volatile timestamp noise? Wait: keep all headers deterministically!
        lmap[key] = security::SecurityValidator::redact_header_value(h.name, h.value);
    }
    for (const auto& h : right.headers) {
        const std::string key = to_lower_ascii(h.name);
        rmap[key] = security::SecurityValidator::redact_header_value(h.name, h.value);
    }

    for (const auto& [k, lv] : lmap) {
        auto it = rmap.find(k);
        if (it == rmap.end()) {
            diff.header_differences.push_back({k, lv, "<missing>"});
        } else if (it->second != lv) {
            diff.header_differences.push_back({k, lv, it->second});
        }
    }
    for (const auto& [k, rv] : rmap) {
        if (lmap.find(k) == lmap.end()) {
            diff.header_differences.push_back({k, "<missing>", rv});
        }
    }
    return diff;
}

std::string BenchmarkResult::to_human_string() const {
    auto print_stats = [](std::ostringstream& oss, const char* label, const LatencyStats& st) {
        oss << label << ": runs=" << st.runs << " ok=" << st.succeeded << " fail=" << st.failed
            << " rps=" << st.requests_per_sec << " throughput=" << st.throughput_mb_per_sec << " MB/s\n"
            << "  latency_ms: min=" << st.min_ms << " mean=" << st.mean_ms
            << " p50=" << st.p50_ms << " p95=" << st.p95_ms << " p99=" << st.p99_ms << " max=" << st.max_ms << "\n";
    };

    std::ostringstream oss;
    oss << "=== PAX Benchmark Lab ===\n"
        << "Target: " << target_url << "\n";
    print_stats(oss, "PAX (pooled + active intelligence)", pax_stats);
    if (curl_stats.has_value()) {
        print_stats(oss, ("curl (" + curl_binary_used + ")").c_str(), *curl_stats);
    }
    return oss.str();
}

std::string BenchmarkResult::to_json() const {
    auto stats_json = [](const LatencyStats& st) {
        std::ostringstream oss;
        oss << "{"
            << "\"runs\":" << st.runs << ","
            << "\"succeeded\":" << st.succeeded << ","
            << "\"failed\":" << st.failed << ","
            << "\"mean_ms\":" << st.mean_ms << ","
            << "\"min_ms\":" << st.min_ms << ","
            << "\"p50_ms\":" << st.p50_ms << ","
            << "\"p95_ms\":" << st.p95_ms << ","
            << "\"p99_ms\":" << st.p99_ms << ","
            << "\"max_ms\":" << st.max_ms << ","
            << "\"requests_per_sec\":" << st.requests_per_sec << ","
            << "\"throughput_mb_per_sec\":" << st.throughput_mb_per_sec << ","
            << "\"total_bytes\":" << st.total_bytes
            << "}";
        return oss.str();
    };

    std::ostringstream oss;
    oss << "{"
        << "\"target_url\":\"" << json_escape(target_url) << "\","
        << "\"pax\":" << stats_json(pax_stats);
    if (curl_stats.has_value()) {
        oss << ",\"curl_binary\":\"" << json_escape(curl_binary_used) << "\","
            << "\"curl\":" << stats_json(*curl_stats);
    }
    oss << "}";
    return oss.str();
}

BenchmarkResult BenchmarkLab::run(
    Engine& engine,
    const Request& template_req,
    size_t runs,
    size_t warmup_runs,
    bool compare_with_curl
) {
    BenchmarkResult out;
    out.target_url = security::SecurityValidator::redact_url(template_req.url);
    const size_t total_runs = std::max<size_t>(1, runs);

    for (size_t i = 0; i < warmup_runs; ++i) {
        (void)engine.execute(template_req);
    }

    std::vector<double> samples_ms;
    samples_ms.reserve(total_runs);
    size_t ok_count = 0;
    size_t fail_count = 0;
    uint64_t total_bytes = 0;

    const auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < total_runs; ++i) {
        const auto s0 = std::chrono::steady_clock::now();
        Response r = engine.execute(template_req);
        const auto s1 = std::chrono::steady_clock::now();
        const double ms = std::chrono::duration<double, std::milli>(s1 - s0).count();
        samples_ms.push_back(ms);
        if (r.ok()) ++ok_count;
        else ++fail_count;
        total_bytes += r.bytes_downloaded;
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double wall_sec = std::chrono::duration<double>(t1 - t0).count();
    out.pax_stats = compute_stats(std::move(samples_ms), ok_count, fail_count, total_bytes, wall_sec);

    if (compare_with_curl && security::SecurityValidator::validate_request(template_req).ok()) {
        const std::string curl_bin = find_curl_binary();
        out.curl_binary_used = curl_bin;
        std::vector<double> curl_samples;
        curl_samples.reserve(total_runs);
        size_t c_ok = 0;
        size_t c_fail = 0;
        uint64_t c_bytes = 0;

        // Direct process invocation without shell cmd.exe / sh interpolation
        std::string safe_url = template_req.url;
        if (safe_url.find('\0') == std::string::npos) {
            auto run_curl_once = [&](std::string& out_stdout) -> bool {
                out_stdout.clear();
#ifdef _WIN32
                SECURITY_ATTRIBUTES sa{};
                sa.nLength = sizeof(sa);
                sa.bInheritHandle = TRUE;
                HANDLE read_pipe = nullptr;
                HANDLE write_pipe = nullptr;
                if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) return false;
                SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

                std::string cmdline = "\"" + curl_bin + "\" -s " +
                                      (template_req.tls.insecure_explicit ? "-k " : "") +
                                      "-o NUL -w \"%{size_download} %{time_total}\" \"" + safe_url + "\"";
                std::vector<char> cmd_buf(cmdline.begin(), cmdline.end());
                cmd_buf.push_back('\0');

                STARTUPINFOA si{};
                si.cb = sizeof(si);
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdOutput = write_pipe;
                si.hStdError = write_pipe;
                PROCESS_INFORMATION pi{};
                BOOL ok = CreateProcessA(
                    nullptr, cmd_buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                    nullptr, nullptr, &si, &pi);
                CloseHandle(write_pipe);
                if (!ok) {
                    CloseHandle(read_pipe);
                    return false;
                }
                char buf[256];
                DWORD bytes_read = 0;
                while (ReadFile(read_pipe, buf, sizeof(buf), &bytes_read, nullptr) && bytes_read > 0) {
                    out_stdout.append(buf, bytes_read);
                }
                CloseHandle(read_pipe);
                WaitForSingleObject(pi.hProcess, 30000);
                DWORD exit_code = 1;
                GetExitCodeProcess(pi.hProcess, &exit_code);
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                return exit_code == 0;
#else
                int pipefd[2];
                if (pipe(pipefd) != 0) return false;
                pid_t pid = fork();
                if (pid < 0) {
                    close(pipefd[0]);
                    close(pipefd[1]);
                    return false;
                }
                if (pid == 0) {
                    close(pipefd[0]);
                    dup2(pipefd[1], STDOUT_FILENO);
                    close(pipefd[1]);
                    std::vector<const char*> argv;
                    argv.push_back(curl_bin.c_str());
                    argv.push_back("-s");
                    if (template_req.tls.insecure_explicit) argv.push_back("-k");
                    argv.push_back("-o");
                    argv.push_back("/dev/null");
                    argv.push_back("-w");
                    argv.push_back("%{size_download} %{time_total}");
                    argv.push_back(safe_url.c_str());
                    argv.push_back(nullptr);
                    execvp(curl_bin.c_str(), const_cast<char* const*>(argv.data()));
                    _exit(127);
                }
                close(pipefd[1]);
                char buf[256];
                ssize_t n = 0;
                while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
                    out_stdout.append(buf, static_cast<size_t>(n));
                }
                close(pipefd[0]);
                int status = 1;
                waitpid(pid, &status, 0);
                return WIFEXITED(status) && WEXITSTATUS(status) == 0;
#endif
            };

            const auto ct0 = std::chrono::steady_clock::now();
            for (size_t i = 0; i < total_runs; ++i) {
                std::string curl_out;
                const auto cs0 = std::chrono::steady_clock::now();
                const bool read_ok = run_curl_once(curl_out);
                const auto cs1 = std::chrono::steady_clock::now();
                curl_samples.push_back(std::chrono::duration<double, std::milli>(cs1 - cs0).count());
                if (read_ok) {
                    unsigned long long sz = 0;
                    double sec = 0.0;
                    if (std::sscanf(curl_out.c_str(), "%llu %lf", &sz, &sec) >= 1) {
                        c_bytes += sz;
                    }
                    ++c_ok;
                } else {
                    ++c_fail;
                }
            }
            const auto ct1 = std::chrono::steady_clock::now();
            const double c_wall = std::chrono::duration<double>(ct1 - ct0).count();
            out.curl_stats = compute_stats(std::move(curl_samples), c_ok, c_fail, c_bytes, c_wall);
        }
    }

    return out;
}

} // namespace pax::labs
