#pragma once

#include "pax/types.hpp"

#include <string>
#include <vector>

namespace pax {
class Engine;
}

namespace pax::labs {

struct RecordedExchange {
    std::string recorded_at_utc;
    std::string method;
    std::string redacted_url;
    std::vector<Header> request_headers;
    long http_status = 0;
    std::string http_version;
    std::vector<Header> response_headers;
    std::string body_base64;
    TimingBreakdown timing;
};

class ReplayLab {
public:
    /// Records an HTTP interaction to a deterministic JSON cassette file, redacting all secrets first.
    [[nodiscard]] static Error record(
        const Request& req,
        const Response& res,
        const std::string& cassette_path
    );

    /// Loads and deterministically replays a recorded exchange without making live network calls.
    [[nodiscard]] static Result<Response> replay(
        const std::string& cassette_path,
        const std::string& expected_url = {}
    );
};

struct HeaderDiff {
    std::string name;
    std::string left_value;
    std::string right_value;
};

struct DiffReport {
    long left_status = 0;
    long right_status = 0;
    bool status_equal = false;
    bool body_equal = false;
    size_t left_body_bytes = 0;
    size_t right_body_bytes = 0;
    int64_t total_time_delta_us = 0;
    int64_t ttfb_delta_us = 0;
    std::vector<HeaderDiff> header_differences;

    [[nodiscard]] std::string to_human_string() const;
    [[nodiscard]] std::string to_json() const;
};

class RequestDiff {
public:
    [[nodiscard]] static DiffReport compare(const Response& left, const Response& right);
};

struct LatencyStats {
    size_t runs = 0;
    size_t succeeded = 0;
    size_t failed = 0;
    double mean_ms = 0.0;
    double min_ms = 0.0;
    double p50_ms = 0.0;
    double p95_ms = 0.0;
    double p99_ms = 0.0;
    double max_ms = 0.0;
    double requests_per_sec = 0.0;
    double throughput_mb_per_sec = 0.0;
    uint64_t total_bytes = 0;
};

struct BenchmarkResult {
    std::string target_url;
    LatencyStats pax_stats;
    std::optional<LatencyStats> curl_stats;
    std::string curl_binary_used;
    [[nodiscard]] std::string to_human_string() const;
    [[nodiscard]] std::string to_json() const;
};

class BenchmarkLab {
public:
    [[nodiscard]] static BenchmarkResult run(
        Engine& engine,
        const Request& template_req,
        size_t runs,
        size_t warmup_runs = 2,
        bool compare_with_curl = false
    );
};

[[nodiscard]] std::string base64_encode(const uint8_t* data, size_t len);
[[nodiscard]] Result<std::vector<uint8_t>> base64_decode(std::string_view input);

} // namespace pax::labs
