#include "pax/observability.hpp"
#include "pax/security.hpp"

#include <sstream>

namespace pax::observability {

void MetricsRegistry::record_transfer(const Response& res) {
    total_requests_.fetch_add(1, std::memory_order_relaxed);
    if (res.ok()) {
        succeeded_requests_.fetch_add(1, std::memory_order_relaxed);
    } else {
        failed_requests_.fetch_add(1, std::memory_order_relaxed);
    }
    bytes_downloaded_.fetch_add(res.bytes_downloaded, std::memory_order_relaxed);
    if (res.timing.total_us > 0) {
        total_latency_us_.fetch_add(static_cast<uint64_t>(res.timing.total_us), std::memory_order_relaxed);
    }
}

void MetricsRegistry::record_retry() {
    total_retries_.fetch_add(1, std::memory_order_relaxed);
}

std::string MetricsRegistry::to_json() const {
    const uint64_t total = total_requests();
    const uint64_t lat = total_latency_us_.load(std::memory_order_relaxed);
    const double avg_ms = total > 0 ? (static_cast<double>(lat) / static_cast<double>(total) / 1000.0) : 0.0;

    std::ostringstream oss;
    oss << "{"
        << "\"total_requests\":" << total << ","
        << "\"succeeded_requests\":" << succeeded_requests() << ","
        << "\"failed_requests\":" << failed_requests() << ","
        << "\"total_retries\":" << total_retries() << ","
        << "\"bytes_downloaded\":" << total_bytes_downloaded() << ","
        << "\"avg_latency_ms\":" << avg_ms
        << "}";
    return oss.str();
}

std::string StructuredLogger::format_transfer_ndjson(const Request& req, const Response& res) {
    const std::string method = req.method.empty() ? (req.head_only ? "HEAD" : "GET") : req.method;
    const std::string safe_url = security::SecurityValidator::redact_url(req.url);

    std::ostringstream oss;
    oss << "{"
        << "\"event\":\"transfer_complete\","
        << "\"request_id\":\"" << json_escape(res.graph.request_id) << "\","
        << "\"method\":\"" << json_escape(method) << "\","
        << "\"url\":\"" << json_escape(safe_url) << "\","
        << "\"status\":\"" << status_code_name(res.status) << "\","
        << "\"http_status\":" << res.http_status << ","
        << "\"http_version\":\"" << json_escape(res.http_version_used) << "\","
        << "\"bytes_downloaded\":" << res.bytes_downloaded << ","
        << "\"dns_us\":" << res.timing.dns_us << ","
        << "\"connect_us\":" << res.timing.connect_us << ","
        << "\"tls_us\":" << res.timing.tls_us << ","
        << "\"ttfb_us\":" << res.timing.ttfb_us << ","
        << "\"total_us\":" << res.timing.total_us << ","
        << "\"error\":\"" << json_escape(res.error_message) << "\""
        << "}";
    return oss.str();
}

} // namespace pax::observability
