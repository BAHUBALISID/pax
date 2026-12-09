#include "pax/execution_graph.hpp"

#include <sstream>

namespace pax::graph {

ExecutionGraphBuilder::ExecutionGraphBuilder(std::string request_id) {
    data_.request_id = std::move(request_id);
}

void ExecutionGraphBuilder::record_stage(
    std::string stage,
    std::string status,
    int64_t duration_us,
    int attempt,
    std::string detail
) {
    data_.nodes.push_back(ExecutionNode{
        std::move(stage),
        std::move(status),
        duration_us < 0 ? 0 : duration_us,
        attempt,
        std::move(detail)
    });
}

void ExecutionGraphBuilder::populate_from_timing(
    const Request& req,
    const Response& res,
    int attempts_used
) {
    const int64_t dns_dur = res.timing.dns_us;
    const int64_t conn_dur = res.timing.connect_us > res.timing.dns_us
                                 ? (res.timing.connect_us - res.timing.dns_us)
                                 : 0;
    const int64_t tls_dur = res.timing.tls_us > res.timing.connect_us
                                ? (res.timing.tls_us - res.timing.connect_us)
                                : 0;
    const int64_t ttfb_base = res.timing.tls_us > 0 ? res.timing.tls_us : res.timing.connect_us;
    const int64_t ttfb_dur = res.timing.ttfb_us > ttfb_base ? (res.timing.ttfb_us - ttfb_base) : 0;
    const int64_t xfer_dur = res.timing.transfer_us();

    record_stage("DnsLookup", res.status == StatusCode::DnsFailure ? "failed" : "ok",
                 dns_dur, attempts_used, res.remote_ip);

    record_stage("TcpConnect",
                 res.status == StatusCode::ConnectFailure ? "failed" : (res.timing.connect_us > 0 ? "ok" : "skipped"),
                 conn_dur, attempts_used,
                 res.remote_ip.empty() ? "" : (res.remote_ip + ":" + std::to_string(res.remote_port)));

    if (!req.proxy.url.empty()) {
        record_stage("ProxyTunnel",
                     res.status == StatusCode::ProxyFailure ? "failed" : "ok",
                     0, attempts_used, req.proxy.url);
    }

    const bool is_tls_scheme = req.url.rfind("https://", 0) == 0 ||
                               req.url.rfind("ftps://", 0) == 0 ||
                               req.url.rfind("wss://", 0) == 0;
    if (is_tls_scheme) {
        std::string tls_detail = res.tls_version_used;
        if (!res.tls_cipher.empty()) {
            if (!tls_detail.empty()) tls_detail += " / ";
            tls_detail += res.tls_cipher;
        }
        record_stage("TlsHandshake",
                     res.status == StatusCode::TlsFailure ? "failed" : (res.timing.tls_us > 0 ? "ok" : "skipped"),
                     tls_dur, attempts_used, tls_detail);
    }

    record_stage("ProtocolNegotiation",
                 res.status == StatusCode::ProtocolError ? "failed" : "ok",
                 0, attempts_used, res.http_version_used);

    record_stage("FirstByteWait",
                 res.http_status > 0 ? "ok" : (res.ok() ? "ok" : "failed"),
                 ttfb_dur, attempts_used,
                 res.http_status > 0 ? ("HTTP " + std::to_string(res.http_status)) : "");

    record_stage("PayloadTransfer",
                 res.ok() ? "ok" : "failed",
                 xfer_dur, attempts_used,
                 std::to_string(res.bytes_downloaded) + " bytes");

    record_stage("Complete",
                 res.ok() ? "ok" : "failed",
                 res.timing.total_us, attempts_used,
                 res.ok() ? "transfer completed" : res.error_message);
}

ExecutionGraphData ExecutionGraphBuilder::build() const {
    return data_;
}

} // namespace pax::graph
