#pragma once

#include "pax/types.hpp"

#include <atomic>
#include <mutex>
#include <string>

namespace pax::observability {

class MetricsRegistry {
public:
    void record_transfer(const Response& res);
    void record_retry();

    [[nodiscard]] uint64_t total_requests() const noexcept { return total_requests_.load(); }
    [[nodiscard]] uint64_t succeeded_requests() const noexcept { return succeeded_requests_.load(); }
    [[nodiscard]] uint64_t failed_requests() const noexcept { return failed_requests_.load(); }
    [[nodiscard]] uint64_t total_retries() const noexcept { return total_retries_.load(); }
    [[nodiscard]] uint64_t total_bytes_downloaded() const noexcept { return bytes_downloaded_.load(); }
    [[nodiscard]] std::string to_json() const;

private:
    std::atomic<uint64_t> total_requests_{0};
    std::atomic<uint64_t> succeeded_requests_{0};
    std::atomic<uint64_t> failed_requests_{0};
    std::atomic<uint64_t> total_retries_{0};
    std::atomic<uint64_t> bytes_downloaded_{0};
    std::atomic<uint64_t> total_latency_us_{0};
};

class StructuredLogger {
public:
    [[nodiscard]] static std::string format_transfer_ndjson(
        const Request& req,
        const Response& res
    );
};

} // namespace pax::observability
