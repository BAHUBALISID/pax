#pragma once

#include "pax/types.hpp"

#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pax::transport {

class ITransportBackend {
public:
    virtual ~ITransportBackend() = default;

    [[nodiscard]] virtual std::string name() const = 0;
    [[nodiscard]] virtual RuntimeCapabilities capabilities() const = 0;

    /// Executes a single prepared Request using the backend's connection/TLS/DNS pools.
    [[nodiscard]] virtual Response execute(const Request& req) = 0;

    /// Executes multiple requests concurrently up to max_concurrency using native backend multiplexing.
    [[nodiscard]] virtual std::vector<Response> execute_batch(
        const std::vector<Request>& requests,
        size_t max_concurrency
    ) = 0;

    virtual void shutdown() = 0;
};

/// Production libcurl transport backend utilizing:
/// - CURLSH* with thread-safe std::mutex locking for DNS, SSL session, connection & cookie cache sharing
/// - CURLM* multi interface with CURLPIPE_MULTIPLEX for concurrent HTTP/2 & HTTP/3 multiplexing
/// - Reusable CURL* handles + zero-bloat streaming callbacks
class LibcurlBackend final : public ITransportBackend {
public:
    explicit LibcurlBackend(size_t max_host_connections = 6, size_t max_total_connections = 64);
    ~LibcurlBackend() override;

    LibcurlBackend(const LibcurlBackend&) = delete;
    LibcurlBackend& operator=(const LibcurlBackend&) = delete;

    [[nodiscard]] std::string name() const override { return "libcurl"; }
    [[nodiscard]] RuntimeCapabilities capabilities() const override;

    [[nodiscard]] Response execute(const Request& req) override;
    [[nodiscard]] std::vector<Response> execute_batch(
        const std::vector<Request>& requests,
        size_t max_concurrency
    ) override;

    void shutdown() override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace pax::transport
