#pragma once

#include "pax/intelligence.hpp"
#include "pax/observability.hpp"
#include "pax/plugins.hpp"
#include "pax/transport.hpp"
#include "pax/types.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <vector>

namespace pax::scheduler {

class TransferScheduler {
public:
    TransferScheduler(
        transport::ITransportBackend& backend,
        intelligence::IntelligenceEngine& intelligence,
        plugins::PluginManager& plugins,
        observability::MetricsRegistry& metrics
    );

    [[nodiscard]] Response execute_one(const Request& req);
    [[nodiscard]] std::vector<Response> execute_many(
        const std::vector<Request>& requests,
        size_t max_concurrency
    );

    void request_shutdown() noexcept;
    [[nodiscard]] bool is_shutting_down() const noexcept { return shutdown_requested_.load(); }

private:
    transport::ITransportBackend& backend_;
    intelligence::IntelligenceEngine& intelligence_;
    plugins::PluginManager& plugins_;
    observability::MetricsRegistry& metrics_;
    std::atomic<bool> shutdown_requested_{false};
};

} // namespace pax::scheduler
