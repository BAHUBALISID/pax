#pragma once

#include "pax/intelligence.hpp"
#include "pax/observability.hpp"
#include "pax/plugins.hpp"
#include "pax/scheduler.hpp"
#include "pax/transport.hpp"
#include "pax/types.hpp"

#include <memory>
#include <vector>

namespace pax {

class Engine {
public:
    Engine();
    explicit Engine(std::unique_ptr<transport::ITransportBackend> backend);
    ~Engine();

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    [[nodiscard]] RuntimeCapabilities capabilities() const;
    [[nodiscard]] Response execute(const Request& req);
    [[nodiscard]] std::vector<Response> execute_batch(
        const std::vector<Request>& requests,
        size_t max_concurrency = 20
    );

    [[nodiscard]] Error load_plugin(const std::string& path);
    [[nodiscard]] std::string metrics_json() const;
    void shutdown();

    [[nodiscard]] intelligence::IntelligenceEngine& intelligence() noexcept { return intelligence_; }
    [[nodiscard]] observability::MetricsRegistry& metrics() noexcept { return metrics_; }
    [[nodiscard]] plugins::PluginManager& plugins() noexcept { return plugins_; }

private:
    std::unique_ptr<transport::ITransportBackend> backend_;
    intelligence::IntelligenceEngine intelligence_;
    plugins::PluginManager plugins_;
    observability::MetricsRegistry metrics_;
    std::unique_ptr<scheduler::TransferScheduler> scheduler_;
};

} // namespace pax
