#include "pax/client.hpp"

namespace pax {

Engine::Engine()
    : Engine(std::make_unique<transport::LibcurlBackend>()) {}

Engine::Engine(std::unique_ptr<transport::ITransportBackend> backend)
    : backend_(std::move(backend)),
      scheduler_(std::make_unique<scheduler::TransferScheduler>(
          *backend_, intelligence_, plugins_, metrics_)) {}

Engine::~Engine() {
    shutdown();
}

RuntimeCapabilities Engine::capabilities() const {
    return backend_->capabilities();
}

Response Engine::execute(const Request& req) {
    return scheduler_->execute_one(req);
}

std::vector<Response> Engine::execute_batch(const std::vector<Request>& requests, size_t max_concurrency) {
    return scheduler_->execute_many(requests, max_concurrency);
}

Error Engine::load_plugin(const std::string& path) {
    return plugins_.load_dynamic(path);
}

std::string Engine::metrics_json() const {
    return metrics_.to_json();
}

void Engine::shutdown() {
    if (scheduler_) {
        scheduler_->request_shutdown();
    }
    plugins_.unload_all();
}

} // namespace pax
