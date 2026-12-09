#include "pax/scheduler.hpp"
#include "pax/diagnostics.hpp"
#include "pax/execution_graph.hpp"
#include "pax/security.hpp"

#include <atomic>
#include <chrono>
#include <sstream>
#include <thread>

namespace pax::scheduler {

namespace {

std::atomic<uint64_t> g_request_seq{1};

std::string next_request_id() {
    const uint64_t id = g_request_seq.fetch_add(1, std::memory_order_relaxed);
    std::ostringstream oss;
    oss << "req-" << id;
    return oss.str();
}

void sleep_interruptible_ms(
    int64_t delay_ms,
    const std::atomic<bool>& shutdown_flag,
    const std::function<bool()>& cancel_check
) {
    int64_t remaining = delay_ms;
    while (remaining > 0) {
        if (shutdown_flag.load(std::memory_order_relaxed)) return;
        if (cancel_check && cancel_check()) return;
        const int64_t slice = remaining > 25 ? 25 : remaining;
        std::this_thread::sleep_for(std::chrono::milliseconds(slice));
        remaining -= slice;
    }
}

} // namespace

TransferScheduler::TransferScheduler(
    transport::ITransportBackend& backend,
    intelligence::IntelligenceEngine& intelligence,
    plugins::PluginManager& plugins,
    observability::MetricsRegistry& metrics
)
    : backend_(backend),
      intelligence_(intelligence),
      plugins_(plugins),
      metrics_(metrics) {}

void TransferScheduler::request_shutdown() noexcept {
    shutdown_requested_.store(true, std::memory_order_relaxed);
    backend_.shutdown();
}

Response TransferScheduler::execute_one(const Request& req) {
    auto res = execute_many({req}, 1);
    return res.empty() ? Response{} : std::move(res.front());
}

std::vector<Response> TransferScheduler::execute_many(
    const std::vector<Request>& requests,
    size_t max_concurrency
) {
    std::vector<Response> results(requests.size());
    if (requests.empty()) return results;

    const auto caps = backend_.capabilities();
    const auto start_wall = std::chrono::steady_clock::now();

    struct PendingItem {
        size_t original_index = 0;
        intelligence::ExecutionPlan plan;
        graph::ExecutionGraphBuilder graph;
        int attempts_completed = 0;
        bool active = false;
    };

    std::vector<PendingItem> items;
    items.reserve(requests.size());

    for (size_t i = 0; i < requests.size(); ++i) {
        PendingItem item{i, {}, graph::ExecutionGraphBuilder(next_request_id()), 0, false};

        if (shutdown_requested_.load(std::memory_order_relaxed) ||
            (requests[i].cancel_check && requests[i].cancel_check())) {
            Response cancelled;
            cancelled.status = StatusCode::Cancelled;
            cancelled.error_message = "Transfer cancelled before dispatch";
            item.graph.record_stage("ValidateInput", "failed", 0, 1, cancelled.error_message);
            cancelled.graph = item.graph.build();
            cancelled.diagnostics = diagnostics::DiagnosticAnalyzer::analyze(requests[i], cancelled, {});
            metrics_.record_transfer(cancelled);
            results[i] = std::move(cancelled);
            items.push_back(std::move(item));
            continue;
        }

        const auto t_val0 = std::chrono::steady_clock::now();
        if (auto err = security::SecurityValidator::validate_request(requests[i], &caps); !err.ok()) {
            const auto t_val1 = std::chrono::steady_clock::now();
            const int64_t val_us = std::chrono::duration_cast<std::chrono::microseconds>(t_val1 - t_val0).count();
            Response invalid;
            invalid.status = err.code;
            invalid.error_message = err.message;
            item.graph.record_stage("ValidateInput", "failed", val_us, 1, err.message);
            invalid.graph = item.graph.build();
            invalid.diagnostics = diagnostics::DiagnosticAnalyzer::analyze(requests[i], invalid, {});
            metrics_.record_transfer(invalid);
            results[i] = std::move(invalid);
            items.push_back(std::move(item));
            continue;
        }
        const auto t_val1 = std::chrono::steady_clock::now();
        const int64_t val_us = std::chrono::duration_cast<std::chrono::microseconds>(t_val1 - t_val0).count();
        item.graph.record_stage("ValidateInput", "ok", val_us, 1, "validated URL, scheme & headers");

        const auto t_intel0 = std::chrono::steady_clock::now();
        item.plan = intelligence_.plan(requests[i], caps);
        const auto t_intel1 = std::chrono::steady_clock::now();
        const int64_t intel_us = std::chrono::duration_cast<std::chrono::microseconds>(t_intel1 - t_intel0).count();
        item.graph.record_stage("IntelligencePlan", "ok", intel_us, 1,
                                std::to_string(item.plan.decisions.size()) + " automatic policy decisions");

        if (auto perr = plugins_.run_pre_request(item.plan.effective_request); !perr.ok()) {
            Response blocked;
            blocked.status = perr.code;
            blocked.error_message = perr.message;
            item.graph.record_stage("PluginPreRequest", "failed", 0, 1, perr.message);
            blocked.graph = item.graph.build();
            blocked.diagnostics = diagnostics::DiagnosticAnalyzer::analyze(
                item.plan.effective_request, blocked, item.plan.notes);
            metrics_.record_transfer(blocked);
            results[i] = std::move(blocked);
            items.push_back(std::move(item));
            continue;
        }

        item.active = true;
        items.push_back(std::move(item));
    }

    // Iterative batch execution + transient retry rounds
    while (true) {
        std::vector<size_t> batch_item_indices;
        std::vector<Request> batch_reqs;

        for (size_t idx = 0; idx < items.size(); ++idx) {
            if (items[idx].active) {
                batch_item_indices.push_back(idx);
                batch_reqs.push_back(items[idx].plan.effective_request);
            }
        }
        if (batch_reqs.empty()) break;

        const size_t conc = std::max<size_t>(1, max_concurrency);
        auto batch_res = backend_.execute_batch(batch_reqs, conc);

        int64_t next_round_sleep_ms = 0;
        for (size_t b = 0; b < batch_item_indices.size(); ++b) {
            auto& item = items[batch_item_indices[b]];
            ++item.attempts_completed;

            Response res = std::move(batch_res[b]);
            const int64_t elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::steady_clock::now() - start_wall)
                                           .count();

            auto retry_dir = intelligence_.evaluate_retry(
                item.plan, res, item.attempts_completed, elapsed_ms);
            if (retry_dir.should_retry && !shutdown_requested_.load(std::memory_order_relaxed)) {
                item.graph.record_stage("RetryBackoff", "ok", retry_dir.backoff_ms * 1000,
                                        item.attempts_completed,
                                        "retrying (" + retry_dir.reason + ")");
                metrics_.record_retry();
                next_round_sleep_ms = std::max(next_round_sleep_ms, retry_dir.backoff_ms);
                results[item.original_index] = std::move(res);
                continue;
            }

            // Finalize Execution Graph, Intelligence feedback, Diagnostics, Plugins & Metrics
            if (item.plan.effective_request.fail_on_http_error &&
                !item.plan.effective_request.fail_with_body &&
                res.ok() && res.http_status >= 400) {
                res.status = StatusCode::ProtocolError;
                res.error_message = "HTTP error response " + std::to_string(res.http_status) + " (--fail)";
            }

            item.graph.populate_from_timing(item.plan.effective_request, res, item.attempts_completed);
            res.graph = item.graph.build();
            res.diagnostics = diagnostics::DiagnosticAnalyzer::analyze(
                item.plan.effective_request, res, item.plan.notes);

            intelligence_.observe(item.plan, res);
            plugins_.run_post_response(item.plan.effective_request, res);
            metrics_.record_transfer(res);

            results[item.original_index] = std::move(res);
            item.active = false;
        }

        if (next_round_sleep_ms > 0) {
            sleep_interruptible_ms(next_round_sleep_ms, shutdown_requested_, {});
        }
    }

    return results;
}

} // namespace pax::scheduler
