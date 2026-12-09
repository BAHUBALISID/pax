#pragma once

#include "pax/security.hpp"
#include "pax/types.hpp"

#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace pax::intelligence {

enum class DecisionOrigin {
    Auto,
    UserExplicit
};

struct PolicyDecision {
    std::string submodule;
    std::string key;
    std::string value;
    DecisionOrigin origin = DecisionOrigin::Auto;
};

struct OriginTelemetry {
    double ewma_ttfb_ms = 0.0;
    double ewma_total_ms = 0.0;
    uint64_t ok_count = 0;
    uint64_t protocol_or_h2_failures = 0;
    uint64_t transient_failures = 0;
    bool prefer_http1_fallback = false;
};

class AdaptiveTransportTracker {
public:
    void record_outcome(std::string_view origin_key, const Response& res);
    [[nodiscard]] std::optional<OriginTelemetry> inspect(std::string_view origin_key) const;
    [[nodiscard]] HttpVersionPreference recommend_http_version(
        std::string_view origin_key,
        const Request& req,
        const RuntimeCapabilities& caps
    ) const;

private:
    mutable std::mutex mu_;
    std::unordered_map<std::string, OriginTelemetry> origins_;
};

struct DnsCacheEntry {
    std::string host;
    std::vector<std::string> resolved_addrs;
    std::chrono::steady_clock::time_point updated_at;
    int64_t last_lookup_us = 0;
};

class DnsCache {
public:
    void record(std::string host, std::string ip, int64_t lookup_us);
    [[nodiscard]] std::optional<DnsCacheEntry> lookup(std::string_view host) const;
    [[nodiscard]] size_t size() const;

private:
    mutable std::mutex mu_;
    std::unordered_map<std::string, DnsCacheEntry> entries_;
};

struct RetryDirective {
    bool should_retry = false;
    int64_t backoff_ms = 0;
    std::string reason;
};

struct ExecutionPlan {
    Request effective_request;
    std::string origin_key;
    int effective_max_retries = 0;
    int64_t base_retry_delay_ms = 200;
    bool compression_auto_enabled = false;
    std::vector<PolicyDecision> decisions;
    std::vector<std::string> notes;
};

/// Coordinates all 10 Intelligence Engine submodules on every request automatically
/// while respecting explicit user flags and never fabricating deceptive fingerprints.
class IntelligenceEngine {
public:
    [[nodiscard]] ExecutionPlan plan(const Request& user_req, const RuntimeCapabilities& caps) const;

    [[nodiscard]] RetryDirective evaluate_retry(
        const ExecutionPlan& plan,
        const Response& last_res,
        int attempt_index, // 1-based completed attempt
        int64_t elapsed_ms
    ) const;

    void observe(const ExecutionPlan& plan, const Response& res);

    [[nodiscard]] AdaptiveTransportTracker& adaptive() noexcept { return adaptive_; }
    [[nodiscard]] const AdaptiveTransportTracker& adaptive() const noexcept { return adaptive_; }
    [[nodiscard]] DnsCache& dns_cache() noexcept { return dns_cache_; }
    [[nodiscard]] const DnsCache& dns_cache() const noexcept { return dns_cache_; }

private:
    AdaptiveTransportTracker adaptive_;
    DnsCache dns_cache_;
};

[[nodiscard]] bool is_idempotent_method(std::string_view method) noexcept;
[[nodiscard]] std::optional<int64_t> parse_retry_after_ms(std::string_view value);

} // namespace pax::intelligence
