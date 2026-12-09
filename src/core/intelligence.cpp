#include "pax/intelligence.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>

namespace pax::intelligence {

namespace {

bool has_header_ci(const std::vector<Header>& headers, std::string_view target_name) {
    const std::string lower = to_lower_ascii(target_name);
    for (const auto& h : headers) {
        if (to_lower_ascii(h.name) == lower) {
            return true;
        }
    }
    return false;
}

bool is_http_or_https(std::string_view scheme) noexcept {
    return scheme == "http" || scheme == "https";
}

} // namespace

bool is_idempotent_method(std::string_view method) noexcept {
    const std::string upper = [&]() {
        std::string s;
        s.reserve(method.size());
        for (unsigned char c : method) s.push_back(static_cast<char>(std::toupper(c)));
        return s;
    }();
    return upper.empty() || upper == "GET" || upper == "HEAD" || upper == "OPTIONS" ||
           upper == "PUT" || upper == "DELETE" || upper == "TRACE";
}

std::optional<int64_t> parse_retry_after_ms(std::string_view value) {
    const std::string trimmed = trim_ascii(value);
    if (trimmed.empty()) return std::nullopt;
    for (unsigned char c : trimmed) {
        if (!std::isdigit(c)) return std::nullopt;
    }
    try {
        const long long seconds = std::stoll(trimmed);
        if (seconds < 0) return std::nullopt;
        return static_cast<int64_t>(std::min<long long>(seconds, 60) * 1000LL);
    } catch (...) {
        return std::nullopt;
    }
}

void AdaptiveTransportTracker::record_outcome(std::string_view origin_key, const Response& res) {
    if (origin_key.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    auto& telemetry = origins_[std::string(origin_key)];

    const double ttfb_ms = static_cast<double>(res.timing.ttfb_us) / 1000.0;
    const double total_ms = static_cast<double>(res.timing.total_us) / 1000.0;
    constexpr double kAlpha = 0.25;

    if (res.ok()) {
        ++telemetry.ok_count;
        telemetry.ewma_ttfb_ms = telemetry.ok_count == 1
                                     ? ttfb_ms
                                     : (kAlpha * ttfb_ms + (1.0 - kAlpha) * telemetry.ewma_ttfb_ms);
        telemetry.ewma_total_ms = telemetry.ok_count == 1
                                      ? total_ms
                                      : (kAlpha * total_ms + (1.0 - kAlpha) * telemetry.ewma_total_ms);
    } else if (res.status == StatusCode::ProtocolError) {
        ++telemetry.protocol_or_h2_failures;
        if (telemetry.protocol_or_h2_failures >= 2) {
            telemetry.prefer_http1_fallback = true;
        }
    } else if (res.status == StatusCode::Timeout || res.status == StatusCode::ConnectFailure) {
        ++telemetry.transient_failures;
    }
}

std::optional<OriginTelemetry> AdaptiveTransportTracker::inspect(std::string_view origin_key) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = origins_.find(std::string(origin_key));
    if (it == origins_.end()) return std::nullopt;
    return it->second;
}

HttpVersionPreference AdaptiveTransportTracker::recommend_http_version(
    std::string_view origin_key,
    const Request& req,
    const RuntimeCapabilities& caps
) const {
    if (req.http_version != HttpVersionPreference::Auto) {
        return req.http_version;
    }
    const auto origin = inspect(origin_key);
    if (origin && origin->prefer_http1_fallback) {
        return HttpVersionPreference::Http1_1;
    }
    if (caps.http2) {
        return HttpVersionPreference::Http2Tls;
    }
    return HttpVersionPreference::Http1_1;
}

void DnsCache::record(std::string host, std::string ip, int64_t lookup_us) {
    if (host.empty() || ip.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    auto& entry = entries_[to_lower_ascii(host)];
    entry.host = to_lower_ascii(host);
    if (std::find(entry.resolved_addrs.begin(), entry.resolved_addrs.end(), ip) == entry.resolved_addrs.end()) {
        entry.resolved_addrs.push_back(std::move(ip));
    }
    entry.updated_at = std::chrono::steady_clock::now();
    entry.last_lookup_us = lookup_us;
}

std::optional<DnsCacheEntry> DnsCache::lookup(std::string_view host) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = entries_.find(to_lower_ascii(host));
    if (it == entries_.end()) return std::nullopt;
    return it->second;
}

size_t DnsCache::size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return entries_.size();
}

ExecutionPlan IntelligenceEngine::plan(const Request& user_req, const RuntimeCapabilities& caps) const {
    ExecutionPlan plan;
    plan.effective_request = user_req;

    const auto origin = security::SecurityValidator::parse_origin(user_req.url);
    if (origin.valid) {
        plan.origin_key = origin.scheme + "://" + origin.host + ":" + std::to_string(origin.port);
    }

    // 1. Header Policy Engine
    if (!user_req.user_agent.has_value() && !has_header_ci(user_req.headers, "User-Agent")) {
        plan.effective_request.user_agent = "pax/" + (caps.pax_version.empty() ? std::string("0.1.0") : caps.pax_version);
        plan.decisions.push_back({"HeaderPolicy", "User-Agent", *plan.effective_request.user_agent, DecisionOrigin::Auto});
        plan.notes.push_back("HeaderPolicy: assigned default User-Agent (override via -A/--user-agent)");
    } else {
        plan.decisions.push_back({"HeaderPolicy", "User-Agent", "explicit", DecisionOrigin::UserExplicit});
    }

    if (!has_header_ci(plan.effective_request.headers, "Accept")) {
        plan.effective_request.headers.push_back({"Accept", "*/*"});
        plan.decisions.push_back({"HeaderPolicy", "Accept", "*/*", DecisionOrigin::Auto});
    }

    // Auto Content-Type for body-bearing POST/PUT/PATCH when omitted (matching curl convention)
    const bool has_body_data = plan.effective_request.has_explicit_body || !plan.effective_request.body.empty();
    if (has_body_data && plan.effective_request.form_parts.empty() &&
        !plan.effective_request.get_with_data &&
        !has_header_ci(plan.effective_request.headers, "Content-Type")) {
        plan.effective_request.headers.push_back({"Content-Type", "application/x-www-form-urlencoded"});
        plan.decisions.push_back({"HeaderPolicy", "Content-Type", "application/x-www-form-urlencoded", DecisionOrigin::Auto});
    }

    // 2. Protocol Negotiation Engine
    if (is_http_or_https(origin.scheme)) {
        const auto rec_ver = adaptive_.recommend_http_version(plan.origin_key, user_req, caps);
        plan.effective_request.http_version = rec_ver;
        const bool is_explicit = (user_req.http_version != HttpVersionPreference::Auto) || user_req.http2_prior_knowledge;
        const char* ver_label = user_req.http2_prior_knowledge
                                    ? "HTTP/2 Prior Knowledge"
                                    : (rec_ver == HttpVersionPreference::Http2Tls || rec_ver == HttpVersionPreference::Http2)
                                          ? "HTTP/2 (ALPN over TLS)"
                                          : (rec_ver == HttpVersionPreference::Http3 || rec_ver == HttpVersionPreference::Http3Only)
                                                ? "HTTP/3 (QUIC)"
                                                : (rec_ver == HttpVersionPreference::Http1_0 ? "HTTP/1.0" : "HTTP/1.1");
        plan.decisions.push_back({"ProtocolNegotiator", "http_version", ver_label,
                                  is_explicit ? DecisionOrigin::UserExplicit : DecisionOrigin::Auto});
        plan.notes.push_back(std::string("ProtocolNegotiator: ") + ver_label);
    }

    // 3. TLS Configuration Engine
    if (!plan.effective_request.tls.insecure_explicit) {
        plan.effective_request.tls.verify_peer = true;
        plan.effective_request.tls.verify_host = true;
        if (plan.effective_request.tls.min_version == TlsVersion::Default) {
            plan.effective_request.tls.min_version = TlsVersion::Tls1_2;
        }
        plan.effective_request.tls.enable_session_reuse = !plan.effective_request.tls.no_sessionid;
        plan.decisions.push_back({"TlsPolicy", "minimum_tls", "1.2+ (strict verify + session reuse)", DecisionOrigin::Auto});
        plan.notes.push_back("TlsPolicy: enforcing TLS >= 1.2, strict peer/host verification, and session reuse");
    } else {
        plan.effective_request.tls.verify_peer = false;
        plan.effective_request.tls.verify_host = false;
        plan.decisions.push_back({"TlsPolicy", "verify_peer", "disabled (-k/-sk)", DecisionOrigin::UserExplicit});
        plan.notes.push_back("TlsPolicy: certificate verification disabled by explicit user flag");
    }

    // Resolve automatic `-C -` (`resume_from == -2`) against local target file size if present
    if (plan.effective_request.resume_from == -2) {
        std::string target_file = plan.effective_request.output_path;
        if (target_file.empty() && plan.effective_request.remote_name) {
            if (auto safe_name = security::SecurityValidator::derive_safe_remote_filename(plan.effective_request.url);
                safe_name.ok()) {
                target_file = *safe_name.value;
            }
        }
        if (!target_file.empty() && !plan.effective_request.output_dir.empty()) {
            target_file = (std::filesystem::path(plan.effective_request.output_dir) / target_file).string();
        }
        std::error_code ec;
        if (!target_file.empty() && std::filesystem::exists(target_file, ec) && !ec) {
            const auto sz = std::filesystem::file_size(target_file, ec);
            plan.effective_request.resume_from = (!ec && sz > 0) ? static_cast<int64_t>(sz) : 0;
        } else {
            plan.effective_request.resume_from = 0;
        }
        plan.notes.push_back("ResumePolicy: resolved -C - byte offset to " +
                             std::to_string(plan.effective_request.resume_from));
    }

    // 4 & 5. Session Manager & Connection Manager
    if (!plan.effective_request.cookies.cookie_jar_path.empty() || !plan.effective_request.cookies.inline_or_file.empty()) {
        plan.decisions.push_back({"SessionManager", "cookies", "active", DecisionOrigin::UserExplicit});
    }
    plan.decisions.push_back({"ConnectionManager", "pool_key", plan.origin_key.empty() ? "default" : plan.origin_key, DecisionOrigin::Auto});
    plan.notes.push_back("ConnectionManager: shared persistent connection & TLS session pool active");

    // 6. DNS Cache Engine
    if (origin.valid && !origin.host.empty()) {
        if (auto cached = dns_cache_.lookup(origin.host)) {
            plan.notes.push_back("DnsCache: warm address entry for " + origin.host + " -> " + cached->resolved_addrs.front());
        } else {
            plan.notes.push_back("DnsCache: shared multi/share resolver cache primed for " + origin.host);
        }
    }

    // 7. Compression Negotiation Engine
    if (is_http_or_https(origin.scheme) && !user_req.raw_http) {
        const bool user_specified_ae = has_header_ci(plan.effective_request.headers, "Accept-Encoding");
        const bool has_range = !plan.effective_request.range.empty() || plan.effective_request.resume_from >= 0;
        if (user_req.compressed.has_value()) {
            plan.compression_auto_enabled = *user_req.compressed;
            plan.decisions.push_back({"CompressionPolicy", "auto_decode",
                                      plan.compression_auto_enabled ? "enabled" : "disabled",
                                      DecisionOrigin::UserExplicit});
        } else if (!user_specified_ae && !has_range && !plan.effective_request.head_only) {
            plan.compression_auto_enabled = true;
            plan.effective_request.compressed = true;
            plan.decisions.push_back({"CompressionPolicy", "auto_decode", "enabled (zstd/br/gzip)", DecisionOrigin::Auto});
            plan.notes.push_back("CompressionPolicy: automatic Accept-Encoding negotiation & transparent decode active");
        }
    }

    // 8. Retry Policy Engine
    std::string effective_method = plan.effective_request.method;
    if (effective_method.empty()) {
        if (plan.effective_request.head_only) effective_method = "HEAD";
        else if (has_body_data || !plan.effective_request.form_parts.empty()) effective_method = "POST";
        else effective_method = "GET";
    }
    if (user_req.retry.max_retries >= 0) {
        plan.effective_max_retries = user_req.retry.max_retries;
        plan.base_retry_delay_ms = user_req.retry.retry_delay_ms >= 0 ? user_req.retry.retry_delay_ms : 250;
        plan.decisions.push_back({"RetryPolicy", "max_retries", std::to_string(plan.effective_max_retries), DecisionOrigin::UserExplicit});
    } else if (is_idempotent_method(effective_method)) {
        plan.effective_max_retries = 1;
        plan.base_retry_delay_ms = 200;
        plan.decisions.push_back({"RetryPolicy", "max_retries", "1 (auto idempotent transient protection)", DecisionOrigin::Auto});
        plan.notes.push_back("RetryPolicy: 1 automatic retry armed for transient transport/5xx faults on idempotent " + effective_method);
    } else {
        plan.effective_max_retries = 0;
        plan.decisions.push_back({"RetryPolicy", "max_retries", "0 (non-idempotent safety)", DecisionOrigin::Auto});
    }

    // 9. Scheduler Policy (safe default connect ceiling if user passed 0)
    if (plan.effective_request.connect_timeout_ms == 0) {
        plan.effective_request.connect_timeout_ms = 30000;
        plan.decisions.push_back({"SchedulerPolicy", "connect_timeout_ms", "30000", DecisionOrigin::Auto});
    } else {
        plan.decisions.push_back({"SchedulerPolicy", "connect_timeout_ms",
                                  std::to_string(plan.effective_request.connect_timeout_ms),
                                  DecisionOrigin::UserExplicit});
    }

    return plan;
}

RetryDirective IntelligenceEngine::evaluate_retry(
    const ExecutionPlan& plan,
    const Response& last_res,
    int attempt_index,
    int64_t elapsed_ms
) const {
    if (attempt_index > plan.effective_max_retries) {
        return {false, 0, "retry budget exhausted"};
    }
    if (plan.effective_request.retry.retry_max_time_ms > 0 &&
        elapsed_ms >= plan.effective_request.retry.retry_max_time_ms) {
        return {false, 0, "retry-max-time ceiling reached"};
    }
    if (last_res.status == StatusCode::Cancelled ||
        last_res.status == StatusCode::SecurityViolation ||
        last_res.status == StatusCode::InvalidArgument ||
        last_res.status == StatusCode::TlsFailure) {
        return {false, 0, "non-retryable error category"};
    }

    const bool transient_transport =
        last_res.status == StatusCode::DnsFailure ||
        last_res.status == StatusCode::Timeout ||
        last_res.status == StatusCode::ProtocolError ||
        (last_res.status == StatusCode::ConnectFailure &&
         (plan.effective_request.retry.retry_connrefused || plan.effective_request.retry.retry_all_errors));

    const bool transient_http =
        last_res.status == StatusCode::Ok &&
        (last_res.http_status == 408 || last_res.http_status == 429 ||
         last_res.http_status == 500 || last_res.http_status == 502 ||
         last_res.http_status == 503 || last_res.http_status == 504);

    if (!transient_transport && !transient_http && !plan.effective_request.retry.retry_all_errors) {
        return {false, 0, "response not transient"};
    }

    // Exponential backoff capped cleanly at 10s, respecting Retry-After header when present
    const int shift = std::min(attempt_index - 1, 5);
    int64_t delay_ms = std::min<int64_t>(plan.base_retry_delay_ms * (1LL << shift), 10000);
    if (auto ra = last_res.find_header("Retry-After")) {
        if (auto parsed_ra = parse_retry_after_ms(*ra)) {
            delay_ms = std::max(delay_ms, *parsed_ra);
        }
    }

    return {true, delay_ms,
            transient_http ? ("HTTP " + std::to_string(last_res.http_status)) : status_code_name(last_res.status)};
}

void IntelligenceEngine::observe(const ExecutionPlan& plan, const Response& res) {
    if (!plan.origin_key.empty()) {
        adaptive_.record_outcome(plan.origin_key, res);
    }
    if (res.ok() && !res.remote_ip.empty()) {
        const auto origin = security::SecurityValidator::parse_origin(plan.effective_request.url);
        if (origin.valid && !origin.host.empty()) {
            dns_cache_.record(origin.host, res.remote_ip, res.timing.dns_us);
        }
    }
}

} // namespace pax::intelligence
