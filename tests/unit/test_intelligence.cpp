#include "pax/intelligence.hpp"

#include <gtest/gtest.h>

using namespace pax;
using namespace pax::intelligence;

TEST(IntelligenceEngineTest, AutomaticallyEnablesSafeDefaultsWithoutOverridingExplicitUserIntent) {
    IntelligenceEngine engine;
    RuntimeCapabilities caps;
    caps.pax_version = "0.1.0";
    caps.http2 = true;
    caps.libz = true;

    Request req;
    req.url = "https://example.com/data";

    auto plan = engine.plan(req, caps);
    ASSERT_TRUE(plan.effective_request.user_agent.has_value());
    EXPECT_EQ(*plan.effective_request.user_agent, "pax/0.1.0");
    EXPECT_EQ(plan.effective_request.http_version, HttpVersionPreference::Http2Tls);
    EXPECT_TRUE(plan.effective_request.tls.verify_peer);
    EXPECT_TRUE(plan.effective_request.tls.verify_host);
    EXPECT_EQ(plan.effective_request.tls.min_version, TlsVersion::Tls1_2);
    EXPECT_TRUE(plan.effective_request.compressed.value_or(false));
    EXPECT_EQ(plan.effective_max_retries, 1);

    // Explicit overrides must win cleanly
    Request explicit_req;
    explicit_req.url = "https://example.com/data";
    explicit_req.user_agent = "CustomAgent/9.9";
    explicit_req.http_version = HttpVersionPreference::Http1_1;
    explicit_req.compressed = false;
    explicit_req.retry.max_retries = 0;
    explicit_req.connect_timeout_ms = 2500;

    auto explicit_plan = engine.plan(explicit_req, caps);
    EXPECT_EQ(*explicit_plan.effective_request.user_agent, "CustomAgent/9.9");
    EXPECT_EQ(explicit_plan.effective_request.http_version, HttpVersionPreference::Http1_1);
    EXPECT_FALSE(explicit_plan.effective_request.compressed.value_or(true));
    EXPECT_EQ(explicit_plan.effective_max_retries, 0);
    EXPECT_EQ(explicit_plan.effective_request.connect_timeout_ms, 2500);
}

TEST(IntelligenceEngineTest, NonIdempotentPostDoesNotAutoRetryByDefault) {
    IntelligenceEngine engine;
    RuntimeCapabilities caps;

    Request post_req;
    post_req.url = "https://example.com/orders";
    post_req.method = "POST";
    post_req.body = {'a', '=', '1'};
    post_req.has_explicit_body = true;

    auto plan = engine.plan(post_req, caps);
    EXPECT_EQ(plan.effective_max_retries, 0);

    bool has_ct = false;
    for (const auto& h : plan.effective_request.headers) {
        if (to_lower_ascii(h.name) == "content-type") {
            has_ct = true;
            EXPECT_EQ(h.value, "application/x-www-form-urlencoded");
        }
    }
    EXPECT_TRUE(has_ct);
}

TEST(IntelligenceEngineTest, CompressionDisabledOnRangeRequestsAndRetryHonorsRetryAfter) {
    IntelligenceEngine engine;
    RuntimeCapabilities caps;
    caps.http2 = true;

    Request range_req;
    range_req.url = "https://example.com/archive.bin";
    range_req.range = "0-1023";
    auto plan = engine.plan(range_req, caps);
    EXPECT_FALSE(plan.compression_auto_enabled);

    Response rate_limited;
    rate_limited.status = StatusCode::Ok;
    rate_limited.http_status = 429;
    rate_limited.headers.push_back({"Retry-After", "2"});

    auto dir = engine.evaluate_retry(plan, rate_limited, 1, 100);
    EXPECT_TRUE(dir.should_retry);
    EXPECT_GE(dir.backoff_ms, 2000);

    Response tls_fail;
    tls_fail.status = StatusCode::TlsFailure;
    EXPECT_FALSE(engine.evaluate_retry(plan, tls_fail, 1, 100).should_retry);
}

TEST(IntelligenceEngineTest, AdaptiveTrackerFallsBackFromRepeatedProtocolErrors) {
    AdaptiveTransportTracker tracker;
    RuntimeCapabilities caps;
    caps.http2 = true;

    Request auto_req;
    auto_req.url = "https://flaky-h2.example.com/";
    EXPECT_EQ(tracker.recommend_http_version("https://flaky-h2.example.com:443", auto_req, caps),
              HttpVersionPreference::Http2Tls);

    Response h2_err;
    h2_err.status = StatusCode::ProtocolError;
    tracker.record_outcome("https://flaky-h2.example.com:443", h2_err);
    tracker.record_outcome("https://flaky-h2.example.com:443", h2_err);

    EXPECT_EQ(tracker.recommend_http_version("https://flaky-h2.example.com:443", auto_req, caps),
              HttpVersionPreference::Http1_1);
}
