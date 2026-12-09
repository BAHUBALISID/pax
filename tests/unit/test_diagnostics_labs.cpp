#include "pax/diagnostics.hpp"
#include "pax/labs.hpp"

#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>

using namespace pax;
using namespace pax::diagnostics;
using namespace pax::labs;

TEST(DiagnosticsAndLabsTest, AnalyzesTlsWarningWafSignalsAndSecurityHeaders) {
    Request req;
    req.url = "https://api.example.com/v1";
    req.tls.insecure_explicit = true;

    Response res;
    res.status = StatusCode::Ok;
    res.http_status = 429;
    res.headers = {
        {"Strict-Transport-Security", "max-age=31536000"},
        {"CF-Ray", "123456-ABC"},
        {"Retry-After", "5"}
    };

    auto report = DiagnosticAnalyzer::analyze(req, res, {"TlsPolicy: disabled"});
    EXPECT_FALSE(report.success);
    EXPECT_EQ(report.security_headers["strict-transport-security"], "max-age=31536000");
    EXPECT_FALSE(report.waf_or_challenge_signals.empty());
    ASSERT_GE(report.findings.size(), 2u);
}

TEST(DiagnosticsAndLabsTest, ReplayLabRedactsSecretsAndReplaysDeterministically) {
    const auto tmp_dir = std::filesystem::temp_directory_path();
    const std::string cassette = (tmp_dir / "pax_unit_replay_cassette.json").string();
    std::filesystem::remove(cassette);

    Request req;
    req.url = "https://alice:mysecretpass@example.com/profile";
    req.method = "GET";
    req.headers = {{"Authorization", "Bearer top-secret-token"}, {"Accept", "application/json"}};

    Response res;
    res.status = StatusCode::Ok;
    res.http_status = 200;
    res.http_version_used = "2";
    res.effective_url = req.url;
    res.headers = {{"Content-Type", "application/json"}, {"Set-Cookie", "sid=abc123"}};
    const std::string body = "{\"user\":\"alice\"}";
    res.body.assign(body.begin(), body.end());
    res.timing.ttfb_us = 1200;
    res.timing.total_us = 2400;

    ASSERT_TRUE(ReplayLab::record(req, res, cassette).ok());

    // Confirm raw secret never hit disk (scope ifstream so handle closes before Windows remove())
    {
        std::ifstream ifs(cassette);
        std::string raw_json((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        EXPECT_EQ(raw_json.find("mysecretpass"), std::string::npos);
        EXPECT_EQ(raw_json.find("top-secret-token"), std::string::npos);
        EXPECT_EQ(raw_json.find("sid=abc123"), std::string::npos);
        EXPECT_NE(raw_json.find("[REDACTED]"), std::string::npos);
    }

    auto replayed = ReplayLab::replay(cassette, "https://alice:anything@example.com/profile");
    ASSERT_TRUE(replayed.ok()) << replayed.error.message;
    EXPECT_EQ(replayed.value->http_status, 200);
    EXPECT_EQ(replayed.value->body_as_string(), "{\"user\":\"alice\"}");
    EXPECT_EQ(replayed.value->timing.total_us, 2400);

    // Mismatched expected URL fails explicitly
    EXPECT_FALSE(ReplayLab::replay(cassette, "https://other.com/profile").ok());
    std::filesystem::remove(cassette);
}

TEST(DiagnosticsAndLabsTest, RequestDiffDetectsStatusHeaderBodyAndTimingDeltas) {
    Response a;
    a.http_status = 200;
    a.headers = {{"Content-Type", "application/json"}, {"X-Env", "staging"}};
    a.body = {'a', 'b'};
    a.timing.ttfb_us = 1000;
    a.timing.total_us = 2000;

    Response b;
    b.http_status = 500;
    b.headers = {{"Content-Type", "text/plain"}};
    b.body = {'a', 'b', 'c'};
    b.timing.ttfb_us = 4000;
    b.timing.total_us = 6500;

    auto diff = RequestDiff::compare(a, b);
    EXPECT_FALSE(diff.status_equal);
    EXPECT_FALSE(diff.body_equal);
    EXPECT_EQ(diff.left_status, 200);
    EXPECT_EQ(diff.right_status, 500);
    EXPECT_EQ(diff.ttfb_delta_us, 3000);
    EXPECT_EQ(diff.total_time_delta_us, 4500);
    EXPECT_EQ(diff.header_differences.size(), 2u);
}
