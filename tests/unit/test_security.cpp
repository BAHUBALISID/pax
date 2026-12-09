#include "pax/security.hpp"

#include <gtest/gtest.h>

using namespace pax;
using namespace pax::security;

TEST(SecurityValidatorTest, RejectsHeaderInjectionCrlfAndNull) {
    EXPECT_FALSE(SecurityValidator::validate_header("X-Test", "ok-value").ok() == false);
    EXPECT_EQ(SecurityValidator::validate_header("X-Test", "bad\r\nInjected: 1").code,
              StatusCode::SecurityViolation);
    EXPECT_EQ(SecurityValidator::validate_header("X-Test", "bad\nInjected: 1").code,
              StatusCode::SecurityViolation);
    EXPECT_EQ(SecurityValidator::validate_header("Bad Header", "val").code,
              StatusCode::SecurityViolation);

    std::string with_nul = "val";
    with_nul.push_back('\0');
    with_nul += "extra";
    EXPECT_EQ(SecurityValidator::validate_header("X-Test", with_nul).code,
              StatusCode::SecurityViolation);
}

TEST(SecurityValidatorTest, RejectsMalformedAndDisallowedUrls) {
    Request r;
    r.url = "";
    EXPECT_EQ(SecurityValidator::validate_request(r).code, StatusCode::InvalidArgument);

    r.url = "javascript:alert(1)";
    EXPECT_EQ(SecurityValidator::validate_request(r).code, StatusCode::InvalidArgument);

    r.url = "javascript://alert(1)";
    EXPECT_EQ(SecurityValidator::validate_request(r).code, StatusCode::SecurityViolation);

    r.url = "https://example.com/path with spaces";
    EXPECT_EQ(SecurityValidator::validate_request(r).code, StatusCode::SecurityViolation);

    r.url = "https://example.com/ok";
    EXPECT_TRUE(SecurityValidator::validate_request(r).ok());
}

TEST(SecurityValidatorTest, ParsesOriginsAndDetectsCrossOriginAndDowngrades) {
    auto o1 = SecurityValidator::parse_origin("HTTPS://API.EXAMPLE.COM/v1");
    ASSERT_TRUE(o1.valid);
    EXPECT_EQ(o1.scheme, "https");
    EXPECT_EQ(o1.host, "api.example.com");
    EXPECT_EQ(o1.port, 443);

    auto o2 = SecurityValidator::parse_origin("https://[::1]:8443/status");
    ASSERT_TRUE(o2.valid);
    EXPECT_EQ(o2.host, "[::1]");
    EXPECT_EQ(o2.port, 8443);

    EXPECT_FALSE(SecurityValidator::is_cross_origin_redirect(
        "https://example.com/a", "https://example.com:443/b"));
    EXPECT_TRUE(SecurityValidator::is_cross_origin_redirect(
        "https://example.com/a", "https://cdn.example.com/b"));
    EXPECT_TRUE(SecurityValidator::is_scheme_downgrade(
        "https://example.com/a", "http://example.com/b"));
}

TEST(SecurityValidatorTest, FiltersCredentialsOnCrossOriginOrDowngradeRedirects) {
    std::vector<Header> hdrs = {
        {"Authorization", "Bearer top-secret"},
        {"Proxy-Authorization", "Basic abc"},
        {"Cookie", "sid=xyz"},
        {"X-Trace-Id", "12345"}
    };

    // Same origin preserves everything
    auto same = SecurityValidator::filter_redirect_headers(
        hdrs, "https://api.example.com/1", "https://api.example.com/2", false);
    EXPECT_EQ(same.size(), 4u);

    // Cross origin strips Auth + Proxy-Auth + Cookie unless trusted
    auto cross = SecurityValidator::filter_redirect_headers(
        hdrs, "https://api.example.com/1", "https://other.example.com/2", false);
    ASSERT_EQ(cross.size(), 1u);
    EXPECT_EQ(cross[0].name, "X-Trace-Id");

    // Cross origin WITH location_trusted preserves Auth on HTTPS->HTTPS, still strips Cookie
    auto trusted = SecurityValidator::filter_redirect_headers(
        hdrs, "https://api.example.com/1", "https://other.example.com/2", true);
    EXPECT_EQ(trusted.size(), 3u);

    // HTTPS -> HTTP downgrade ALWAYS strips Auth even if trusted
    auto downgrade = SecurityValidator::filter_redirect_headers(
        hdrs, "https://api.example.com/1", "http://api.example.com/2", true);
    ASSERT_EQ(downgrade.size(), 1u);
    EXPECT_EQ(downgrade[0].name, "X-Trace-Id");
}

TEST(SecurityValidatorTest, RedactsSecretsInUrlsHeadersAndTraceLines) {
    EXPECT_EQ(SecurityValidator::redact_url("https://alice:s3cr3t@example.com/api?k=1"),
              "https://[REDACTED]@example.com/api?k=1");
    EXPECT_EQ(SecurityValidator::redact_header_value("Authorization", "Bearer tok"), "[REDACTED]");
    EXPECT_EQ(SecurityValidator::redact_header_value("X-Custom", "public"), "public");

    EXPECT_EQ(SecurityValidator::redact_trace_line("> Authorization: Bearer secret123"),
              "> Authorization: [REDACTED]");
    EXPECT_EQ(SecurityValidator::redact_trace_line("* URL https://bob:pw@example.com/x"),
              "* URL https://[REDACTED]@example.com/x");
}

TEST(SecurityValidatorTest, SafeRemoteFilenameRejectsTraversal) {
    auto ok = SecurityValidator::derive_safe_remote_filename("https://example.com/files/report.pdf?dl=1");
    ASSERT_TRUE(ok.ok());
    EXPECT_EQ(*ok.value, "report.pdf");

    EXPECT_FALSE(SecurityValidator::derive_safe_remote_filename("https://example.com/..").ok());
    EXPECT_FALSE(SecurityValidator::derive_safe_remote_filename("https://example.com/").ok());
    EXPECT_FALSE(SecurityValidator::derive_safe_remote_filename("https://example.com/bad\\file").ok());
}

TEST(SecurityValidatorTest, ContentDispositionFilenameRejectsTraversal) {
    auto ok1 = SecurityValidator::extract_safe_content_disposition_filename(
        "attachment; filename=\"invoice_2026.pdf\"");
    ASSERT_TRUE(ok1.ok());
    EXPECT_EQ(*ok1.value, "invoice_2026.pdf");

    auto ok2 = SecurityValidator::extract_safe_content_disposition_filename(
        "attachment; filename*=UTF-8''my%20report.csv");
    ASSERT_TRUE(ok2.ok());
    EXPECT_EQ(*ok2.value, "my report.csv");

    EXPECT_EQ(SecurityValidator::extract_safe_content_disposition_filename(
                  "attachment; filename=\"../../../etc/passwd\"").error.code,
              StatusCode::SecurityViolation);
    EXPECT_EQ(SecurityValidator::extract_safe_content_disposition_filename(
                  "attachment; filename=\"C:\\evil.exe\"").error.code,
              StatusCode::SecurityViolation);
}
