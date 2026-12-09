#include "pax/cli.hpp"

#include <gtest/gtest.h>

using namespace pax;
using namespace pax::cli;

TEST(CliParserTest, ParsesCoreCurlFlagsAndShortFlagBundles) {
    auto opts = ArgParser::parse({
        "-sk",
        "-iL",
        "-X", "POST",
        "-H", "Content-Type: application/json",
        "-d", "{\"hello\":\"world\"}",
        "-m", "15",
        "--connect-timeout", "5",
        "--retry", "3",
        "--trace", "trace.log",
        "--diagnose",
        "--graph",
        "https://localhost:8443/api"
    }, false);

    EXPECT_TRUE(opts.error_message.empty()) << opts.error_message;
    ASSERT_EQ(opts.requests.size(), 1u);
    const auto& r = opts.requests[0];
    EXPECT_TRUE(opts.silent);
    EXPECT_TRUE(r.tls.insecure_explicit);
    EXPECT_TRUE(r.include_headers_in_output);
    EXPECT_TRUE(r.follow_redirects);
    EXPECT_EQ(r.method, "POST");
    ASSERT_EQ(r.headers.size(), 1u);
    EXPECT_EQ(r.headers[0].name, "Content-Type");
    EXPECT_EQ(r.headers[0].value, "application/json");
    EXPECT_EQ(std::string(r.body.begin(), r.body.end()), "{\"hello\":\"world\"}");
    EXPECT_EQ(r.max_time_ms, 15000);
    EXPECT_EQ(r.connect_timeout_ms, 5000);
    EXPECT_EQ(r.retry.max_retries, 3);
    EXPECT_TRUE(r.trace_enabled);
    EXPECT_EQ(r.trace_file, "trace.log");
    EXPECT_TRUE(opts.diagnose);
    EXPECT_TRUE(opts.show_graph);
}

TEST(CliParserTest, ParsesParallelMultipartAndNextSections) {
    auto opts = ArgParser::parse({
        "--parallel", "--parallel-max", "20",
        "https://example.com/a", "https://example.com/b",
        "--next",
        "-F", "file=@test.pdf;type=application/pdf;filename=doc.pdf",
        "https://example.com/upload"
    }, false);

    EXPECT_TRUE(opts.error_message.empty());
    EXPECT_TRUE(opts.parallel);
    EXPECT_EQ(opts.parallel_max, 20u);
    ASSERT_EQ(opts.requests.size(), 3u);
    EXPECT_EQ(opts.requests[0].url, "https://example.com/a");
    EXPECT_EQ(opts.requests[1].url, "https://example.com/b");
    ASSERT_EQ(opts.requests[2].form_parts.size(), 1u);
    EXPECT_TRUE(opts.requests[2].form_parts[0].is_file);
    EXPECT_EQ(opts.requests[2].form_parts[0].file_path, "test.pdf");
    EXPECT_EQ(opts.requests[2].form_parts[0].content_type, "application/pdf");
    EXPECT_EQ(opts.requests[2].form_parts[0].filename, "doc.pdf");
}

TEST(CliParserTest, RejectsUnknownFlagsAndMalformedHeaders) {
    auto bad_flag = ArgParser::parse({"--nonexistent-option", "https://example.com"}, false);
    EXPECT_FALSE(bad_flag.error_message.empty());

    auto bad_hdr = ArgParser::parse({"-H", "InvalidHeaderWithoutColon", "https://example.com"}, false);
    EXPECT_FALSE(bad_hdr.error_message.empty());

    auto missing_arg = ArgParser::parse({"-X"}, false);
    EXPECT_FALSE(missing_arg.error_message.empty());
}
