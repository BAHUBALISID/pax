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

TEST(CliParserTest, ExpandsUrlGlobsAndPreservesIpv6LiteralsAndGloboff) {
    auto opts = ArgParser::parse({
        "https://api.example.com/{v1,v2}/items/[01-03]"
    }, false);
    EXPECT_TRUE(opts.error_message.empty()) << opts.error_message;
    ASSERT_EQ(opts.requests.size(), 6u);
    EXPECT_EQ(opts.requests[0].url, "https://api.example.com/v1/items/01");
    EXPECT_EQ(opts.requests[5].url, "https://api.example.com/v2/items/03");

    auto char_opts = ArgParser::parse({"https://example.com/[a-e:2]"}, false);
    ASSERT_EQ(char_opts.requests.size(), 3u);
    EXPECT_EQ(char_opts.requests[0].url, "https://example.com/a");
    EXPECT_EQ(char_opts.requests[1].url, "https://example.com/c");
    EXPECT_EQ(char_opts.requests[2].url, "https://example.com/e");

    auto ipv6_opts = ArgParser::parse({"https://[::1]:8443/status"}, false);
    EXPECT_TRUE(ipv6_opts.error_message.empty());
    ASSERT_EQ(ipv6_opts.requests.size(), 1u);
    EXPECT_EQ(ipv6_opts.requests[0].url, "https://[::1]:8443/status");

    auto off_opts = ArgParser::parse({"-g", "https://example.com/{a,b}/[1-2]"}, false);
    EXPECT_TRUE(off_opts.error_message.empty());
    ASSERT_EQ(off_opts.requests.size(), 1u);
    EXPECT_EQ(off_opts.requests[0].url, "https://example.com/{a,b}/[1-2]");

    auto bad_glob = ArgParser::parse({"https://example.com/{unclosed"}, false);
    EXPECT_FALSE(bad_glob.error_message.empty());
}

TEST(CliParserTest, ParsesExtendedCurlOptions) {
    auto opts = ArgParser::parse({
        "-D", "hdrs.txt", "-J",
        "--output-dir", "downloads",
        "--create-dirs",
        "--no-clobber",
        "--remove-on-error",
        "--socks5-hostname", "127.0.0.1:1080",
        "--proxy-basic",
        "--proxy-header", "X-Proxy: yes",
        "--pinnedpubkey", "sha256//abc=",
        "--ca-native",
        "--http2-prior-knowledge",
        "--post301", "--post302",
        "--url-query", "q=hello world",
        "--form-string", "raw=@not_a_file",
        "--dns-servers", "1.1.1.1",
        "--tcp-fastopen",
        "--max-filesize", "10M",
        "-Y", "1K", "-y", "10",
        "--etag-save", "etag.txt",
        "--etag-compare", "etag.txt",
        "--trace-time",
        "--fail-early",
        "--url", "https://example.com/target"
    }, false);

    EXPECT_TRUE(opts.error_message.empty()) << opts.error_message;
    EXPECT_TRUE(opts.fail_early);
    ASSERT_EQ(opts.requests.size(), 1u);
    const auto& r = opts.requests[0];
    EXPECT_EQ(r.dump_header_path, "hdrs.txt");
    EXPECT_TRUE(r.remote_header_name);
    EXPECT_EQ(r.output_dir, "downloads");
    EXPECT_TRUE(r.create_dirs);
    EXPECT_TRUE(r.no_clobber);
    EXPECT_TRUE(r.remove_on_error);
    EXPECT_EQ(r.proxy.type, ProxyType::Socks5Hostname);
    EXPECT_EQ(r.proxy.auth_scheme, AuthScheme::Basic);
    ASSERT_EQ(r.proxy.headers.size(), 1u);
    EXPECT_EQ(r.tls.pinned_pubkey, "sha256//abc=");
    EXPECT_TRUE(r.tls.ca_native);
    EXPECT_TRUE(r.http2_prior_knowledge);
    EXPECT_EQ(r.post_redir_mask, 3u);
    ASSERT_EQ(r.url_queries.size(), 1u);
    ASSERT_EQ(r.form_parts.size(), 1u);
    EXPECT_FALSE(r.form_parts[0].allow_file_syntax);
    EXPECT_EQ(r.form_parts[0].value, "@not_a_file");
    EXPECT_EQ(r.dns_servers, "1.1.1.1");
    EXPECT_TRUE(r.tcp_fastopen);
    EXPECT_EQ(r.max_filesize_bytes, 10LL * 1024LL * 1024LL);
    EXPECT_EQ(r.low_speed_limit_bps, 1024);
    EXPECT_EQ(r.low_speed_time_sec, 10);
    EXPECT_EQ(r.etag_save_path, "etag.txt");
    EXPECT_EQ(r.etag_compare_path, "etag.txt");
    EXPECT_TRUE(r.trace_time);
    EXPECT_EQ(r.url, "https://example.com/target");
}

TEST(CliParserTest, HeadImpliesIncludeHeadersAndSupportsNegativeTogglesAndJsonNext) {
    auto head_opts = ArgParser::parse({"-I", "https://example.com"}, false);
    EXPECT_TRUE(head_opts.error_message.empty());
    ASSERT_EQ(head_opts.requests.size(), 1u);
    EXPECT_TRUE(head_opts.requests[0].head_only);
    EXPECT_TRUE(head_opts.requests[0].include_headers_in_output);

    auto no_inc = ArgParser::parse({"--head", "--no-include", "https://example.com"}, false);
    EXPECT_TRUE(no_inc.error_message.empty());
    ASSERT_EQ(no_inc.requests.size(), 1u);
    EXPECT_TRUE(no_inc.requests[0].head_only);
    EXPECT_FALSE(no_inc.requests[0].include_headers_in_output);

    auto no_head = ArgParser::parse({"-I", "--no-head", "https://example.com"}, false);
    EXPECT_TRUE(no_head.error_message.empty());
    ASSERT_EQ(no_head.requests.size(), 1u);
    EXPECT_FALSE(no_head.requests[0].head_only);
    EXPECT_FALSE(no_head.requests[0].include_headers_in_output);

    auto next_json = ArgParser::parse({
        "--json", "{\"ok\":true}", "--url", "https://example.com/a",
        "--next",
        "https://example.com/b"
    }, false);
    EXPECT_TRUE(next_json.error_message.empty());
    ASSERT_EQ(next_json.requests.size(), 2u);
    bool has_ct = false;
    for (const auto& h : next_json.requests[0].headers) {
        if (h.name == "Content-Type" && h.value == "application/json") has_ct = true;
    }
    EXPECT_TRUE(has_ct);
    EXPECT_TRUE(next_json.requests[1].headers.empty());
}
