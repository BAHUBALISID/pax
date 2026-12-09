#include "pax/cli.hpp"
#include "test_server.hpp"

#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>

using namespace pax::cli;
using namespace pax::testing;

namespace {

int run_cli(const std::vector<std::string>& args, std::string& out_s, std::string& err_s) {
    std::vector<std::string> full = {"pax"};
    full.insert(full.end(), args.begin(), args.end());
    std::vector<char*> argv;
    argv.reserve(full.size());
    for (auto& s : full) argv.push_back(s.data());

    std::ostringstream out;
    std::ostringstream err;
    const int rc = CliRunner::run(static_cast<int>(argv.size()), argv.data(), out, err, false);
    out_s = out.str();
    err_s = err.str();
    return rc;
}

} // namespace

TEST(CliE2ETest, ExecutesTransferWriteOutRecordReplayDiffAndBenchmark) {
    std::string response_text = "alpha-v1";
    TestHttpServer server([&](const HttpTestRequest& req) -> HttpTestResponse {
        if (req.target == "/v1") return {200, "OK", {{"X-Ver", "1"}}, response_text, 0, false};
        if (req.target == "/v2") return {200, "OK", {{"X-Ver", "2"}}, "alpha-v2", 0, false};
        return {404, "Not Found", {}, "nope", 0, false};
    });

    const auto tmp = std::filesystem::temp_directory_path();
    const std::string cassette = (tmp / "pax_e2e_cassette.json").string();
    const std::string trace_file = (tmp / "pax_e2e_trace.log").string();
    std::filesystem::remove(cassette);
    std::filesystem::remove(trace_file);

    // 1. Live GET + record + write-out + graph + diagnose + trace with secret redaction
    {
        std::string out, err;
        int rc = run_cli({
            "-H", "Authorization: Bearer supersecret999",
            "-w", "%{http_code}",
            "--graph",
            "--diagnose",
            "--trace", trace_file,
            "--record", cassette,
            server.base_url() + "/v1"
        }, out, err);
        EXPECT_EQ(rc, 0) << err;
        EXPECT_EQ(out, "alpha-v1200");
        EXPECT_NE(err.find("Execution Graph"), std::string::npos);
        EXPECT_NE(err.find("PAX Diagnostic Report"), std::string::npos);
        EXPECT_TRUE(std::filesystem::exists(trace_file));

        std::ifstream tfs(trace_file);
        std::string trace((std::istreambuf_iterator<char>(tfs)), std::istreambuf_iterator<char>());
        EXPECT_EQ(trace.find("supersecret999"), std::string::npos) << "Secret leaked into --trace file!";
    }

    // 2. Request Diff between /v1 and /v2 while server is alive
    {
        std::string out, err;
        int rc = run_cli({"--diff", server.base_url() + "/v1", server.base_url() + "/v2"}, out, err);
        EXPECT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("PAX Request Diff"), std::string::npos);
        EXPECT_NE(out.find("DIFFERENT"), std::string::npos);
    }

    // 3. Benchmark Lab against live loopback server
    {
        std::string out, err;
        int rc = run_cli({"--benchmark", "--benchmark-runs", "5", server.base_url() + "/v1"}, out, err);
        EXPECT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("PAX Benchmark Lab"), std::string::npos);
        EXPECT_NE(out.find("ok=5"), std::string::npos);
    }

    // 4. Fail (-f) on HTTP 404 returns non-zero
    {
        std::string out, err;
        int rc = run_cli({"-f", server.base_url() + "/missing"}, out, err);
        EXPECT_NE(rc, 0);
    }

    // 5. Stop server completely, then verify deterministic offline --replay succeeds!
    const std::string saved_url = server.base_url() + "/v1";
    server.stop();
    {
        std::string out, err;
        int rc = run_cli({"--replay", cassette, saved_url}, out, err);
        EXPECT_EQ(rc, 0) << err;
        EXPECT_EQ(out, "alpha-v1");
    }

    std::filesystem::remove(cassette);
    std::filesystem::remove(trace_file);
}

TEST(CliE2ETest, ReadsConfigFileAndReturnsErrorOnUnknownFlag) {
    TestHttpServer server([](const HttpTestRequest& req) -> HttpTestResponse {
        return {200, "OK", {}, req.header("X-Config-Header"), 0, false};
    });

    const auto cfg_path = (std::filesystem::temp_directory_path() / "pax_e2e.conf").string();
    {
        std::ofstream ofs(cfg_path);
        ofs << "# PAX config test\nheader = \"X-Config-Header: from-rc\"\n";
    }

    std::string out, err;
    int rc = run_cli({"-K", cfg_path, server.base_url() + "/cfg"}, out, err);
    EXPECT_EQ(rc, 0) << err;
    EXPECT_EQ(out, "from-rc");

    std::filesystem::remove(cfg_path);

    int bad_rc = run_cli({"--totally-invalid-flag", server.base_url()}, out, err);
    EXPECT_EQ(bad_rc, 2);
}

TEST(CliE2ETest, SupportsGlobsResumeOutputDirDumpHeaderHeaderJsonAndUnsafeHeaderRejection) {
    TestHttpServer server([](const HttpTestRequest& req) -> HttpTestResponse {
        if (req.target.rfind("/item", 0) == 0) {
            return {200, "OK", {{"X-Item", req.target}}, req.target, 0, false};
        }
        if (req.target == "/download.bin") {
            const std::string full = "PART1-PART2";
            const std::string rng = req.header("Range");
            if (rng == "bytes=6-") {
                return {206, "Partial Content",
                        {{"X-Resumed", "yes"}, {"Content-Range", "bytes 6-10/11"}},
                        full.substr(6), 0, false};
            }
            return {200, "OK", {}, full, 0, false};
        }
        if (req.target == "/safe-disp") {
            return {200, "OK", {{"Content-Disposition", "attachment; filename=\"clean.txt\""}}, "cd-ok", 0, false};
        }
        if (req.target == "/evil-disp") {
            return {200, "OK", {{"Content-Disposition", "attachment; filename=\"../../pwned.txt\""}}, "bad", 0, false};
        }
        return {404, "Not Found", {}, "", 0, false};
    });

    const auto base_tmp = std::filesystem::temp_directory_path() / "pax_e2e_adv";
    std::filesystem::remove_all(base_tmp);
    std::filesystem::create_directories(base_tmp);

    // 1. Parallel URL globbing + write-out header_json + scheme
    {
        std::string out, err;
        int rc = run_cli({
            "-Z", "--parallel-max", "4",
            "-w", "|%{scheme}:%{http_code}:%{header_json}",
            server.base_url() + "/item[1-3]"
        }, out, err);
        EXPECT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("/item1"), std::string::npos);
        EXPECT_NE(out.find("/item2"), std::string::npos);
        EXPECT_NE(out.find("/item3"), std::string::npos);
        EXPECT_NE(out.find("\"x-item\":\"/item1\""), std::string::npos);
        EXPECT_NE(out.find("http:200"), std::string::npos);
    }

    // 2. Resumable download (-C -) + -D dump-header + --output-dir + --create-dirs
    {
        const auto sub_dir = base_tmp / "nested";
        std::filesystem::create_directories(sub_dir);
        const auto partial_file = sub_dir / "part.bin";
        {
            std::ofstream ofs(partial_file, std::ios::binary);
            ofs << "PART1-";
        }
        const auto dump_hdrs = (base_tmp / "dumped_headers.txt").string();
        std::string out, err;
        int rc = run_cli({
            "-C", "-",
            "-D", dump_hdrs,
            "--output-dir", sub_dir.string(),
            "-o", "part.bin",
            server.base_url() + "/download.bin"
        }, out, err);
        EXPECT_EQ(rc, 0) << err;

        std::ifstream ifs(partial_file, std::ios::binary);
        std::string assembled((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        EXPECT_EQ(assembled, "PART1-PART2");

        std::ifstream hfs(dump_hdrs);
        std::string hdr_txt((std::istreambuf_iterator<char>(hfs)), std::istreambuf_iterator<char>());
        EXPECT_NE(hdr_txt.find("206 Partial Content"), std::string::npos);

        // --no-clobber rejects overwriting existing file
        int clobber_rc = run_cli({
            "--no-clobber", "--output-dir", sub_dir.string(), "-o", "part.bin",
            server.base_url() + "/download.bin"
        }, out, err);
        EXPECT_NE(clobber_rc, 0);
    }

    // 3. Content-Disposition (-J) allows clean basename and rejects path traversal!
    {
        std::string out, err;
        int ok_rc = run_cli({
            "-J", "--output-dir", (base_tmp / "created_out").string(), "--create-dirs",
            server.base_url() + "/safe-disp"
        }, out, err);
        EXPECT_EQ(ok_rc, 0) << err;
        EXPECT_TRUE(std::filesystem::exists(base_tmp / "created_out" / "clean.txt"));

        int evil_rc = run_cli({
            "-J", "--output-dir", (base_tmp / "created_out").string(),
            server.base_url() + "/evil-disp"
        }, out, err);
        EXPECT_NE(evil_rc, 0);
    }

    std::filesystem::remove_all(base_tmp);
}

TEST(CliE2ETest, HeadFlagPrintsHeadersLikeCurlAndFailWithBodyReturnsErrorWithBody) {
    TestHttpServer server([](const HttpTestRequest& req) -> HttpTestResponse {
        if (req.target == "/head-check") {
            return {200, "OK", {{"X-Method-Seen", req.method}, {"X-Server", "pax-test"}}, "", 0, false};
        }
        if (req.target == "/err-body") {
            return {500, "Internal Server Error", {}, "{\"error\":\"boom\"}", 0, false};
        }
        return {404, "Not Found", {}, "", 0, false};
    });

    // -I alone must both send HEAD and print response headers to stdout (matching curl -I)
    {
        std::string out, err;
        int rc = run_cli({"-I", server.base_url() + "/head-check"}, out, err);
        EXPECT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("HTTP/1.1 200 OK"), std::string::npos);
        EXPECT_NE(out.find("X-Method-Seen: HEAD"), std::string::npos);
    }

    // -iI must print the status line ONCE, not duplicated
    {
        std::string out, err;
        int rc = run_cli({"-iI", server.base_url() + "/head-check"}, out, err);
        EXPECT_EQ(rc, 0) << err;
        const auto first = out.find("HTTP/1.1 200 OK");
        ASSERT_NE(first, std::string::npos);
        EXPECT_EQ(out.find("HTTP/1.1 200 OK", first + 1), std::string::npos);
    }

    // -I --no-include sends HEAD without printing headers
    {
        std::string out, err;
        int rc = run_cli({"-I", "--no-include", "-w", "%{http_code}", server.base_url() + "/head-check"}, out, err);
        EXPECT_EQ(rc, 0) << err;
        EXPECT_EQ(out, "200");
    }

    // --fail exits 22 without printing body; --fail-with-body exits 22 WITH body
    {
        std::string out, err;
        int fail_rc = run_cli({"-f", server.base_url() + "/err-body"}, out, err);
        EXPECT_EQ(fail_rc, 22);
        EXPECT_TRUE(out.empty());

        std::string out2, err2;
        int fwb_rc = run_cli({"--fail-with-body", server.base_url() + "/err-body"}, out2, err2);
        EXPECT_EQ(fwb_rc, 22);
        EXPECT_EQ(out2, "{\"error\":\"boom\"}");
    }
}
