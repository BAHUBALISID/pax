#pragma once

#include "pax/client.hpp"
#include "pax/types.hpp"

#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

namespace pax::cli {

enum class CliAction {
    Transfer,
    ShowHelp,
    ShowVersion,
    ShowCapabilities,
    Replay,
    Diff,
    Benchmark
};

struct CliOptions {
    CliAction action = CliAction::Transfer;
    std::vector<Request> requests;

    bool parallel = false;
    size_t parallel_max = 50;

    bool silent = false;
    bool show_error = false;
    bool fail_early = false;
    bool show_graph = false;
    bool diagnose = false;
    bool metrics_json = false;
    bool security_audit = false;
    bool verbose_ndjson = false;
    bool no_progress_meter = false;
    std::string stderr_path;

    std::string write_out_format;
    std::string record_path;
    std::string replay_path;
    std::vector<std::string> plugin_paths;

    bool compare_curl = false;
    size_t benchmark_runs = 10;
    size_t benchmark_warmup = 2;

    std::string error_message;
};

class ArgParser {
public:
    /// Parses CLI arguments (supporting short flag clusters like `-sk`, `-sSL`, config files `-K`,
    /// `--next`, and auto-discovered `.paxrc`/`.curlrc`).
    [[nodiscard]] static CliOptions parse(
        const std::vector<std::string>& args,
        bool load_default_rc = true
    );

    [[nodiscard]] static Result<std::vector<std::string>> parse_config_file(const std::string& path);
    /// Expands curl-style `{a,b,c}` and `[1-5]` / `[a-z]` URL globs cleanly.
    [[nodiscard]] static Result<std::vector<std::string>> expand_url_globs(std::string_view pattern);
    [[nodiscard]] static std::string help_text();
};

class WriteOutFormatter {
public:
    [[nodiscard]] static std::string format(
        std::string_view pattern,
        const Request& req,
        const Response& res
    );
};

class CliRunner {
public:
    static int run(
        int argc,
        char** argv,
        std::ostream& out,
        std::ostream& err,
        bool load_default_rc = true
    );
};

} // namespace pax::cli
