#include "pax/cli.hpp"
#include "pax/labs.hpp"
#include "pax/observability.hpp"
#include "pax/security.hpp"

#include <fstream>
#include <iostream>

namespace pax::cli {

namespace {

int map_exit_code(StatusCode s) noexcept {
    switch (s) {
        case StatusCode::Ok: return 0;
        case StatusCode::InvalidArgument: return 2;
        case StatusCode::Unsupported: return 1;
        case StatusCode::DnsFailure: return 6;
        case StatusCode::ConnectFailure: return 7;
        case StatusCode::ProtocolError: return 22;
        case StatusCode::Timeout: return 28;
        case StatusCode::TlsFailure: return 60;
        case StatusCode::ProxyFailure: return 5;
        case StatusCode::SecurityViolation: return 3;
        case StatusCode::Cancelled: return 42;
        case StatusCode::IoError: return 23;
        case StatusCode::InternalError: return 99;
    }
    return 1;
}

Error write_response_output(const Request& req, const Response& res, std::ostream& out) {
    std::string dest_path = req.output_path;
    if (dest_path.empty() && req.remote_name) {
        auto safe_name = security::SecurityValidator::derive_safe_remote_filename(
            res.effective_url.empty() ? req.url : res.effective_url);
        if (!safe_name.ok()) return safe_name.error;
        dest_path = *safe_name.value;
    }

    const bool write_stdout = dest_path.empty() || dest_path == "-";
    if (write_stdout) {
        if (req.include_headers_in_output && !res.raw_headers_block.empty()) {
            out.write(res.raw_headers_block.data(), static_cast<std::streamsize>(res.raw_headers_block.size()));
        }
        if (!res.body.empty()) {
            out.write(reinterpret_cast<const char*>(res.body.data()), static_cast<std::streamsize>(res.body.size()));
        }
        return {};
    }

    std::ofstream ofs(dest_path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        return {StatusCode::IoError, "Unable to open output file: " + dest_path, "WriteOutput", 0};
    }
    if (req.include_headers_in_output && !res.raw_headers_block.empty()) {
        ofs.write(res.raw_headers_block.data(), static_cast<std::streamsize>(res.raw_headers_block.size()));
    }
    if (!res.body.empty()) {
        ofs.write(reinterpret_cast<const char*>(res.body.data()), static_cast<std::streamsize>(res.body.size()));
    }
    return {};
}

void write_trace_if_requested(const Request& req, const Response& res, std::ostream& err) {
    if (res.trace_lines.empty()) return;
    if (req.verbose) {
        for (const auto& line : res.trace_lines) {
            err << line << "\n";
        }
    }
    if (req.trace_enabled && !req.trace_file.empty()) {
        std::ofstream tfs(req.trace_file, std::ios::app);
        if (tfs) {
            for (const auto& line : res.trace_lines) {
                tfs << line << "\n";
            }
        }
    }
}

} // namespace

int CliRunner::run(
    int argc,
    char** argv,
    std::ostream& out,
    std::ostream& err,
    bool load_default_rc
) {
    std::vector<std::string> raw_args;
    for (int i = 1; i < argc; ++i) {
        raw_args.emplace_back(argv[i]);
    }

    const CliOptions opts = ArgParser::parse(raw_args, load_default_rc);
    if (!opts.error_message.empty()) {
        if (!opts.silent || opts.show_error) {
            err << "pax: " << opts.error_message << "\nTry 'pax --help' for usage.\n";
        }
        return 2;
    }

    if (opts.action == CliAction::ShowHelp) {
        out << ArgParser::help_text();
        return 0;
    }

    Engine engine;
    for (const auto& plugin : opts.plugin_paths) {
        auto perr = engine.load_plugin(plugin);
        if (!perr.ok()) {
            err << "pax: plugin error: " << perr.message << "\n";
            return 2;
        }
    }

    const auto caps = engine.capabilities();
    if (opts.action == CliAction::ShowVersion) {
        out << caps.to_human_string();
        return 0;
    }
    if (opts.action == CliAction::ShowCapabilities) {
        out << caps.to_json() << "\n";
        return 0;
    }

    // Offline Replay action
    if (opts.action == CliAction::Replay) {
        const std::string expected_url = opts.requests.empty() ? std::string{} : opts.requests.front().url;
        auto replayed = labs::ReplayLab::replay(opts.replay_path, expected_url);
        if (!replayed.ok()) {
            if (!opts.silent || opts.show_error) {
                err << "pax: replay failed: " << replayed.error.message << "\n";
            }
            return map_exit_code(replayed.error.code);
        }
        Request dummy_req;
        if (!opts.requests.empty()) dummy_req = opts.requests.front();
        if (auto werr = write_response_output(dummy_req, *replayed.value, out); !werr.ok()) {
            err << "pax: " << werr.message << "\n";
            return map_exit_code(werr.code);
        }
        if (!opts.write_out_format.empty()) {
            out << WriteOutFormatter::format(opts.write_out_format, dummy_req, *replayed.value);
        }
        if (opts.show_graph) err << replayed.value->graph.to_human_string();
        return 0;
    }

    if (opts.requests.empty()) {
        if (!opts.silent || opts.show_error) {
            err << "pax: no URL specified\nTry 'pax --help' for usage.\n";
        }
        return 2;
    }

    // Request Diff action
    if (opts.action == CliAction::Diff) {
        Response left, right;
        if (!opts.replay_path.empty()) {
            auto rep = labs::ReplayLab::replay(opts.replay_path);
            if (!rep.ok()) {
                err << "pax: " << rep.error.message << "\n";
                return 2;
            }
            left = std::move(*rep.value);
            right = engine.execute(opts.requests.front());
        } else if (opts.requests.size() >= 2) {
            auto both = engine.execute_batch({opts.requests[0], opts.requests[1]}, 2);
            left = std::move(both[0]);
            right = std::move(both[1]);
        } else {
            err << "pax: --diff requires either 2 URLs or --replay <cassette> + 1 URL\n";
            return 2;
        }
        const auto diff = labs::RequestDiff::compare(left, right);
        out << diff.to_human_string();
        return (left.ok() && right.ok()) ? 0 : 1;
    }

    // Benchmark action
    if (opts.action == CliAction::Benchmark) {
        const auto bench = labs::BenchmarkLab::run(
            engine, opts.requests.front(), opts.benchmark_runs, 2, opts.compare_curl);
        out << bench.to_human_string();
        return bench.pax_stats.failed == bench.pax_stats.runs ? 1 : 0;
    }

    // Standard single / sequential / parallel transfers
    std::vector<Response> responses;
    if (opts.parallel && opts.requests.size() > 1) {
        responses = engine.execute_batch(opts.requests, opts.parallel_max);
    } else {
        responses.reserve(opts.requests.size());
        for (const auto& r : opts.requests) {
            responses.push_back(engine.execute(r));
        }
    }

    int final_exit = 0;
    for (size_t i = 0; i < responses.size(); ++i) {
        const auto& req = opts.requests[i];
        const auto& res = responses[i];

        write_trace_if_requested(req, res, err);

        if (!res.ok()) {
            if (!opts.silent || opts.show_error) {
                err << "pax: (" << static_cast<int>(res.status) << ") " << res.error_message << "\n";
            }
            if (req.fail_with_body) {
                (void)write_response_output(req, res, out);
            }
            if (final_exit == 0) final_exit = map_exit_code(res.status);
        } else {
            if (!opts.record_path.empty() && i == 0) {
                if (auto rec_err = labs::ReplayLab::record(req, res, opts.record_path); !rec_err.ok()) {
                    err << "pax: record error: " << rec_err.message << "\n";
                }
            }
            if (auto werr = write_response_output(req, res, out); !werr.ok()) {
                err << "pax: " << werr.message << "\n";
                if (final_exit == 0) final_exit = map_exit_code(werr.code);
            }
        }

        if (!opts.write_out_format.empty()) {
            out << WriteOutFormatter::format(opts.write_out_format, req, res);
        }
        if (opts.show_graph) {
            err << res.graph.to_human_string();
        }
        if (opts.diagnose) {
            err << res.diagnostics.to_human_string();
        }
        if (opts.verbose_ndjson) {
            err << observability::StructuredLogger::format_transfer_ndjson(req, res) << "\n";
        }
    }

    if (opts.metrics_json) {
        err << engine.metrics_json() << "\n";
    }

    return final_exit;
}

} // namespace pax::cli
