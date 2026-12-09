#pragma once

#include "pax/types.hpp"

#include <chrono>
#include <string>
#include <vector>

namespace pax::graph {

class ExecutionGraphBuilder {
public:
    explicit ExecutionGraphBuilder(std::string request_id);

    void record_stage(
        std::string stage,
        std::string status,
        int64_t duration_us,
        int attempt = 1,
        std::string detail = {}
    );

    void populate_from_timing(
        const Request& req,
        const Response& res,
        int attempts_used
    );

    [[nodiscard]] ExecutionGraphData build() const;

private:
    ExecutionGraphData data_;
};

} // namespace pax::graph
