#pragma once

#include "pax/types.hpp"

#include <string>
#include <vector>

namespace pax::diagnostics {

class DiagnosticAnalyzer {
public:
    /// Inspects completed Response (status, timing, headers, TLS metadata) to produce actionable root causes,
    /// authorized security-header posture, and transparent WAF/rate-limit signals (without bypass mechanisms).
    [[nodiscard]] static DiagnosticReport analyze(
        const Request& req,
        const Response& res,
        const std::vector<std::string>& intelligence_notes
    );
};

} // namespace pax::diagnostics
