#pragma once

#include "pax/types.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace pax::protocols {

struct ProtocolInfo {
    std::string scheme;
    std::string family; // "web", "file", "mail", "directory", "messaging"
    bool encrypted_default = false;
    bool runtime_supported = false;
    std::string notes;
};

class ProtocolAdapterRegistry {
public:
    [[nodiscard]] static std::vector<ProtocolInfo> inspect(const RuntimeCapabilities& caps);
    [[nodiscard]] static ProtocolInfo classify(std::string_view scheme, const RuntimeCapabilities& caps);
};

} // namespace pax::protocols
