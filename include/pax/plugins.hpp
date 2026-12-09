#pragma once

#include "pax/pax.h"
#include "pax/types.hpp"

#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pax::plugins {

struct LoadedPlugin {
    std::string path;
    std::string name;
    std::string version;
    std::string description;
    const pax_plugin_descriptor_t* descriptor = nullptr;
    void* native_handle = nullptr;
};

class PluginManager {
public:
    ~PluginManager();

    PluginManager() = default;
    PluginManager(const PluginManager&) = delete;
    PluginManager& operator=(const PluginManager&) = delete;

    [[nodiscard]] Error load_dynamic(const std::string& path);
    void register_static(const pax_plugin_descriptor_t* descriptor);

    [[nodiscard]] Error run_pre_request(const Request& req);
    void run_post_response(const Request& req, const Response& res);

    [[nodiscard]] std::vector<std::string> loaded_plugin_names() const;
    void unload_all();

private:
    mutable std::mutex mu_;
    std::vector<LoadedPlugin> plugins_;
};

} // namespace pax::plugins
