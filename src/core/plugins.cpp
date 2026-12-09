#include "pax/plugins.hpp"
#include "pax/security.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace pax::plugins {

PluginManager::~PluginManager() {
    unload_all();
}

Error PluginManager::load_dynamic(const std::string& path) {
    if (path.empty()) {
        return {StatusCode::InvalidArgument, "Plugin path must not be empty", "PluginLoad", 0};
    }

#ifdef _WIN32
    HMODULE mod = LoadLibraryA(path.c_str());
    if (!mod) {
        return {StatusCode::IoError, "Failed to load dynamic plugin: " + path, "PluginLoad",
                static_cast<long>(GetLastError())};
    }
    FARPROC raw_sym = GetProcAddress(mod, "pax_plugin_entry");
    if (!raw_sym) {
        FreeLibrary(mod);
        return {StatusCode::InvalidArgument, "Plugin missing exported 'pax_plugin_entry' symbol", "PluginLoad", 0};
    }
    auto entry_fn = reinterpret_cast<pax_plugin_entry_fn>(reinterpret_cast<void*>(raw_sym));
    void* native = static_cast<void*>(mod);
#else
    void* mod = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!mod) {
        const char* dlerr = dlerror();
        return {StatusCode::IoError,
                std::string("Failed to load dynamic plugin: ") + (dlerr ? dlerr : path),
                "PluginLoad", 0};
    }
    void* raw_sym = dlsym(mod, "pax_plugin_entry");
    if (!raw_sym) {
        dlclose(mod);
        return {StatusCode::InvalidArgument, "Plugin missing exported 'pax_plugin_entry' symbol", "PluginLoad", 0};
    }
    auto entry_fn = reinterpret_cast<pax_plugin_entry_fn>(raw_sym);
    void* native = mod;
#endif

    const pax_plugin_descriptor_t* desc = entry_fn();
    if (!desc || desc->api_version != PAX_PLUGIN_API_VERSION) {
#ifdef _WIN32
        FreeLibrary(static_cast<HMODULE>(native));
#else
        dlclose(native);
#endif
        return {StatusCode::InvalidArgument,
                "Incompatible or null pax_plugin_descriptor_t API version",
                "PluginLoad", 0};
    }

    std::lock_guard<std::mutex> lock(mu_);
    plugins_.push_back(LoadedPlugin{
        path,
        desc->name ? desc->name : "unnamed",
        desc->version ? desc->version : "0.0.0",
        desc->description ? desc->description : "",
        desc,
        native
    });
    return {};
}

void PluginManager::register_static(const pax_plugin_descriptor_t* descriptor) {
    if (!descriptor || descriptor->api_version != PAX_PLUGIN_API_VERSION) return;
    std::lock_guard<std::mutex> lock(mu_);
    plugins_.push_back(LoadedPlugin{
        "<static>",
        descriptor->name ? descriptor->name : "static-plugin",
        descriptor->version ? descriptor->version : "0.0.0",
        descriptor->description ? descriptor->description : "",
        descriptor,
        nullptr
    });
}

Error PluginManager::run_pre_request(const Request& req) {
    std::lock_guard<std::mutex> lock(mu_);
    if (plugins_.empty()) return {};

    const std::string safe_url = security::SecurityValidator::redact_url(req.url);
    const std::string method = req.method.empty() ? (req.head_only ? "HEAD" : "GET") : req.method;

    for (const auto& p : plugins_) {
        if (!p.descriptor || !p.descriptor->on_pre_request) continue;
        pax_plugin_context_t ctx{};
        ctx.url = safe_url.c_str();
        ctx.method = method.c_str();
        ctx.http_status = 0;
        ctx.status = PAX_OK;
        ctx.error_message = "";
        ctx.user_data = p.descriptor->user_data;
        if (p.descriptor->on_pre_request(&ctx) != 0) {
            return {StatusCode::SecurityViolation,
                    "Transfer rejected by plugin '" + p.name + "'",
                    "PluginPreRequest",
                    0};
        }
    }
    return {};
}

void PluginManager::run_post_response(const Request& req, const Response& res) {
    std::lock_guard<std::mutex> lock(mu_);
    if (plugins_.empty()) return;

    const std::string safe_url = security::SecurityValidator::redact_url(req.url);
    const std::string method = req.method.empty() ? (req.head_only ? "HEAD" : "GET") : req.method;

    for (const auto& p : plugins_) {
        if (!p.descriptor || !p.descriptor->on_post_response) continue;
        pax_plugin_context_t ctx{};
        ctx.url = safe_url.c_str();
        ctx.method = method.c_str();
        ctx.http_status = res.http_status;
        ctx.status = static_cast<pax_status_t>(res.status);
        ctx.error_message = res.error_message.c_str();
        ctx.user_data = p.descriptor->user_data;
        p.descriptor->on_post_response(&ctx);
    }
}

std::vector<std::string> PluginManager::loaded_plugin_names() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> names;
    names.reserve(plugins_.size());
    for (const auto& p : plugins_) {
        names.push_back(p.name + "@" + p.version);
    }
    return names;
}

void PluginManager::unload_all() {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& p : plugins_) {
        if (p.native_handle) {
#ifdef _WIN32
            FreeLibrary(static_cast<HMODULE>(p.native_handle));
#else
            dlclose(p.native_handle);
#endif
            p.native_handle = nullptr;
        }
    }
    plugins_.clear();
}

} // namespace pax::plugins
