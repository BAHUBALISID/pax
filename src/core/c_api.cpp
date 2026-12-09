#include "pax/pax.h"
#include "pax/client.hpp"
#include "pax/security.hpp"

#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <vector>

struct pax_engine_s {
    pax::Engine engine;
    std::string cached_caps_json;
    std::string cached_metrics_json;
};

struct pax_request_s {
    pax::Request req;
};

struct pax_response_s {
    pax::Response res;
    std::string cached_graph_json;
    std::string cached_diag_json;
    std::string cached_summary_json;
};

extern "C" {

PAX_API const char* pax_version_string(void) {
    return "0.1.0";
}

PAX_API int pax_abi_version(void) {
    return PAX_ABI_VERSION;
}

PAX_API pax_engine_t* pax_engine_create(void) {
    try {
        return new pax_engine_s();
    } catch (...) {
        return nullptr;
    }
}

PAX_API void pax_engine_destroy(pax_engine_t* engine) {
    delete engine;
}

PAX_API const char* pax_engine_capabilities_json(pax_engine_t* engine) {
    if (!engine) return "{}";
    try {
        engine->cached_caps_json = engine->engine.capabilities().to_json();
        return engine->cached_caps_json.c_str();
    } catch (...) {
        return "{}";
    }
}

PAX_API const char* pax_engine_metrics_json(pax_engine_t* engine) {
    if (!engine) return "{}";
    try {
        engine->cached_metrics_json = engine->engine.metrics_json();
        return engine->cached_metrics_json.c_str();
    } catch (...) {
        return "{}";
    }
}

PAX_API pax_status_t pax_engine_load_plugin(pax_engine_t* engine, const char* path) {
    if (!engine || !path) return PAX_ERR_INVALID_ARGUMENT;
    try {
        const auto err = engine->engine.load_plugin(path);
        return static_cast<pax_status_t>(err.code);
    } catch (...) {
        return PAX_ERR_INTERNAL;
    }
}

PAX_API void pax_engine_shutdown(pax_engine_t* engine) {
    if (!engine) return;
    try {
        engine->engine.shutdown();
    } catch (...) {
    }
}

PAX_API pax_request_t* pax_request_create(const char* url) {
    try {
        auto* r = new pax_request_s();
        if (url) r->req.url = url;
        return r;
    } catch (...) {
        return nullptr;
    }
}

PAX_API void pax_request_destroy(pax_request_t* req) {
    delete req;
}

PAX_API pax_status_t pax_request_set_method(pax_request_t* req, const char* method) {
    if (!req || !method) return PAX_ERR_INVALID_ARGUMENT;
    try {
        if (pax::security::SecurityValidator::has_crlf_or_null(method)) {
            return PAX_ERR_SECURITY_VIOLATION;
        }
        req->req.method = method;
        return PAX_OK;
    } catch (...) {
        return PAX_ERR_INTERNAL;
    }
}

PAX_API pax_status_t pax_request_add_header(pax_request_t* req, const char* name, const char* value) {
    if (!req || !name || !value) return PAX_ERR_INVALID_ARGUMENT;
    try {
        const auto err = pax::security::SecurityValidator::validate_header(name, value);
        if (!err.ok()) return static_cast<pax_status_t>(err.code);
        req->req.headers.push_back(pax::Header{name, value});
        return PAX_OK;
    } catch (...) {
        return PAX_ERR_INTERNAL;
    }
}

PAX_API pax_status_t pax_request_set_body(pax_request_t* req, const void* data, size_t len) {
    if (!req || (len > 0 && !data)) return PAX_ERR_INVALID_ARGUMENT;
    try {
        const auto* bytes = static_cast<const uint8_t*>(data);
        req->req.body.assign(bytes, bytes + len);
        req->req.has_explicit_body = true;
        return PAX_OK;
    } catch (...) {
        return PAX_ERR_INTERNAL;
    }
}

PAX_API void pax_request_set_follow_redirects(pax_request_t* req, int enabled, int max_redirects) {
    if (!req) return;
    req->req.follow_redirects = (enabled != 0);
    if (max_redirects >= 0) req->req.max_redirects = max_redirects;
}

PAX_API void pax_request_set_insecure_tls(pax_request_t* req, int insecure) {
    if (!req) return;
    req->req.tls.insecure_explicit = (insecure != 0);
}

PAX_API void pax_request_set_timeouts_ms(pax_request_t* req, int64_t connect_ms, int64_t total_ms) {
    if (!req) return;
    req->req.connect_timeout_ms = connect_ms;
    req->req.max_time_ms = total_ms;
}

PAX_API void pax_request_set_retry(pax_request_t* req, int max_retries) {
    if (!req) return;
    req->req.retry.max_retries = max_retries;
}

PAX_API void pax_request_set_proxy(pax_request_t* req, const char* proxy_url) {
    if (!req) return;
    req->req.proxy.url = proxy_url ? proxy_url : "";
}

PAX_API pax_status_t pax_execute(pax_engine_t* engine, const pax_request_t* req, pax_response_t** out_res) {
    if (!engine || !req || !out_res) return PAX_ERR_INVALID_ARGUMENT;
    *out_res = nullptr;
    try {
        auto resp = std::make_unique<pax_response_s>();
        resp->res = engine->engine.execute(req->req);
        const auto status = static_cast<pax_status_t>(resp->res.status);
        *out_res = resp.release();
        return status;
    } catch (...) {
        return PAX_ERR_INTERNAL;
    }
}

PAX_API pax_status_t pax_execute_batch(
    pax_engine_t* engine,
    const pax_request_t* const* reqs,
    size_t count,
    size_t max_concurrency,
    pax_response_t** out_responses
) {
    if (!engine || (count > 0 && (!reqs || !out_responses))) return PAX_ERR_INVALID_ARGUMENT;
    try {
        std::vector<pax::Request> cpp_reqs;
        cpp_reqs.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            if (!reqs[i]) return PAX_ERR_INVALID_ARGUMENT;
            cpp_reqs.push_back(reqs[i]->req);
        }

        auto cpp_res = engine->engine.execute_batch(cpp_reqs, max_concurrency);
        pax_status_t overall = PAX_OK;
        for (size_t i = 0; i < cpp_res.size(); ++i) {
            auto resp = std::make_unique<pax_response_s>();
            resp->res = std::move(cpp_res[i]);
            if (overall == PAX_OK && !resp->res.ok()) {
                overall = static_cast<pax_status_t>(resp->res.status);
            }
            out_responses[i] = resp.release();
        }
        return overall;
    } catch (...) {
        return PAX_ERR_INTERNAL;
    }
}

PAX_API void pax_response_destroy(pax_response_t* res) {
    delete res;
}

PAX_API pax_status_t pax_response_status(const pax_response_t* res) {
    return res ? static_cast<pax_status_t>(res->res.status) : PAX_ERR_INVALID_ARGUMENT;
}

PAX_API long pax_response_http_code(const pax_response_t* res) {
    return res ? res->res.http_status : 0;
}

PAX_API const char* pax_response_effective_url(const pax_response_t* res) {
    return res ? res->res.effective_url.c_str() : "";
}

PAX_API const char* pax_response_http_version(const pax_response_t* res) {
    return res ? res->res.http_version_used.c_str() : "";
}

PAX_API const uint8_t* pax_response_body(const pax_response_t* res, size_t* out_len) {
    if (!res) {
        if (out_len) *out_len = 0;
        return nullptr;
    }
    if (out_len) *out_len = res->res.body.size();
    return res->res.body.empty() ? nullptr : res->res.body.data();
}

PAX_API const char* pax_response_error_message(const pax_response_t* res) {
    return res ? res->res.error_message.c_str() : "";
}

PAX_API size_t pax_response_header_count(const pax_response_t* res) {
    return res ? res->res.headers.size() : 0;
}

PAX_API const char* pax_response_header_name(const pax_response_t* res, size_t index) {
    if (!res || index >= res->res.headers.size()) return "";
    return res->res.headers[index].name.c_str();
}

PAX_API const char* pax_response_header_value(const pax_response_t* res, size_t index) {
    if (!res || index >= res->res.headers.size()) return "";
    return res->res.headers[index].value.c_str();
}

PAX_API pax_timing_t pax_response_timing(const pax_response_t* res) {
    pax_timing_t t{};
    if (!res) return t;
    t.dns_us = res->res.timing.dns_us;
    t.connect_us = res->res.timing.connect_us;
    t.tls_us = res->res.timing.tls_us;
    t.ttfb_us = res->res.timing.ttfb_us;
    t.total_us = res->res.timing.total_us;
    return t;
}

PAX_API const char* pax_response_execution_graph_json(const pax_response_t* res) {
    if (!res) return "{}";
    auto* mut = const_cast<pax_response_s*>(res);
    if (mut->cached_graph_json.empty()) mut->cached_graph_json = res->res.graph.to_json();
    return mut->cached_graph_json.c_str();
}

PAX_API const char* pax_response_diagnostics_json(const pax_response_t* res) {
    if (!res) return "{}";
    auto* mut = const_cast<pax_response_s*>(res);
    if (mut->cached_diag_json.empty()) mut->cached_diag_json = res->res.diagnostics.to_json();
    return mut->cached_diag_json.c_str();
}

PAX_API const char* pax_response_json_summary(const pax_response_t* res) {
    if (!res) return "{}";
    auto* mut = const_cast<pax_response_s*>(res);
    if (mut->cached_summary_json.empty()) mut->cached_summary_json = res->res.to_json_summary();
    return mut->cached_summary_json.c_str();
}

} // extern "C"
