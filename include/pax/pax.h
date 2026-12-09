#ifndef PAX_PAX_H
#define PAX_PAX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) || defined(__CYGWIN__)
  #ifdef PAX_BUILDING_SHARED
    #define PAX_API __declspec(dllexport)
  #elif defined(PAX_USING_SHARED)
    #define PAX_API __declspec(dllimport)
  #else
    #define PAX_API
  #endif
#elif defined(__GNUC__) || defined(__clang__)
  #define PAX_API __attribute__((visibility("default")))
#else
  #define PAX_API
#endif

#define PAX_ABI_VERSION 1
#define PAX_PLUGIN_API_VERSION 1

typedef enum pax_status_t {
    PAX_OK = 0,
    PAX_ERR_INVALID_ARGUMENT = 1,
    PAX_ERR_SECURITY_VIOLATION = 2,
    PAX_ERR_DNS_FAILURE = 3,
    PAX_ERR_CONNECT_FAILURE = 4,
    PAX_ERR_TLS_FAILURE = 5,
    PAX_ERR_PROXY_FAILURE = 6,
    PAX_ERR_TIMEOUT = 7,
    PAX_ERR_PROTOCOL_ERROR = 8,
    PAX_ERR_UNSUPPORTED = 9,
    PAX_ERR_CANCELLED = 10,
    PAX_ERR_IO = 11,
    PAX_ERR_INTERNAL = 99
} pax_status_t;

typedef struct pax_engine_s pax_engine_t;
typedef struct pax_request_s pax_request_t;
typedef struct pax_response_s pax_response_t;

typedef struct pax_timing_t {
    int64_t dns_us;
    int64_t connect_us;
    int64_t tls_us;
    int64_t ttfb_us;
    int64_t total_us;
} pax_timing_t;

/** Engine lifecycle **/
PAX_API const char* pax_version_string(void);
PAX_API int pax_abi_version(void);
PAX_API pax_engine_t* pax_engine_create(void);
PAX_API void pax_engine_destroy(pax_engine_t* engine);
PAX_API const char* pax_engine_capabilities_json(pax_engine_t* engine);
PAX_API const char* pax_engine_metrics_json(pax_engine_t* engine);
PAX_API pax_status_t pax_engine_load_plugin(pax_engine_t* engine, const char* path);
PAX_API void pax_engine_shutdown(pax_engine_t* engine);

/** Request builder **/
PAX_API pax_request_t* pax_request_create(const char* url);
PAX_API void pax_request_destroy(pax_request_t* req);
PAX_API pax_status_t pax_request_set_method(pax_request_t* req, const char* method);
PAX_API pax_status_t pax_request_add_header(pax_request_t* req, const char* name, const char* value);
PAX_API pax_status_t pax_request_set_body(pax_request_t* req, const void* data, size_t len);
PAX_API void pax_request_set_follow_redirects(pax_request_t* req, int enabled, int max_redirects);
PAX_API void pax_request_set_insecure_tls(pax_request_t* req, int insecure);
PAX_API void pax_request_set_timeouts_ms(pax_request_t* req, int64_t connect_ms, int64_t total_ms);
PAX_API void pax_request_set_retry(pax_request_t* req, int max_retries);
PAX_API void pax_request_set_proxy(pax_request_t* req, const char* proxy_url);

/** Execute request synchronously through Intelligence Engine + Scheduler + Transport **/
PAX_API pax_status_t pax_execute(pax_engine_t* engine, const pax_request_t* req, pax_response_t** out_res);

/** Parallel execution of N requests on the shared core scheduler **/
PAX_API pax_status_t pax_execute_batch(
    pax_engine_t* engine,
    const pax_request_t* const* reqs,
    size_t count,
    size_t max_concurrency,
    pax_response_t** out_responses
);

/** Response accessors **/
PAX_API void pax_response_destroy(pax_response_t* res);
PAX_API pax_status_t pax_response_status(const pax_response_t* res);
PAX_API long pax_response_http_code(const pax_response_t* res);
PAX_API const char* pax_response_effective_url(const pax_response_t* res);
PAX_API const char* pax_response_http_version(const pax_response_t* res);
PAX_API const uint8_t* pax_response_body(const pax_response_t* res, size_t* out_len);
PAX_API const char* pax_response_error_message(const pax_response_t* res);
PAX_API size_t pax_response_header_count(const pax_response_t* res);
PAX_API const char* pax_response_header_name(const pax_response_t* res, size_t index);
PAX_API const char* pax_response_header_value(const pax_response_t* res, size_t index);
PAX_API pax_timing_t pax_response_timing(const pax_response_t* res);
PAX_API const char* pax_response_execution_graph_json(const pax_response_t* res);
PAX_API const char* pax_response_diagnostics_json(const pax_response_t* res);
PAX_API const char* pax_response_json_summary(const pax_response_t* res);

/** Plugin ABI (pax_plugin_v1) **/
typedef struct pax_plugin_context_t {
    const char* url;
    const char* method;
    long http_status;
    pax_status_t status;
    const char* error_message;
    void* user_data;
} pax_plugin_context_t;

typedef struct pax_plugin_descriptor_t {
    int api_version;
    const char* name;
    const char* version;
    const char* description;
    void* user_data;
    int (*on_pre_request)(pax_plugin_context_t* ctx);
    void (*on_post_response)(const pax_plugin_context_t* ctx);
} pax_plugin_descriptor_t;

typedef const pax_plugin_descriptor_t* (*pax_plugin_entry_fn)(void);

#ifdef __cplusplus
}
#endif

#endif /* PAX_PAX_H */
