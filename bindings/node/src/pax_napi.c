#define NAPI_VERSION 8
#ifndef NODE_GYP_MODULE_NAME
#define NODE_GYP_MODULE_NAME pax_node
#endif
#include <node_api.h>
#include "pax/pax.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    pax_engine_t* engine;
} PaxAddonEngine;

static void engine_finalizer(napi_env env, void* data, void* hint) {
    (void)env;
    (void)hint;
    PaxAddonEngine* wrap = (PaxAddonEngine*)data;
    if (wrap) {
        if (wrap->engine) pax_engine_destroy(wrap->engine);
        free(wrap);
    }
}

static char* dup_napi_utf8(napi_env env, napi_value val, size_t* out_len) {
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &len) != napi_ok) return NULL;
    char* buf = (char*)malloc(len + 1);
    if (!buf) return NULL;
    size_t copied = 0;
    napi_get_value_string_utf8(env, val, buf, len + 1, &copied);
    if (out_len) *out_len = copied;
    return buf;
}

static napi_value js_version(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value out;
    napi_create_string_utf8(env, pax_version_string(), NAPI_AUTO_LENGTH, &out);
    return out;
}

static napi_value js_capabilities(napi_env env, napi_callback_info info) {
    napi_value this_arg;
    napi_get_cb_info(env, info, NULL, NULL, &this_arg, NULL);
    PaxAddonEngine* wrap = NULL;
    napi_unwrap(env, this_arg, (void**)&wrap);
    const char* json = (wrap && wrap->engine) ? pax_engine_capabilities_json(wrap->engine) : "{}";
    napi_value out;
    napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &out);
    return out;
}

static napi_value js_execute(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    napi_value this_arg;
    napi_get_cb_info(env, info, &argc, argv, &this_arg, NULL);

    PaxAddonEngine* wrap = NULL;
    if (napi_unwrap(env, this_arg, (void**)&wrap) != napi_ok || !wrap || !wrap->engine || argc < 1) {
        napi_throw_error(env, NULL, "Invalid PAX engine or arguments");
        return NULL;
    }

    char* url = dup_napi_utf8(env, argv[0], NULL);
    if (!url) {
        napi_throw_type_error(env, NULL, "URL string is required");
        return NULL;
    }

    pax_request_t* req = pax_request_create(url);
    free(url);
    if (!req) {
        napi_throw_error(env, NULL, "Out of memory allocating pax_request_t");
        return NULL;
    }

    if (argc >= 2) {
        napi_valuetype t;
        napi_typeof(env, argv[1], &t);
        if (t == napi_string) {
            char* method = dup_napi_utf8(env, argv[1], NULL);
            if (method) {
                pax_request_set_method(req, method);
                free(method);
            }
        }
    }

    if (argc >= 3) {
        napi_valuetype t;
        napi_typeof(env, argv[2], &t);
        if (t == napi_object) {
            napi_value body_val;
            if (napi_get_named_property(env, argv[2], "body", &body_val) == napi_ok) {
                napi_valuetype bt;
                napi_typeof(env, body_val, &bt);
                if (bt == napi_string) {
                    size_t blen = 0;
                    char* b = dup_napi_utf8(env, body_val, &blen);
                    if (b) {
                        pax_request_set_body(req, b, blen);
                        free(b);
                    }
                }
            }
            napi_value redir_val;
            if (napi_get_named_property(env, argv[2], "followRedirects", &redir_val) == napi_ok) {
                bool b = false;
                if (napi_get_value_bool(env, redir_val, &b) == napi_ok) {
                    pax_request_set_follow_redirects(req, b ? 1 : 0, 50);
                }
            }
            napi_value ins_val;
            if (napi_get_named_property(env, argv[2], "insecureTls", &ins_val) == napi_ok) {
                bool b = false;
                if (napi_get_value_bool(env, ins_val, &b) == napi_ok) {
                    pax_request_set_insecure_tls(req, b ? 1 : 0);
                }
            }
        }
    }

    pax_response_t* res = NULL;
    pax_execute(wrap->engine, req, &res);
    pax_request_destroy(req);

    if (!res) {
        napi_throw_error(env, NULL, "pax_execute returned null response");
        return NULL;
    }

    napi_value obj;
    napi_create_object(env, &obj);

    napi_value v_status, v_http, v_eff, v_ver, v_err, v_body, v_graph, v_diag;
    napi_create_int32(env, (int32_t)pax_response_status(res), &v_status);
    napi_create_int64(env, (int64_t)pax_response_http_code(res), &v_http);
    napi_create_string_utf8(env, pax_response_effective_url(res), NAPI_AUTO_LENGTH, &v_eff);
    napi_create_string_utf8(env, pax_response_http_version(res), NAPI_AUTO_LENGTH, &v_ver);
    napi_create_string_utf8(env, pax_response_error_message(res), NAPI_AUTO_LENGTH, &v_err);
    napi_create_string_utf8(env, pax_response_execution_graph_json(res), NAPI_AUTO_LENGTH, &v_graph);
    napi_create_string_utf8(env, pax_response_diagnostics_json(res), NAPI_AUTO_LENGTH, &v_diag);

    size_t blen = 0;
    const uint8_t* bptr = pax_response_body(res, &blen);
    void* buf_copy = NULL;
    napi_create_buffer_copy(env, blen, bptr ? (const void*)bptr : (const void*)"", &buf_copy, &v_body);

    napi_set_named_property(env, obj, "statusCode", v_status);
    napi_set_named_property(env, obj, "httpStatus", v_http);
    napi_set_named_property(env, obj, "effectiveUrl", v_eff);
    napi_set_named_property(env, obj, "httpVersion", v_ver);
    napi_set_named_property(env, obj, "errorMessage", v_err);
    napi_set_named_property(env, obj, "body", v_body);
    napi_set_named_property(env, obj, "executionGraphJson", v_graph);
    napi_set_named_property(env, obj, "diagnosticsJson", v_diag);

    pax_response_destroy(res);
    return obj;
}

static napi_value js_close(napi_env env, napi_callback_info info) {
    napi_value this_arg;
    napi_get_cb_info(env, info, NULL, NULL, &this_arg, NULL);
    PaxAddonEngine* wrap = NULL;
    if (napi_unwrap(env, this_arg, (void**)&wrap) == napi_ok && wrap && wrap->engine) {
        pax_engine_destroy(wrap->engine);
        wrap->engine = NULL;
    }
    return NULL;
}

static napi_value js_client_ctor(napi_env env, napi_callback_info info) {
    napi_value this_arg;
    napi_get_cb_info(env, info, NULL, NULL, &this_arg, NULL);
    PaxAddonEngine* wrap = (PaxAddonEngine*)calloc(1, sizeof(PaxAddonEngine));
    wrap->engine = pax_engine_create();
    napi_wrap(env, this_arg, wrap, engine_finalizer, NULL, NULL);
    return this_arg;
}

static napi_value init_addon(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"executeRaw", NULL, js_execute, NULL, NULL, NULL, napi_default, NULL},
        {"capabilitiesJson", NULL, js_capabilities, NULL, NULL, NULL, napi_default, NULL},
        {"close", NULL, js_close, NULL, NULL, NULL, napi_default, NULL}
    };
    napi_value ctor;
    napi_define_class(env, "NativePaxClient", NAPI_AUTO_LENGTH, js_client_ctor, NULL, 3, props, &ctor);
    napi_set_named_property(env, exports, "NativePaxClient", ctor);

    napi_value ver_fn;
    napi_create_function(env, "version", NAPI_AUTO_LENGTH, js_version, NULL, &ver_fn);
    napi_set_named_property(env, exports, "version", ver_fn);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init_addon)
