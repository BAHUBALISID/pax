#include "pax/pax.h"
#include "pax/client.hpp"
#include "pax/labs.hpp"
#include "test_server.hpp"

#include <gtest/gtest.h>
#include <string>

using namespace pax::testing;

TEST(CApiAndPluginsTest, CApiExecutesSingleBatchAndLoadsPlugin) {
    TestHttpServer server([](const HttpTestRequest& req) -> HttpTestResponse {
        if (req.target == "/echo" && req.method == "POST") {
            return {200, "OK", {{"X-From", "c-api"}}, "posted:" + req.body, 0, false};
        }
        return {200, "OK", {}, "ok:" + req.target, 0, false};
    });

    pax_engine_t* engine = pax_engine_create();
    ASSERT_NE(engine, nullptr);
    EXPECT_EQ(pax_abi_version(), PAX_ABI_VERSION);

    const char* caps = pax_engine_capabilities_json(engine);
    ASSERT_NE(caps, nullptr);
    EXPECT_NE(std::string(caps).find("curl_version"), std::string::npos);

#ifdef PAX_SAMPLE_PLUGIN_PATH
    EXPECT_EQ(pax_engine_load_plugin(engine, PAX_SAMPLE_PLUGIN_PATH), PAX_OK);
#endif

    // Single POST via C ABI
    const std::string echo_url = server.base_url() + "/echo";
    pax_request_t* req = pax_request_create(echo_url.c_str());
    ASSERT_NE(req, nullptr);
    EXPECT_EQ(pax_request_set_method(req, "POST"), PAX_OK);
    EXPECT_EQ(pax_request_add_header(req, "Content-Type", "text/plain"), PAX_OK);
    EXPECT_EQ(pax_request_add_header(req, "X-Bad", "x\r\ny"), PAX_ERR_SECURITY_VIOLATION);
    const char payload[] = "c_abi_body";
    EXPECT_EQ(pax_request_set_body(req, payload, sizeof(payload) - 1), PAX_OK);

    pax_response_t* res = nullptr;
    EXPECT_EQ(pax_execute(engine, req, &res), PAX_OK);
    ASSERT_NE(res, nullptr);
    EXPECT_EQ(pax_response_http_code(res), 200);
    size_t blen = 0;
    const uint8_t* bptr = pax_response_body(res, &blen);
    ASSERT_NE(bptr, nullptr);
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(bptr), blen), "posted:c_abi_body");
    EXPECT_NE(std::string(pax_response_execution_graph_json(res)).find("DnsLookup"), std::string::npos);
    EXPECT_NE(std::string(pax_response_diagnostics_json(res)).find("success"), std::string::npos);

    pax_response_destroy(res);
    pax_request_destroy(req);

#ifdef PAX_SAMPLE_PLUGIN_PATH
    // Plugin blocks gopher:// URLs cleanly
    pax_request_t* blocked = pax_request_create("gopher://127.0.0.1/1");
    pax_response_t* blocked_res = nullptr;
    const pax_status_t blocked_status = pax_execute(engine, blocked, &blocked_res);
    EXPECT_NE(blocked_status, PAX_OK);
    if (blocked_res) pax_response_destroy(blocked_res);
    pax_request_destroy(blocked);
#endif

    // Batch via C ABI
    const std::string u1 = server.base_url() + "/one";
    const std::string u2 = server.base_url() + "/two";
    pax_request_t* batch_reqs[2] = {pax_request_create(u1.c_str()), pax_request_create(u2.c_str())};
    pax_response_t* batch_res[2] = {nullptr, nullptr};
    EXPECT_EQ(pax_execute_batch(engine, batch_reqs, 2, 2, batch_res), PAX_OK);
    for (int i = 0; i < 2; ++i) {
        ASSERT_NE(batch_res[i], nullptr);
        EXPECT_EQ(pax_response_http_code(batch_res[i]), 200);
        pax_response_destroy(batch_res[i]);
        pax_request_destroy(batch_reqs[i]);
    }

    pax_engine_destroy(engine);
}
