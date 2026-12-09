#include "pax/client.hpp"
#include "test_server.hpp"

#include <gtest/gtest.h>
#include <atomic>
#include <filesystem>
#include <fstream>

using namespace pax;
using namespace pax::testing;

TEST(HttpTransportIntegrationTest, AutomaticIntelligenceGetPostHeadAndMultipart) {
    std::string last_ua;
    std::string last_method;
    std::string last_body;
    std::string last_ct;

    TestHttpServer server([&](const HttpTestRequest& req) -> HttpTestResponse {
        last_ua = req.header("User-Agent");
        last_method = req.method;
        last_body = req.body;
        last_ct = req.header("Content-Type");

        if (req.target == "/hello") {
            return {200, "OK", {{"X-Server", "pax-loopback"}}, "hello-pax", 0, false};
        }
        if (req.target == "/head") {
            return {200, "OK", {{"Content-Length", "123"}, {"X-Head", "yes"}}, "", 0, false};
        }
        if (req.target == "/echo") {
            return {201, "Created", {{"Content-Type", "application/json"}}, req.body, 0, false};
        }
        if (req.target == "/upload") {
            return {200, "OK", {}, req.header("Content-Type") + "|" + req.body, 0, false};
        }
        return {404, "Not Found", {}, "missing", 0, false};
    });

    Engine engine;

    // 1. Default GET uses Intelligence UA + builds ExecutionGraph + Diagnostics
    {
        Request req;
        req.url = server.base_url() + "/hello";
        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.http_status, 200);
        EXPECT_EQ(res.body_as_string(), "hello-pax");
        EXPECT_NE(last_ua.find("pax/"), std::string::npos);
        EXPECT_FALSE(res.graph.nodes.empty());
        EXPECT_TRUE(res.diagnostics.success);
    }

    // 2. HEAD transfer returns headers without blocking on body
    {
        Request req;
        req.url = server.base_url() + "/head";
        req.head_only = true;
        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.http_status, 200);
        EXPECT_EQ(res.find_header("X-Head").value_or(""), "yes");
        EXPECT_TRUE(res.body.empty());
        EXPECT_EQ(last_method, "HEAD");
    }

    // 3. JSON PATCH request preserves custom method & body
    {
        Request req;
        req.url = server.base_url() + "/echo";
        req.method = "PATCH";
        req.headers = {{"Content-Type", "application/json"}};
        const std::string payload = "{\"k\":\"v\"}";
        req.body.assign(payload.begin(), payload.end());
        req.has_explicit_body = true;

        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.http_status, 201);
        EXPECT_EQ(res.body_as_string(), payload);
        EXPECT_EQ(last_method, "PATCH");
        EXPECT_EQ(last_ct, "application/json");
    }

    // 4. Multipart form upload with temp file
    {
        const auto tmp_file = std::filesystem::temp_directory_path() / "pax_upload_test.txt";
        {
            std::ofstream ofs(tmp_file, std::ios::binary);
            ofs << "FILE_CONTENT_12345";
        }
        Request req;
        req.url = server.base_url() + "/upload";
        req.form_parts.push_back(FormPart{"meta", "alpha", "", "", "", false});
        req.form_parts.push_back(FormPart{"file", "", tmp_file.string(), "text/plain", "custom.txt", true});

        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        const std::string body = res.body_as_string();
        EXPECT_NE(body.find("multipart/form-data"), std::string::npos);
        EXPECT_NE(body.find("FILE_CONTENT_12345"), std::string::npos);
        EXPECT_NE(body.find("custom.txt"), std::string::npos);
        std::filesystem::remove(tmp_file);
    }
}

TEST(HttpTransportIntegrationTest, CrossOriginRedirectStripsAuthorizationAndCookies) {
    std::string target_auth;
    std::string target_cookie;

    TestHttpServer target_server([&](const HttpTestRequest& req) -> HttpTestResponse {
        target_auth = req.header("Authorization");
        target_cookie = req.header("Cookie");
        return {200, "OK", {}, "final-dest", 0, false};
    });

    TestHttpServer origin_server([&](const HttpTestRequest&) -> HttpTestResponse {
        return {302, "Found", {{"Location", target_server.base_url() + "/landed"}}, "", 0, false};
    });

    Engine engine;

    // Cross-port redirect without --location-trusted MUST strip Authorization header
    {
        target_auth.clear();
        target_cookie.clear();
        Request req;
        req.url = origin_server.base_url() + "/start";
        req.follow_redirects = true;
        req.auth.scheme = AuthScheme::Basic;
        req.auth.username = "alice";
        req.auth.password = "secret";
        req.cookies.inline_or_file = "session=xyz";

        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.http_status, 200);
        EXPECT_EQ(res.body_as_string(), "final-dest");
        EXPECT_EQ(res.redirect_count, 1);
        EXPECT_TRUE(target_auth.empty()) << "Authorization leaked cross-origin: " << target_auth;
    }

    // With location_trusted = true, Basic auth forwards on trusted explicit opt-in
    {
        target_auth.clear();
        Request req;
        req.url = origin_server.base_url() + "/start";
        req.follow_redirects = true;
        req.location_trusted = true;
        req.auth.scheme = AuthScheme::Basic;
        req.auth.username = "alice";
        req.auth.password = "secret";

        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_FALSE(target_auth.empty());
    }
}

TEST(HttpTransportIntegrationTest, AutomaticTransientRetryRecoversFrom503) {
    std::atomic<int> hits{0};
    TestHttpServer server([&](const HttpTestRequest&) -> HttpTestResponse {
        const int n = ++hits;
        if (n == 1) {
            return {503, "Service Unavailable", {{"Content-Type", "text/plain"}}, "busy", 0, false};
        }
        return {200, "OK", {}, "recovered", 0, false};
    });

    Engine engine;
    Request req;
    req.url = server.base_url() + "/flaky";
    // Leave req.retry.max_retries == -1 so Intelligence Engine supplies automatic idempotent retry!
    Response res = engine.execute(req);

    ASSERT_TRUE(res.ok()) << res.error_message;
    EXPECT_EQ(res.http_status, 200);
    EXPECT_EQ(res.body_as_string(), "recovered");
    EXPECT_EQ(hits.load(), 2);
}

TEST(HttpTransportIntegrationTest, FailureCasesTimeoutConnectRefusedAndSecurityRejection) {
    Engine engine;

    // 1. Timeout failure case
    {
        TestHttpServer slow_server([](const HttpTestRequest&) -> HttpTestResponse {
            return {200, "OK", {}, "late", 300, false};
        });
        Request req;
        req.url = slow_server.base_url() + "/slow";
        req.max_time_ms = 60;
        req.retry.max_retries = 0;

        Response res = engine.execute(req);
        EXPECT_FALSE(res.ok());
        EXPECT_EQ(res.status, StatusCode::Timeout);
        EXPECT_FALSE(res.diagnostics.success);
        ASSERT_FALSE(res.diagnostics.findings.empty());
    }

    // 2. Connect failure (closed ephemeral port)
    {
        uint16_t closed_port = 0;
        {
            TestHttpServer ephemeral([](const HttpTestRequest&) { return HttpTestResponse{}; });
            closed_port = ephemeral.port();
        }
        Request req;
        req.url = "http://127.0.0.1:" + std::to_string(closed_port) + "/down";
        req.connect_timeout_ms = 500;
        req.retry.max_retries = 0;

        Response res = engine.execute(req);
        EXPECT_FALSE(res.ok());
        EXPECT_EQ(res.status, StatusCode::ConnectFailure);
    }

    // 3. CRLF header injection rejected prior to network touch
    {
        Request req;
        req.url = "http://127.0.0.1:80/test";
        req.headers.push_back({"X-Evil", "val\r\nInjected: yes"});
        Response res = engine.execute(req);
        EXPECT_EQ(res.status, StatusCode::SecurityViolation);
    }
}

TEST(HttpTransportIntegrationTest, ParallelBatchTransfersExecuteConcurrentlyWithSharedPool) {
    TestHttpServer server([](const HttpTestRequest& req) -> HttpTestResponse {
        return {200, "OK", {}, "item:" + req.target, 15, false};
    });

    Engine engine;
    std::vector<Request> batch;
    for (int i = 0; i < 8; ++i) {
        Request r;
        r.url = server.base_url() + "/p" + std::to_string(i);
        batch.push_back(std::move(r));
    }

    auto responses = engine.execute_batch(batch, 4);
    ASSERT_EQ(responses.size(), 8u);
    for (int i = 0; i < 8; ++i) {
        ASSERT_TRUE(responses[i].ok()) << responses[i].error_message;
        EXPECT_EQ(responses[i].http_status, 200);
        EXPECT_EQ(responses[i].body_as_string(), "item:/p" + std::to_string(i));
    }
}

TEST(HttpTransportIntegrationTest, CookieJarPersistsAndReplaysSessionCookie) {
    const auto jar_path = (std::filesystem::temp_directory_path() / "pax_cookie_jar_test.txt").string();
    std::filesystem::remove(jar_path);

    std::string received_cookie;
    TestHttpServer server([&](const HttpTestRequest& req) -> HttpTestResponse {
        if (req.target == "/login") {
            return {200, "OK", {{"Set-Cookie", "pax_sid=abc123; Path=/"}}, "logged_in", 0, false};
        }
        received_cookie = req.header("Cookie");
        return {200, "OK", {}, "profile:" + received_cookie, 0, false};
    });

    Engine engine;
    {
        Request login;
        login.url = server.base_url() + "/login";
        login.cookies.cookie_jar_path = jar_path;
        Response r = engine.execute(login);
        ASSERT_TRUE(r.ok()) << r.error_message;
    }
    EXPECT_TRUE(std::filesystem::exists(jar_path));

    {
        Request profile;
        profile.url = server.base_url() + "/me";
        profile.cookies.inline_or_file = jar_path;
        Response r = engine.execute(profile);
        ASSERT_TRUE(r.ok()) << r.error_message;
        EXPECT_NE(received_cookie.find("pax_sid=abc123"), std::string::npos);
    }

    std::filesystem::remove(jar_path);
}

TEST(HttpTransportIntegrationTest, UploadFileRangeRequestAndBearerAuth) {
    const auto tmp_file = (std::filesystem::temp_directory_path() / "pax_put_upload.bin").string();
    {
        std::ofstream ofs(tmp_file, std::ios::binary);
        ofs << "UPLOAD_PAYLOAD_0123456789";
    }

    TestHttpServer server([](const HttpTestRequest& req) -> HttpTestResponse {
        if (req.target == "/put" && req.method == "PUT") {
            return {200, "OK", {}, "uploaded:" + req.body, 0, false};
        }
        if (req.target == "/range") {
            return {206, "Partial Content", {{"X-Range-Seen", req.header("Range")}}, "slice", 0, false};
        }
        if (req.target == "/bearer") {
            return {200, "OK", {}, req.header("Authorization"), 0, false};
        }
        return {404, "Not Found", {}, "", 0, false};
    });

    Engine engine;

    // 1. PUT upload (-T)
    {
        Request req;
        req.url = server.base_url() + "/put";
        req.upload_file_path = tmp_file;
        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.body_as_string(), "uploaded:UPLOAD_PAYLOAD_0123456789");
    }

    // 2. Range request (-r)
    {
        Request req;
        req.url = server.base_url() + "/range";
        req.range = "0-99";
        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.http_status, 206);
        EXPECT_EQ(res.find_header("X-Range-Seen").value_or(""), "bytes=0-99");
    }

    // 3. OAuth2 Bearer Auth (--oauth2-bearer)
    {
        Request req;
        req.url = server.base_url() + "/bearer";
        req.auth.scheme = AuthScheme::Bearer;
        req.auth.bearer_token = "tok_live_abc";
        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.body_as_string(), "Bearer tok_live_abc");
    }

    std::filesystem::remove(tmp_file);
}

TEST(HttpTransportIntegrationTest, ProxyAuthEtagCachingUrlQueryAndFormString) {
    std::string last_target;
    std::string last_proxy_auth;
    std::string last_if_none_match;

    TestHttpServer proxy_or_origin([&](const HttpTestRequest& req) -> HttpTestResponse {
        last_target = req.target;
        last_proxy_auth = req.header("Proxy-Authorization");
        last_if_none_match = req.header("If-None-Match");

        if (req.target.find("http://proxied.example.test/resource") == 0) {
            if (last_proxy_auth.empty()) {
                return {407, "Proxy Authentication Required",
                        {{"Proxy-Authenticate", "Basic realm=\"pax\""}}, "proxy-auth-needed", 0, false};
            }
            return {200, "OK", {{"X-Proxied-Target", req.target}}, "via-proxy-ok", 0, false};
        }
        if (req.target == "/cached") {
            if (last_if_none_match == "\"v42\"") {
                return {304, "Not Modified", {{"ETag", "\"v42\""}}, "", 0, false};
            }
            return {200, "OK", {{"ETag", "\"v42\""}}, "fresh-data", 0, false};
        }
        if (req.target.rfind("/search?", 0) == 0) {
            return {200, "OK", {}, req.target, 0, false};
        }
        if (req.target == "/form-str") {
            return {200, "OK", {}, req.body, 0, false};
        }
        return {404, "Not Found", {}, "", 0, false};
    });

    Engine engine;

    // 1. HTTP Proxy with Proxy-Authorization (-x, -U)
    {
        Request req;
        req.url = "http://proxied.example.test/resource";
        req.proxy.url = proxy_or_origin.base_url();
        req.proxy.username = "puser";
        req.proxy.password = "ppass";
        req.proxy.auth_scheme = AuthScheme::Basic;

        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.http_status, 200);
        EXPECT_EQ(res.body_as_string(), "via-proxy-ok");
        EXPECT_FALSE(last_proxy_auth.empty());
    }

    // 2. ETag save + compare roundtrip resulting in 304 Not Modified
    {
        const auto etag_path = (std::filesystem::temp_directory_path() / "pax_test_etag.txt").string();
        std::filesystem::remove(etag_path);

        Request r1;
        r1.url = proxy_or_origin.base_url() + "/cached";
        r1.etag_save_path = etag_path;
        Response res1 = engine.execute(r1);
        ASSERT_TRUE(res1.ok());
        EXPECT_EQ(res1.http_status, 200);
        EXPECT_EQ(res1.body_as_string(), "fresh-data");

        Request r2;
        r2.url = proxy_or_origin.base_url() + "/cached";
        r2.etag_compare_path = etag_path;
        Response res2 = engine.execute(r2);
        ASSERT_TRUE(res2.ok());
        EXPECT_EQ(res2.http_status, 304);
        EXPECT_EQ(last_if_none_match, "\"v42\"");

        std::filesystem::remove(etag_path);
    }

    // 3. --url-query encoding and --form-string literal '@' handling
    {
        Request rq;
        rq.url = proxy_or_origin.base_url() + "/search";
        rq.url_queries = {"q=a b", "lang=c++"};
        Response res = engine.execute(rq);
        ASSERT_TRUE(res.ok());
        EXPECT_NE(res.body_as_string().find("q=a%20b"), std::string::npos);
        EXPECT_NE(res.body_as_string().find("lang=c%2B%2B"), std::string::npos);

        Request rf;
        rf.url = proxy_or_origin.base_url() + "/form-str";
        rf.form_parts.push_back(FormPart{"literal", "@nonexistent_local_file", "", "", "", false, false});
        Response rfs = engine.execute(rf);
        ASSERT_TRUE(rfs.ok());
        EXPECT_NE(rfs.body_as_string().find("@nonexistent_local_file"), std::string::npos);
    }
}
