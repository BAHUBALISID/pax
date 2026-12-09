#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace pax::testing {

struct HttpTestRequest {
    std::string method;
    std::string target;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;

    [[nodiscard]] std::string header(const std::string& name) const;
};

struct HttpTestResponse {
    int status_code = 200;
    std::string reason = "OK";
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    int delay_ms = 0;
    bool close_without_response = false;
};

class TestHttpServer {
public:
    using Handler = std::function<HttpTestResponse(const HttpTestRequest&)>;

    explicit TestHttpServer(Handler handler);
    ~TestHttpServer();

    TestHttpServer(const TestHttpServer&) = delete;
    TestHttpServer& operator=(const TestHttpServer&) = delete;

    [[nodiscard]] uint16_t port() const noexcept { return port_; }
    [[nodiscard]] std::string base_url(const std::string& host = "127.0.0.1") const;
    [[nodiscard]] uint64_t request_count() const noexcept { return request_count_.load(); }
    void stop();

private:
    void accept_loop();
    void handle_client(intptr_t client_fd);

    Handler handler_;
    intptr_t listen_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_flag_{false};
    std::atomic<uint64_t> request_count_{0};
    std::thread accept_thread_;
    std::mutex workers_mu_;
    std::vector<std::thread> workers_;
};

} // namespace pax::testing
