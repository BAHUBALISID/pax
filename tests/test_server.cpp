#include "test_server.hpp"
#include "pax/types.hpp"

#include <chrono>
#include <cstring>
#include <mutex>
#include <sstream>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using socklen_t = int;
#else
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace pax::testing {

namespace {

void close_sock(intptr_t fd) {
    if (fd < 0) return;
#ifdef _WIN32
    shutdown(static_cast<SOCKET>(fd), SD_BOTH);
    closesocket(static_cast<SOCKET>(fd));
#else
    ::shutdown(static_cast<int>(fd), SHUT_RDWR);
    ::close(static_cast<int>(fd));
#endif
}

// Returns 1 if readable, 0 on timeout, -1 on error
int wait_readable(intptr_t fd, int timeout_ms) {
    if (fd < 0) return -1;
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    FD_SET(static_cast<SOCKET>(fd), &rfds);
    const int nfds = 0;
#else
    const int ifd = static_cast<int>(fd);
    if (ifd >= FD_SETSIZE) return 1;
    FD_SET(ifd, &rfds);
    const int nfds = ifd + 1;
#endif
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return select(nfds, &rfds, nullptr, nullptr, &tv);
}

std::once_flag g_sockets_once;
void ensure_sockets_init() {
#ifdef _WIN32
    std::call_once(g_sockets_once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
#else
    std::call_once(g_sockets_once, []() {
        std::signal(SIGPIPE, SIG_IGN);
    });
#endif
}

bool send_all(intptr_t fd, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        const int n = send(static_cast<SOCKET>(fd), data + sent, static_cast<int>(len - sent), 0);
#else
#ifdef MSG_NOSIGNAL
        const ssize_t n = ::send(static_cast<int>(fd), data + sent, len - sent, MSG_NOSIGNAL);
#else
        const ssize_t n = ::send(static_cast<int>(fd), data + sent, len - sent, 0);
#endif
#endif
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

} // namespace

std::string HttpTestRequest::header(const std::string& name) const {
    const std::string target_l = pax::to_lower_ascii(name);
    for (const auto& [k, v] : headers) {
        if (pax::to_lower_ascii(k) == target_l) return v;
    }
    return {};
}

TestHttpServer::TestHttpServer(Handler handler) : handler_(std::move(handler)) {
    ensure_sockets_init();

#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    listen_fd_ = (s == INVALID_SOCKET) ? -1 : static_cast<intptr_t>(s);
#else
    listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
#endif

    int yes = 1;
#ifdef _WIN32
    setsockopt(static_cast<SOCKET>(listen_fd_), SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&yes), sizeof(yes));
#else
    setsockopt(static_cast<int>(listen_fd_), SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(
#ifdef _WIN32
            static_cast<SOCKET>(listen_fd_),
#else
            static_cast<int>(listen_fd_),
#endif
            reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
        socklen_t len = sizeof(addr);
        getsockname(
#ifdef _WIN32
            static_cast<SOCKET>(listen_fd_),
#else
            static_cast<int>(listen_fd_),
#endif
            reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        listen(
#ifdef _WIN32
            static_cast<SOCKET>(listen_fd_),
#else
            static_cast<int>(listen_fd_),
#endif
            64);
        accept_thread_ = std::thread(&TestHttpServer::accept_loop, this);
    }
}

TestHttpServer::~TestHttpServer() {
    stop();
}

std::string TestHttpServer::base_url(const std::string& host) const {
    return "http://" + host + ":" + std::to_string(port_);
}

void TestHttpServer::stop() {
    if (stop_flag_.exchange(true)) return;
    if (listen_fd_ >= 0) {
        close_sock(listen_fd_);
        listen_fd_ = -1;
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    std::vector<std::thread> to_join;
    {
        std::lock_guard<std::mutex> lock(workers_mu_);
        to_join.swap(workers_);
    }
    for (auto& w : to_join) {
        if (w.joinable()) w.join();
    }
}

void TestHttpServer::accept_loop() {
    while (!stop_flag_.load()) {
        const intptr_t lfd = listen_fd_;
        if (lfd < 0) break;
        const int ready = wait_readable(lfd, 25);
        if (stop_flag_.load()) break;
        if (ready == 0) continue;
        if (ready < 0) break;

        sockaddr_in cli{};
        socklen_t cli_len = sizeof(cli);
#ifdef _WIN32
        SOCKET c = accept(static_cast<SOCKET>(lfd), reinterpret_cast<sockaddr*>(&cli), &cli_len);
        if (c == INVALID_SOCKET) break;
        intptr_t cfd = static_cast<intptr_t>(c);
#else
        int cfd = accept(static_cast<int>(lfd), reinterpret_cast<sockaddr*>(&cli), &cli_len);
        if (cfd < 0) break;
#endif
        std::lock_guard<std::mutex> lock(workers_mu_);
        if (!stop_flag_.load()) {
            workers_.emplace_back(&TestHttpServer::handle_client, this, cfd);
        } else {
            close_sock(cfd);
        }
    }
}

void TestHttpServer::handle_client(intptr_t client_fd) {
    std::string buf;
    char tmp[4096];

    while (!stop_flag_.load()) {
        size_t hdr_end = std::string::npos;
        while ((hdr_end = buf.find("\r\n\r\n")) == std::string::npos) {
            if (stop_flag_.load()) {
                close_sock(client_fd);
                return;
            }
            const int ready = wait_readable(client_fd, 25);
            if (stop_flag_.load()) {
                close_sock(client_fd);
                return;
            }
            if (ready == 0) continue;
            if (ready < 0) {
                close_sock(client_fd);
                return;
            }
#ifdef _WIN32
            const int n = recv(static_cast<SOCKET>(client_fd), tmp, sizeof(tmp), 0);
#else
            const ssize_t n = ::recv(static_cast<int>(client_fd), tmp, sizeof(tmp), 0);
#endif
            if (n <= 0) {
                close_sock(client_fd);
                return;
            }
            buf.append(tmp, static_cast<size_t>(n));
            if (buf.size() > 1024 * 1024) {
                close_sock(client_fd);
                return;
            }
        }

        const std::string head = buf.substr(0, hdr_end);
        buf.erase(0, hdr_end + 4);

        std::istringstream hss(head);
        std::string request_line;
        std::getline(hss, request_line);
        if (!request_line.empty() && request_line.back() == '\r') request_line.pop_back();

        HttpTestRequest req;
        {
            std::istringstream rl(request_line);
            rl >> req.method >> req.target;
        }

        size_t content_len = 0;
        std::string line;
        while (std::getline(hss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const auto col = line.find(':');
            if (col != std::string::npos) {
                std::string k = pax::trim_ascii(std::string_view(line).substr(0, col));
                std::string v = pax::trim_ascii(std::string_view(line).substr(col + 1));
                if (pax::to_lower_ascii(k) == "content-length") {
                    try { content_len = static_cast<size_t>(std::stoull(v)); } catch (...) {}
                }
                req.headers.emplace_back(std::move(k), std::move(v));
            }
        }

        while (buf.size() < content_len) {
#ifdef _WIN32
            const int n = recv(static_cast<SOCKET>(client_fd), tmp, sizeof(tmp), 0);
#else
            const ssize_t n = ::recv(static_cast<int>(client_fd), tmp, sizeof(tmp), 0);
#endif
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
        }
        if (content_len > 0) {
            const size_t take = std::min(content_len, buf.size());
            req.body = buf.substr(0, take);
            buf.erase(0, take);
        }

        request_count_.fetch_add(1, std::memory_order_relaxed);
        HttpTestResponse resp = handler_ ? handler_(req) : HttpTestResponse{};

        if (resp.delay_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(resp.delay_ms));
        }
        if (resp.close_without_response) {
            close_sock(client_fd);
            return;
        }

        std::ostringstream oss;
        oss << "HTTP/1.1 " << resp.status_code << " " << resp.reason << "\r\n";
        bool has_cl = false;
        bool has_conn = false;
        for (const auto& [k, v] : resp.headers) {
            const std::string low = pax::to_lower_ascii(k);
            if (low == "content-length") has_cl = true;
            if (low == "connection") has_conn = true;
            oss << k << ": " << v << "\r\n";
        }
        if (!has_cl) {
            oss << "Content-Length: " << resp.body.size() << "\r\n";
        }
        if (!has_conn) {
            oss << "Connection: keep-alive\r\n";
        }
        oss << "\r\n";
        if (pax::to_lower_ascii(req.method) != "head") {
            oss << resp.body;
        }

        const std::string wire = oss.str();
        if (!send_all(client_fd, wire.data(), wire.size())) {
            close_sock(client_fd);
            return;
        }
    }

    close_sock(client_fd);
}

} // namespace pax::testing
