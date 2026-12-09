#ifdef PAX_HAS_OPENSSL

#include "pax/client.hpp"

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>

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

namespace {

using namespace pax;

#ifndef _WIN32
struct IgnoreSigpipeForTests {
    IgnoreSigpipeForTests() { std::signal(SIGPIPE, SIG_IGN); }
} g_ignore_sigpipe_for_tests;
#endif

struct GeneratedCert {
    EVP_PKEY* pkey = nullptr;
    X509* cert = nullptr;
    std::string pem_path;

    ~GeneratedCert() {
        if (cert) X509_free(cert);
        if (pkey) EVP_PKEY_free(pkey);
        if (!pem_path.empty()) std::filesystem::remove(pem_path);
    }
};

bool generate_localhost_cert(GeneratedCert& out, const std::string& path) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!kctx) return false;
    if (EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &out.pkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        return false;
    }
    EVP_PKEY_CTX_free(kctx);

    out.cert = X509_new();
    X509_set_version(out.cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(out.cert), 1);
    X509_gmtime_adj(X509_get_notBefore(out.cert), 0);
    X509_gmtime_adj(X509_get_notAfter(out.cert), 3600);
    X509_set_pubkey(out.cert, out.pkey);

    X509_NAME* name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
    X509_set_subject_name(out.cert, name);
    X509_set_issuer_name(out.cert, name);
    X509_NAME_free(name);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, out.cert, out.cert, nullptr, nullptr, 0);
    X509_EXTENSION* san = X509V3_EXT_conf_nid(
        nullptr, &v3ctx, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
    if (san) {
        X509_add_ext(out.cert, san, -1);
        X509_EXTENSION_free(san);
    }
    X509_EXTENSION* bc = X509V3_EXT_conf_nid(nullptr, &v3ctx, NID_basic_constraints, "CA:TRUE");
    if (bc) {
        X509_add_ext(out.cert, bc, -1);
        X509_EXTENSION_free(bc);
    }

    if (X509_sign(out.cert, out.pkey, EVP_sha256()) <= 0) return false;

    FILE* fp = std::fopen(path.c_str(), "wb");
    if (!fp) return false;
    PEM_write_X509(fp, out.cert);
    std::fclose(fp);
    out.pem_path = path;
    return true;
}

void close_tls_fd(intptr_t fd) {
    if (fd < 0) return;
#ifdef _WIN32
    shutdown(static_cast<SOCKET>(fd), SD_BOTH);
    closesocket(static_cast<SOCKET>(fd));
#else
    ::shutdown(static_cast<int>(fd), SHUT_RDWR);
    ::close(static_cast<int>(fd));
#endif
}

int wait_tls_readable(intptr_t fd, int timeout_ms) {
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

class LoopbackTlsServer {
public:
    LoopbackTlsServer(X509* cert, EVP_PKEY* key) {
#ifdef _WIN32
        static std::once_flag wsa_once;
        std::call_once(wsa_once, []() {
            WSADATA wsa{};
            WSAStartup(MAKEWORD(2, 2), &wsa);
        });
#endif
        ctx_ = SSL_CTX_new(TLS_server_method());
        SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
        SSL_CTX_use_certificate(ctx_, cert);
        SSL_CTX_use_PrivateKey(ctx_, key);

#ifdef _WIN32
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        fd_ = (s == INVALID_SOCKET) ? -1 : static_cast<intptr_t>(s);
#else
        fd_ = socket(AF_INET, SOCK_STREAM, 0);
#endif
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        bind(
#ifdef _WIN32
            static_cast<SOCKET>(fd_),
#else
            static_cast<int>(fd_),
#endif
            reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        socklen_t len = sizeof(addr);
        getsockname(
#ifdef _WIN32
            static_cast<SOCKET>(fd_),
#else
            static_cast<int>(fd_),
#endif
            reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        listen(
#ifdef _WIN32
            static_cast<SOCKET>(fd_),
#else
            static_cast<int>(fd_),
#endif
            16);

        worker_ = std::thread([this]() {
            while (!stop_.load()) {
                const int ready = wait_tls_readable(fd_, 25);
                if (stop_.load()) break;
                if (ready == 0) continue;
                if (ready < 0) break;

                sockaddr_in cli{};
                socklen_t clen = sizeof(cli);
#ifdef _WIN32
                SOCKET c = accept(static_cast<SOCKET>(fd_), reinterpret_cast<sockaddr*>(&cli), &clen);
                if (c == INVALID_SOCKET) break;
                intptr_t cfd = static_cast<intptr_t>(c);
#else
                int cfd = accept(static_cast<int>(fd_), reinterpret_cast<sockaddr*>(&cli), &clen);
                if (cfd < 0) break;
#endif
                SSL* ssl = SSL_new(ctx_);
                SSL_set_fd(ssl, static_cast<int>(cfd));
                if (SSL_accept(ssl) == 1) {
                    char buf[2048];
                    (void)SSL_read(ssl, buf, sizeof(buf));
                    const char resp[] =
                        "HTTP/1.1 200 OK\r\n"
                        "Strict-Transport-Security: max-age=31536000\r\n"
                        "Content-Length: 7\r\n"
                        "Connection: close\r\n\r\n"
                        "tls-ok!";
                    SSL_write(ssl, resp, sizeof(resp) - 1);
                }
                SSL_shutdown(ssl);
                SSL_free(ssl);
                close_tls_fd(cfd);
            }
        });
    }

    ~LoopbackTlsServer() {
        stop_.store(true);
        close_tls_fd(fd_);
        fd_ = -1;
        if (worker_.joinable()) worker_.join();
        if (ctx_) SSL_CTX_free(ctx_);
    }

    [[nodiscard]] std::string url() const {
        return "https://127.0.0.1:" + std::to_string(port_) + "/secure";
    }

private:
    SSL_CTX* ctx_ = nullptr;
    intptr_t fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread worker_;
};

} // namespace

TEST(TlsLoopbackTest, EnforcesStrictCertVerificationAllowsCacertAndSupportsInsecureOptIn) {
    const auto pem_path = (std::filesystem::temp_directory_path() / "pax_test_ca.pem").string();
    GeneratedCert cert;
    ASSERT_TRUE(generate_localhost_cert(cert, pem_path));

    LoopbackTlsServer server(cert.cert, cert.pkey);
    Engine engine;

    // 1. Strict default rejects untrusted self-signed certificate
    {
        Request req;
        req.url = server.url();
        req.retry.max_retries = 0;
        Response res = engine.execute(req);
        EXPECT_FALSE(res.ok());
        EXPECT_EQ(res.status, StatusCode::TlsFailure);
        EXPECT_FALSE(res.diagnostics.success);
        ASSERT_FALSE(res.diagnostics.findings.empty());
        EXPECT_EQ(res.diagnostics.findings.front().category, "TLS");
    }

    // 2. Explicit --cacert validates cleanly and inspects TLS metadata + HSTS
    {
        Request req;
        req.url = server.url();
        req.tls.ca_bundle_path = cert.pem_path;
        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.http_status, 200);
        EXPECT_EQ(res.body_as_string(), "tls-ok!");
        EXPECT_FALSE(res.tls_version_used.empty());
        EXPECT_EQ(res.diagnostics.security_headers["strict-transport-security"], "max-age=31536000");
    }

    // 3. Explicit -k/-sk (insecure_explicit) connects and surfaces explicit security warning
    {
        Request req;
        req.url = server.url();
        req.tls.insecure_explicit = true;
        Response res = engine.execute(req);
        ASSERT_TRUE(res.ok()) << res.error_message;
        EXPECT_EQ(res.body_as_string(), "tls-ok!");
        ASSERT_FALSE(res.diagnostics.findings.empty());
        EXPECT_EQ(res.diagnostics.findings.front().severity, "warning");
    }
}

#endif // PAX_HAS_OPENSSL
