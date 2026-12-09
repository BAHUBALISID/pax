#include "pax/transport.hpp"
#include "pax/security.hpp"

#include <curl/curl.h>

#ifdef PAX_HAS_OPENSSL
#include <openssl/ssl.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <memory>
#include <mutex>
#include <vector>

namespace pax::transport {

namespace {

std::once_flag g_curl_init_once;

void ensure_curl_global_init() {
    std::call_once(g_curl_init_once, []() {
        curl_global_init(CURL_GLOBAL_ALL);
    });
}

struct ShareLocks {
    std::array<std::mutex, CURL_LOCK_DATA_LAST + 1> mutexes;
};

void curl_share_lock_cb(CURL*, curl_lock_data data, curl_lock_access, void* userptr) {
    auto* locks = static_cast<ShareLocks*>(userptr);
    if (!locks) return;
    const size_t idx = (static_cast<size_t>(data) < locks->mutexes.size()) ? static_cast<size_t>(data) : 0;
    locks->mutexes[idx].lock();
}

void curl_share_unlock_cb(CURL*, curl_lock_data data, void* userptr) {
    auto* locks = static_cast<ShareLocks*>(userptr);
    if (!locks) return;
    const size_t idx = (static_cast<size_t>(data) < locks->mutexes.size()) ? static_cast<size_t>(data) : 0;
    locks->mutexes[idx].unlock();
}

StatusCode map_curl_code(CURLcode code, long os_err, const std::string& errbuf) {
    switch (code) {
        case CURLE_OK: return StatusCode::Ok;
        case CURLE_COULDNT_RESOLVE_HOST:
        case CURLE_COULDNT_RESOLVE_PROXY:
            return (code == CURLE_COULDNT_RESOLVE_PROXY) ? StatusCode::ProxyFailure : StatusCode::DnsFailure;
        case CURLE_COULDNT_CONNECT:
            return StatusCode::ConnectFailure;
        case CURLE_OPERATION_TIMEDOUT:
            return StatusCode::Timeout;
        case CURLE_SSL_CONNECT_ERROR:
        case CURLE_PEER_FAILED_VERIFICATION:
        case CURLE_SSL_CERTPROBLEM:
        case CURLE_SSL_CIPHER:
        case CURLE_SSL_CACERT_BADFILE:
        case CURLE_SSL_ISSUER_ERROR:
        case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
            return StatusCode::TlsFailure;
        case CURLE_PROXY:
            return StatusCode::ProxyFailure;
        case CURLE_HTTP2:
        case CURLE_HTTP2_STREAM:
        case CURLE_HTTP3:
        case CURLE_WEIRD_SERVER_REPLY:
        case CURLE_TOO_MANY_REDIRECTS:
        case CURLE_RANGE_ERROR:
            return StatusCode::ProtocolError;
        case CURLE_FILESIZE_EXCEEDED:
            return StatusCode::IoError;
        case CURLE_ABORTED_BY_CALLBACK:
            return StatusCode::Cancelled;
        case CURLE_UNSUPPORTED_PROTOCOL:
            return StatusCode::Unsupported;
        case CURLE_URL_MALFORMAT:
            return StatusCode::InvalidArgument;
        case CURLE_WRITE_ERROR:
        case CURLE_READ_ERROR:
            return StatusCode::IoError;
        default:
            if (errbuf.find("proxy") != std::string::npos) return StatusCode::ProxyFailure;
            (void)os_err;
            return StatusCode::InternalError;
    }
}

struct TransferContext {
    CURL* easy = nullptr;
    const Request* req = nullptr;
    Response res;
    std::array<char, CURL_ERROR_SIZE> errbuf{};
    struct curl_slist* header_list = nullptr;
    struct curl_slist* proxy_header_list = nullptr;
    struct curl_slist* resolve_list = nullptr;
    struct curl_slist* connect_to_list = nullptr;
    struct curl_slist* quote_list = nullptr;
    struct curl_slist* mail_rcpt_list = nullptr;
    curl_mime* mime = nullptr;
    FILE* upload_fp = nullptr;
    std::string effective_url_built;
    const std::atomic<bool>* shutdown_flag = nullptr;

    ~TransferContext() {
        if (header_list) curl_slist_free_all(header_list);
        if (proxy_header_list) curl_slist_free_all(proxy_header_list);
        if (resolve_list) curl_slist_free_all(resolve_list);
        if (connect_to_list) curl_slist_free_all(connect_to_list);
        if (quote_list) curl_slist_free_all(quote_list);
        if (mail_rcpt_list) curl_slist_free_all(mail_rcpt_list);
        if (mime) curl_mime_free(mime);
        if (upload_fp) std::fclose(upload_fp);
    }
};

size_t write_body_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* ctx = static_cast<TransferContext*>(userdata);
    const size_t total = size * nmemb;
    if (!ctx || total == 0) return total;
    const auto* bytes = reinterpret_cast<const uint8_t*>(ptr);
    if (ctx->req && ctx->req->stream_sink) {
        return ctx->req->stream_sink(bytes, total);
    }
    ctx->res.body.insert(ctx->res.body.end(), bytes, bytes + total);
    return total;
}

void capture_tls_metadata(CURL* easy, Response& res) {
    if (!easy || !res.tls_version_used.empty()) return;
    struct curl_tlssessioninfo* tls_info = nullptr;
    if (curl_easy_getinfo(easy, CURLINFO_TLS_SSL_PTR, &tls_info) == CURLE_OK && tls_info) {
#ifdef PAX_HAS_OPENSSL
        if (tls_info->backend == CURLSSLBACKEND_OPENSSL && tls_info->internals) {
            auto* ssl = static_cast<SSL*>(tls_info->internals);
            if (const char* ver = SSL_get_version(ssl)) res.tls_version_used = ver;
            if (const char* cipher = SSL_get_cipher_name(ssl)) res.tls_cipher = cipher;
        }
#endif
    }
}

size_t header_line_cb(char* buffer, size_t size, size_t nitems, void* userdata) {
    auto* ctx = static_cast<TransferContext*>(userdata);
    const size_t total = size * nitems;
    if (!ctx || total == 0) return total;
    capture_tls_metadata(ctx->easy, ctx->res);

    std::string line(buffer, total);
    ctx->res.raw_headers_block.append(line);

    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
        line.pop_back();
    }
    if (line.empty()) return total;
    if (line.rfind("HTTP/", 0) == 0) {
        // Clear prior hop headers on redirect final header capture
        if (!ctx->res.headers.empty()) {
            ctx->res.headers.clear();
        }
        return total;
    }

    const auto colon = line.find(':');
    if (colon != std::string::npos) {
        std::string name = trim_ascii(std::string_view(line).substr(0, colon));
        std::string val = trim_ascii(std::string_view(line).substr(colon + 1));
        ctx->res.headers.push_back(Header{std::move(name), std::move(val)});
    }
    return total;
}

size_t read_file_cb(char* buffer, size_t size, size_t nitems, void* userdata) {
    auto* ctx = static_cast<TransferContext*>(userdata);
    if (!ctx || !ctx->upload_fp) return CURL_READFUNC_ABORT;
    return std::fread(buffer, size, nitems, ctx->upload_fp);
}

int xfer_progress_cb(void* clientp, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    auto* ctx = static_cast<TransferContext*>(clientp);
    if (!ctx) return 0;
    if (ctx->shutdown_flag && ctx->shutdown_flag->load(std::memory_order_relaxed)) {
        return 1;
    }
    if (ctx->req && ctx->req->cancel_check && ctx->req->cancel_check()) {
        return 1;
    }
    return 0;
}

std::string format_trace_timestamp() {
    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(now - secs).count();
    const std::time_t tt = std::chrono::system_clock::to_time_t(secs);
    std::tm tm_local{};
#ifdef _WIN32
    localtime_s(&tm_local, &tt);
#else
    localtime_r(&tt, &tm_local);
#endif
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d.%06lld ",
                  tm_local.tm_hour, tm_local.tm_min, tm_local.tm_sec,
                  static_cast<long long>(us));
    return std::string(buf);
}

int debug_trace_cb(CURL*, curl_infotype type, char* data, size_t size, void* userptr) {
    auto* ctx = static_cast<TransferContext*>(userptr);
    if (!ctx || !data || size == 0) return 0;
    if (type == CURLINFO_TEXT || type == CURLINFO_HEADER_IN || type == CURLINFO_HEADER_OUT) {
        const char* prefix = (type == CURLINFO_HEADER_OUT) ? "> "
                           : (type == CURLINFO_HEADER_IN) ? "< " : "* ";
        const std::string ts = (ctx->req && ctx->req->trace_time) ? format_trace_timestamp() : std::string{};
        std::string_view block(data, size);
        size_t pos = 0;
        while (pos < block.size()) {
            const auto nl = block.find('\n', pos);
            const size_t end = (nl == std::string_view::npos) ? block.size() : nl;
            std::string line(block.substr(pos, end - pos));
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (!line.empty()) {
                ctx->res.trace_lines.push_back(
                    ts + security::SecurityValidator::redact_trace_line(std::string(prefix) + line));
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
    }
    return 0;
}

long map_http_version_opt(const Request& req) {
    if (req.http2_prior_knowledge) return CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE;
    switch (req.http_version) {
        case HttpVersionPreference::Http1_0: return CURL_HTTP_VERSION_1_0;
        case HttpVersionPreference::Http1_1: return CURL_HTTP_VERSION_1_1;
        case HttpVersionPreference::Http2: return CURL_HTTP_VERSION_2_0;
        case HttpVersionPreference::Http2Tls: return CURL_HTTP_VERSION_2TLS;
        case HttpVersionPreference::Http3: return CURL_HTTP_VERSION_3;
        case HttpVersionPreference::Http3Only: return CURL_HTTP_VERSION_3ONLY;
        case HttpVersionPreference::Auto:
        default: return CURL_HTTP_VERSION_2TLS;
    }
}

long map_auth_mask(AuthScheme scheme) {
    switch (scheme) {
        case AuthScheme::Basic: return CURLAUTH_BASIC;
        case AuthScheme::Digest: return CURLAUTH_DIGEST;
        case AuthScheme::Ntlm: return CURLAUTH_NTLM;
        case AuthScheme::Negotiate: return CURLAUTH_NEGOTIATE;
        case AuthScheme::Bearer: return CURLAUTH_BEARER;
        case AuthScheme::Any: return CURLAUTH_ANY;
        case AuthScheme::None:
        default: return 0;
    }
}

long map_proxy_type(ProxyType t) {
    switch (t) {
        case ProxyType::Http: return CURLPROXY_HTTP;
        case ProxyType::Http1_0: return CURLPROXY_HTTP_1_0;
        case ProxyType::Https: return CURLPROXY_HTTPS;
        case ProxyType::Socks4: return CURLPROXY_SOCKS4;
        case ProxyType::Socks4a: return CURLPROXY_SOCKS4A;
        case ProxyType::Socks5: return CURLPROXY_SOCKS5;
        case ProxyType::Socks5Hostname: return CURLPROXY_SOCKS5_HOSTNAME;
        case ProxyType::Auto:
        default: return CURLPROXY_HTTP;
    }
}

std::string format_http_version_used(long ver) {
    switch (ver) {
        case CURL_HTTP_VERSION_1_0: return "1.0";
        case CURL_HTTP_VERSION_1_1: return "1.1";
        case CURL_HTTP_VERSION_2_0: return "2";
        case CURL_HTTP_VERSION_3: return "3";
        default: return "unknown";
    }
}

Error configure_easy_handle(CURL* easy, CURLSH* share, TransferContext* ctx, const Request& req) {
    ctx->easy = easy;
    ctx->req = &req;
    curl_easy_setopt(easy, CURLOPT_SHARE, share);
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, ctx->errbuf.data());
    curl_easy_setopt(easy, CURLOPT_PRIVATE, ctx);

    // Handle -G (--get) and --url-query appending query payloads onto URL
    ctx->effective_url_built = req.url;
    if (!req.url_queries.empty()) {
        for (const auto& q : req.url_queries) {
            std::string encoded_q;
            const auto eq = q.find('=');
            if (eq != std::string::npos) {
                std::string k = q.substr(0, eq);
                std::string v = q.substr(eq + 1);
                char* ek = curl_easy_escape(easy, k.c_str(), static_cast<int>(k.size()));
                char* ev = curl_easy_escape(easy, v.c_str(), static_cast<int>(v.size()));
                encoded_q = (ek ? std::string(ek) : k) + "=" + (ev ? std::string(ev) : v);
                if (ek) curl_free(ek);
                if (ev) curl_free(ev);
            } else {
                char* ev = curl_easy_escape(easy, q.c_str(), static_cast<int>(q.size()));
                encoded_q = ev ? std::string(ev) : q;
                if (ev) curl_free(ev);
            }
            ctx->effective_url_built += (ctx->effective_url_built.find('?') == std::string::npos) ? '?' : '&';
            ctx->effective_url_built += encoded_q;
        }
    }
    if (req.get_with_data && !req.body.empty()) {
        std::string query(reinterpret_cast<const char*>(req.body.data()), req.body.size());
        ctx->effective_url_built += (ctx->effective_url_built.find('?') == std::string::npos) ? '?' : '&';
        ctx->effective_url_built += query;
    }
    curl_easy_setopt(easy, CURLOPT_URL, ctx->effective_url_built.c_str());

    if (!req.request_target.empty()) {
#if LIBCURL_VERSION_NUM >= 0x073700
        curl_easy_setopt(easy, CURLOPT_REQUEST_TARGET, req.request_target.c_str());
#endif
    }
    if (req.path_as_is) {
#if LIBCURL_VERSION_NUM >= 0x072a00
        curl_easy_setopt(easy, CURLOPT_PATH_AS_IS, 1L);
#endif
    }
    if (req.raw_http) {
        curl_easy_setopt(easy, CURLOPT_HTTP_TRANSFER_DECODING, 0L);
        curl_easy_setopt(easy, CURLOPT_HTTP_CONTENT_DECODING, 0L);
    }
    if (req.ignore_content_length) {
        curl_easy_setopt(easy, CURLOPT_IGNORE_CONTENT_LENGTH, 1L);
    }
    if (req.http09_allowed) {
#if LIBCURL_VERSION_NUM >= 0x074000
        curl_easy_setopt(easy, CURLOPT_HTTP09_ALLOWED, 1L);
#endif
    }

    // Method selection
    if (req.head_only || to_lower_ascii(req.method) == "head") {
        curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
    } else if (req.get_with_data) {
        curl_easy_setopt(easy, CURLOPT_HTTPGET, 1L);
    } else if (!req.method.empty()) {
        curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST, req.method.c_str());
    }

    // Headers (+ optional --etag-compare)
    for (const auto& h : req.headers) {
        std::string formatted = h.name;
        if (h.value.empty()) {
            formatted += ":"; // Suppresses curl default header when value is empty
        } else {
            formatted += ": " + h.value;
        }
        ctx->header_list = curl_slist_append(ctx->header_list, formatted.c_str());
    }
    if (!req.etag_compare_path.empty()) {
        std::ifstream efs(req.etag_compare_path);
        if (efs) {
            std::string etag_val;
            std::getline(efs, etag_val);
            etag_val = trim_ascii(etag_val);
            if (!etag_val.empty() && !security::SecurityValidator::has_crlf_or_null(etag_val)) {
                std::string hdr = "If-None-Match: " + etag_val;
                ctx->header_list = curl_slist_append(ctx->header_list, hdr.c_str());
            }
        }
    }
    if (ctx->header_list) {
        curl_easy_setopt(easy, CURLOPT_HTTPHEADER, ctx->header_list);
    }

    if (req.user_agent.has_value()) {
        curl_easy_setopt(easy, CURLOPT_USERAGENT, req.user_agent->c_str());
    }
    if (req.referer.has_value()) {
        curl_easy_setopt(easy, CURLOPT_REFERER, req.referer->c_str());
    }
    if (req.referer_auto) {
        curl_easy_setopt(easy, CURLOPT_AUTOREFERER, 1L);
    }

    // Payloads: Multipart / Upload file / Raw Body
    if (!req.form_parts.empty()) {
        ctx->mime = curl_mime_init(easy);
        for (const auto& part : req.form_parts) {
            curl_mimepart* mp = curl_mime_addpart(ctx->mime);
            curl_mime_name(mp, part.name.c_str());
            if (part.allow_file_syntax && part.is_file) {
                curl_mime_filedata(mp, part.file_path.c_str());
                if (!part.filename.empty()) {
                    curl_mime_filename(mp, part.filename.c_str());
                }
            } else {
                curl_mime_data(mp, part.value.data(), part.value.size());
            }
            if (!part.content_type.empty()) {
                curl_mime_type(mp, part.content_type.c_str());
            }
        }
        curl_easy_setopt(easy, CURLOPT_MIMEPOST, ctx->mime);
    } else if (!req.upload_file_path.empty()) {
        ctx->upload_fp = std::fopen(req.upload_file_path.c_str(), "rb");
        if (!ctx->upload_fp) {
            return {StatusCode::IoError, "Unable to open upload file: " + req.upload_file_path, "PrepareUpload", 0};
        }
        std::fseek(ctx->upload_fp, 0, SEEK_END);
        const auto file_sz = static_cast<curl_off_t>(std::ftell(ctx->upload_fp));
        std::fseek(ctx->upload_fp, 0, SEEK_SET);
        curl_easy_setopt(easy, CURLOPT_UPLOAD, 1L);
        if (req.append_upload) curl_easy_setopt(easy, CURLOPT_APPEND, 1L);
        curl_easy_setopt(easy, CURLOPT_READFUNCTION, read_file_cb);
        curl_easy_setopt(easy, CURLOPT_READDATA, ctx);
        if (file_sz >= 0) {
            curl_easy_setopt(easy, CURLOPT_INFILESIZE_LARGE, file_sz);
        }
    } else if (!req.get_with_data && (req.has_explicit_body || !req.body.empty())) {
        curl_easy_setopt(easy, CURLOPT_POSTFIELDS, req.body.data());
        curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(req.body.size()));
    }

    // Redirects & credential origin isolation
    curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, req.follow_redirects ? 1L : 0L);
    curl_easy_setopt(easy, CURLOPT_MAXREDIRS, static_cast<long>(req.max_redirects));
    curl_easy_setopt(easy, CURLOPT_UNRESTRICTED_AUTH, req.location_trusted ? 1L : 0L);
    if (req.post_redir_mask != 0) {
        curl_easy_setopt(easy, CURLOPT_POSTREDIR, static_cast<long>(req.post_redir_mask));
    }

    // TLS
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, req.tls.verify_peer ? 1L : 0L);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, req.tls.verify_host ? 2L : 0L);
    long ssl_ver = CURL_SSLVERSION_TLSv1_2;
    switch (req.tls.min_version) {
        case TlsVersion::Tls1_0: ssl_ver = CURL_SSLVERSION_TLSv1_0; break;
        case TlsVersion::Tls1_1: ssl_ver = CURL_SSLVERSION_TLSv1_1; break;
        case TlsVersion::Tls1_3: ssl_ver = CURL_SSLVERSION_TLSv1_3; break;
        case TlsVersion::Tls1_2:
        case TlsVersion::Default:
        default: ssl_ver = CURL_SSLVERSION_TLSv1_2; break;
    }
    if (req.tls.max_version.has_value()) {
        if (*req.tls.max_version == TlsVersion::Tls1_2) ssl_ver |= CURL_SSLVERSION_MAX_TLSv1_2;
        else if (*req.tls.max_version == TlsVersion::Tls1_3) ssl_ver |= CURL_SSLVERSION_MAX_TLSv1_3;
    }
    curl_easy_setopt(easy, CURLOPT_SSLVERSION, ssl_ver);
    curl_easy_setopt(easy, CURLOPT_SSL_SESSIONID_CACHE, req.tls.enable_session_reuse ? 1L : 0L);

    if (!req.tls.ca_bundle_path.empty()) {
        curl_easy_setopt(easy, CURLOPT_CAINFO, req.tls.ca_bundle_path.c_str());
    } else if (req.tls.ca_native) {
#ifdef CURLSSLOPT_NATIVE_CA
        curl_easy_setopt(easy, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
#endif
    } else {
#if defined(_WIN32) && defined(CURLSSLOPT_NATIVE_CA)
        curl_easy_setopt(easy, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
#endif
    }
    if (!req.tls.ca_path.empty()) curl_easy_setopt(easy, CURLOPT_CAPATH, req.tls.ca_path.c_str());
    if (!req.tls.client_cert_path.empty()) curl_easy_setopt(easy, CURLOPT_SSLCERT, req.tls.client_cert_path.c_str());
    if (!req.tls.cert_type.empty()) curl_easy_setopt(easy, CURLOPT_SSLCERTTYPE, req.tls.cert_type.c_str());
    if (!req.tls.client_key_path.empty()) curl_easy_setopt(easy, CURLOPT_SSLKEY, req.tls.client_key_path.c_str());
    if (!req.tls.key_type.empty()) curl_easy_setopt(easy, CURLOPT_SSLKEYTYPE, req.tls.key_type.c_str());
    if (!req.tls.client_key_password.empty()) curl_easy_setopt(easy, CURLOPT_KEYPASSWD, req.tls.client_key_password.c_str());
    if (!req.tls.pinned_pubkey.empty()) curl_easy_setopt(easy, CURLOPT_PINNEDPUBLICKEY, req.tls.pinned_pubkey.c_str());
    if (!req.tls.crl_file.empty()) curl_easy_setopt(easy, CURLOPT_CRLFILE, req.tls.crl_file.c_str());
    if (!req.tls.ciphers.empty()) curl_easy_setopt(easy, CURLOPT_SSL_CIPHER_LIST, req.tls.ciphers.c_str());
#if LIBCURL_VERSION_NUM >= 0x073d00
    if (!req.tls.tls13_ciphers.empty()) curl_easy_setopt(easy, CURLOPT_TLS13_CIPHERS, req.tls.tls13_ciphers.c_str());
#endif
#if LIBCURL_VERSION_NUM >= 0x074900
    if (!req.tls.curves.empty()) curl_easy_setopt(easy, CURLOPT_SSL_EC_CURVES, req.tls.curves.c_str());
#endif
#if LIBCURL_VERSION_NUM >= 0x072900
    if (req.tls.verify_status) curl_easy_setopt(easy, CURLOPT_SSL_VERIFYSTATUS, 1L);
#endif
#if LIBCURL_VERSION_NUM >= 0x072400
    if (req.tls.no_alpn) curl_easy_setopt(easy, CURLOPT_SSL_ENABLE_ALPN, 0L);
#endif
#if LIBCURL_VERSION_NUM >= 0x072a00 && LIBCURL_VERSION_NUM < 0x080f00
    if (req.tls.false_start) curl_easy_setopt(easy, CURLOPT_SSL_FALSESTART, 1L);
#endif
#if LIBCURL_VERSION_NUM >= 0x074a00
    if (!req.tls.hsts_file.empty()) curl_easy_setopt(easy, CURLOPT_HSTS, req.tls.hsts_file.c_str());
#endif
#if LIBCURL_VERSION_NUM >= 0x074000
    if (!req.tls.alt_svc_file.empty()) curl_easy_setopt(easy, CURLOPT_ALTSVC, req.tls.alt_svc_file.c_str());
#endif

    // Auth & netrc & AWS SigV4
    if (!req.auth.username.empty() || !req.auth.password.empty()) {
        curl_easy_setopt(easy, CURLOPT_USERNAME, req.auth.username.c_str());
        curl_easy_setopt(easy, CURLOPT_PASSWORD, req.auth.password.c_str());
    }
    if (const long amask = map_auth_mask(req.auth.scheme); amask != 0) {
        curl_easy_setopt(easy, CURLOPT_HTTPAUTH, amask);
        if (req.auth.scheme == AuthScheme::Bearer && !req.auth.bearer_token.empty()) {
            curl_easy_setopt(easy, CURLOPT_XOAUTH2_BEARER, req.auth.bearer_token.c_str());
        }
    }
#if LIBCURL_VERSION_NUM >= 0x074b00
    if (!req.auth.aws_sigv4.empty()) {
        curl_easy_setopt(easy, CURLOPT_AWS_SIGV4, req.auth.aws_sigv4.c_str());
    }
#endif
    if (req.auth.netrc_mode == 1) curl_easy_setopt(easy, CURLOPT_NETRC, CURL_NETRC_OPTIONAL);
    else if (req.auth.netrc_mode == 2) curl_easy_setopt(easy, CURLOPT_NETRC, CURL_NETRC_REQUIRED);
    if (!req.auth.netrc_file.empty()) {
        curl_easy_setopt(easy, CURLOPT_NETRC_FILE, req.auth.netrc_file.c_str());
        if (req.auth.netrc_mode == 0) curl_easy_setopt(easy, CURLOPT_NETRC, CURL_NETRC_OPTIONAL);
    }
    if (!req.auth.service_name.empty()) {
        curl_easy_setopt(easy, CURLOPT_SERVICE_NAME, req.auth.service_name.c_str());
    }

    // Proxy
    if (!req.proxy.url.empty()) {
        curl_easy_setopt(easy, CURLOPT_PROXY, req.proxy.url.c_str());
    }
    if (req.proxy.type != ProxyType::Auto) {
        curl_easy_setopt(easy, CURLOPT_PROXYTYPE, map_proxy_type(req.proxy.type));
    }
#if LIBCURL_VERSION_NUM >= 0x073400
    if (!req.proxy.preproxy.empty()) curl_easy_setopt(easy, CURLOPT_PRE_PROXY, req.proxy.preproxy.c_str());
#endif
    if (!req.proxy.username.empty() || !req.proxy.password.empty()) {
        curl_easy_setopt(easy, CURLOPT_PROXYUSERNAME, req.proxy.username.c_str());
        curl_easy_setopt(easy, CURLOPT_PROXYPASSWORD, req.proxy.password.c_str());
    }
    if (const long pmask = map_auth_mask(req.proxy.auth_scheme); pmask != 0) {
        curl_easy_setopt(easy, CURLOPT_PROXYAUTH, pmask);
    }
    if (!req.proxy.no_proxy.empty()) {
        curl_easy_setopt(easy, CURLOPT_NOPROXY, req.proxy.no_proxy.c_str());
    }
    if (req.proxy.http_tunnel) {
        curl_easy_setopt(easy, CURLOPT_HTTPPROXYTUNNEL, 1L);
    }
#if LIBCURL_VERSION_NUM >= 0x073600
    if (req.proxy.suppress_connect_headers) curl_easy_setopt(easy, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
#endif
#if LIBCURL_VERSION_NUM >= 0x072500
    for (const auto& ph : req.proxy.headers) {
        std::string f = ph.name + (ph.value.empty() ? ":" : (": " + ph.value));
        ctx->proxy_header_list = curl_slist_append(ctx->proxy_header_list, f.c_str());
    }
    if (ctx->proxy_header_list) curl_easy_setopt(easy, CURLOPT_PROXYHEADER, ctx->proxy_header_list);
#endif
#if LIBCURL_VERSION_NUM >= 0x073400
    if (!req.proxy.ca_bundle_path.empty()) curl_easy_setopt(easy, CURLOPT_PROXY_CAINFO, req.proxy.ca_bundle_path.c_str());
    if (!req.proxy.ca_path.empty()) curl_easy_setopt(easy, CURLOPT_PROXY_CAPATH, req.proxy.ca_path.c_str());
    if (req.proxy.insecure) {
        curl_easy_setopt(easy, CURLOPT_PROXY_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(easy, CURLOPT_PROXY_SSL_VERIFYHOST, 0L);
    }
#endif

    // Cookies
    if (!req.cookies.inline_or_file.empty()) {
        const std::string& val = req.cookies.inline_or_file;
        if (val.find('=') != std::string::npos && val.find('/') == std::string::npos && val.find('\\') == std::string::npos) {
            curl_easy_setopt(easy, CURLOPT_COOKIE, val.c_str());
        } else {
            curl_easy_setopt(easy, CURLOPT_COOKIEFILE, val.c_str());
        }
    }
    if (!req.cookies.cookie_jar_path.empty()) {
        curl_easy_setopt(easy, CURLOPT_COOKIEJAR, req.cookies.cookie_jar_path.c_str());
    }
    if (req.cookies.new_session) {
        curl_easy_setopt(easy, CURLOPT_COOKIESESSION, 1L);
    }

    // HTTP version, protocols & networking/DNS
    curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, map_http_version_opt(req));
    curl_easy_setopt(easy, CURLOPT_PIPEWAIT, 1L);

    if (req.ip_resolve == IpResolveMode::IPv4) curl_easy_setopt(easy, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
    else if (req.ip_resolve == IpResolveMode::IPv6) curl_easy_setopt(easy, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6);

    for (const auto& entry : req.resolve_entries) {
        ctx->resolve_list = curl_slist_append(ctx->resolve_list, entry.c_str());
    }
    if (ctx->resolve_list) curl_easy_setopt(easy, CURLOPT_RESOLVE, ctx->resolve_list);

    for (const auto& entry : req.connect_to_entries) {
        ctx->connect_to_list = curl_slist_append(ctx->connect_to_list, entry.c_str());
    }
    if (ctx->connect_to_list) curl_easy_setopt(easy, CURLOPT_CONNECT_TO, ctx->connect_to_list);

#if LIBCURL_VERSION_NUM >= 0x071800
    if (!req.dns_servers.empty()) curl_easy_setopt(easy, CURLOPT_DNS_SERVERS, req.dns_servers.c_str());
#endif
#if LIBCURL_VERSION_NUM >= 0x073e00
    if (!req.doh_url.empty()) {
        curl_easy_setopt(easy, CURLOPT_DOH_URL, req.doh_url.c_str());
        if (req.doh_insecure) {
            curl_easy_setopt(easy, CURLOPT_DOH_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(easy, CURLOPT_DOH_SSL_VERIFYHOST, 0L);
        }
    }
#endif
    if (!req.interface_name.empty()) curl_easy_setopt(easy, CURLOPT_INTERFACE, req.interface_name.c_str());
    if (req.local_port > 0) curl_easy_setopt(easy, CURLOPT_LOCALPORT, req.local_port);
    if (req.local_port_range > 0) curl_easy_setopt(easy, CURLOPT_LOCALPORTRANGE, req.local_port_range);
#if LIBCURL_VERSION_NUM >= 0x072800
    if (!req.unix_socket_path.empty()) curl_easy_setopt(easy, CURLOPT_UNIX_SOCKET_PATH, req.unix_socket_path.c_str());
#endif
#if LIBCURL_VERSION_NUM >= 0x073500
    if (!req.abstract_unix_socket_path.empty()) {
        curl_easy_setopt(easy, CURLOPT_ABSTRACT_UNIX_SOCKET, req.abstract_unix_socket_path.c_str());
    }
#endif
#if LIBCURL_VERSION_NUM >= 0x075500
    if (!req.allowed_protocols.empty()) curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, req.allowed_protocols.c_str());
    if (!req.allowed_redir_protocols.empty()) {
        curl_easy_setopt(easy, CURLOPT_REDIR_PROTOCOLS_STR, req.allowed_redir_protocols.c_str());
    }
#endif
    if (!req.proto_default.empty()) curl_easy_setopt(easy, CURLOPT_DEFAULT_PROTOCOL, req.proto_default.c_str());

    if (req.compressed.value_or(false)) {
        curl_easy_setopt(easy, CURLOPT_ACCEPT_ENCODING, "");
    }
    if (!req.range.empty()) {
        curl_easy_setopt(easy, CURLOPT_RANGE, req.range.c_str());
    }
    if (req.resume_from >= 0) {
        curl_easy_setopt(easy, CURLOPT_RESUME_FROM_LARGE, static_cast<curl_off_t>(req.resume_from));
    }

    if (req.connect_timeout_ms > 0) {
        curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(req.connect_timeout_ms));
    }
    if (req.max_time_ms > 0) {
        curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, static_cast<long>(req.max_time_ms));
    }
    if (req.expect100_timeout_ms > 0) {
        curl_easy_setopt(easy, CURLOPT_EXPECT_100_TIMEOUT_MS, static_cast<long>(req.expect100_timeout_ms));
    }
    if (req.max_recv_speed_bps > 0) {
        curl_easy_setopt(easy, CURLOPT_MAX_RECV_SPEED_LARGE, static_cast<curl_off_t>(req.max_recv_speed_bps));
    }
    if (req.max_send_speed_bps > 0) {
        curl_easy_setopt(easy, CURLOPT_MAX_SEND_SPEED_LARGE, static_cast<curl_off_t>(req.max_send_speed_bps));
    }
    if (req.low_speed_limit_bps > 0) {
        curl_easy_setopt(easy, CURLOPT_LOW_SPEED_LIMIT, static_cast<long>(req.low_speed_limit_bps));
        curl_easy_setopt(easy, CURLOPT_LOW_SPEED_TIME,
                         static_cast<long>(req.low_speed_time_sec > 0 ? req.low_speed_time_sec : 30));
    }
    if (req.max_filesize_bytes > 0) {
        curl_easy_setopt(easy, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(req.max_filesize_bytes));
    }
#if LIBCURL_VERSION_NUM >= 0x073b00
    if (req.happy_eyeballs_timeout_ms >= 0) {
        curl_easy_setopt(easy, CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS, static_cast<long>(req.happy_eyeballs_timeout_ms));
    }
#endif
    if (!req.tcp_nodelay) curl_easy_setopt(easy, CURLOPT_TCP_NODELAY, 0L);
#if LIBCURL_VERSION_NUM >= 0x073100
    if (req.tcp_fastopen) curl_easy_setopt(easy, CURLOPT_TCP_FASTOPEN, 1L);
#endif
    if (!req.no_keepalive && (req.keepalive_time_sec > 0 || req.keepalive_cnt > 0)) {
        curl_easy_setopt(easy, CURLOPT_TCP_KEEPALIVE, 1L);
        if (req.keepalive_time_sec > 0) {
            curl_easy_setopt(easy, CURLOPT_TCP_KEEPIDLE, static_cast<long>(req.keepalive_time_sec));
        }
#if LIBCURL_VERSION_NUM >= 0x080900
        if (req.keepalive_cnt > 0) {
            curl_easy_setopt(easy, CURLOPT_TCP_KEEPCNT, static_cast<long>(req.keepalive_cnt));
        }
#endif
    }

    // Time condition (-z) & remote filetime (-R)
    if (req.time_condition == 1) {
        curl_easy_setopt(easy, CURLOPT_TIMECONDITION, CURL_TIMECOND_IFMODSINCE);
        curl_easy_setopt(easy, CURLOPT_TIMEVALUE_LARGE, static_cast<curl_off_t>(req.time_value_epoch));
    } else if (req.time_condition == 2) {
        curl_easy_setopt(easy, CURLOPT_TIMECONDITION, CURL_TIMECOND_IFUNMODSINCE);
        curl_easy_setopt(easy, CURLOPT_TIMEVALUE_LARGE, static_cast<curl_off_t>(req.time_value_epoch));
    }
    if (req.remote_time) curl_easy_setopt(easy, CURLOPT_FILETIME, 1L);

    // FTP / Mail / SSH controls
    if (req.ftp_pasv.has_value() && !*req.ftp_pasv) {
        curl_easy_setopt(easy, CURLOPT_FTPPORT, req.ftp_port.empty() ? "-" : req.ftp_port.c_str());
    } else if (!req.ftp_port.empty()) {
        curl_easy_setopt(easy, CURLOPT_FTPPORT, req.ftp_port.c_str());
    }
    if (req.ftp_create_dirs) curl_easy_setopt(easy, CURLOPT_FTP_CREATE_MISSING_DIRS, CURLFTP_CREATE_DIR_RETRY);
    if (req.ssl_reqd) curl_easy_setopt(easy, CURLOPT_USE_SSL, CURLUSESSL_ALL);
    else if (req.ftp_ssl_control) curl_easy_setopt(easy, CURLOPT_USE_SSL, CURLUSESSL_CONTROL);
    if (req.list_only) curl_easy_setopt(easy, CURLOPT_DIRLISTONLY, 1L);
    if (req.use_ascii) curl_easy_setopt(easy, CURLOPT_TRANSFERTEXT, 1L);
    for (const auto& q : req.quote_commands) {
        ctx->quote_list = curl_slist_append(ctx->quote_list, q.c_str());
    }
    if (ctx->quote_list) curl_easy_setopt(easy, CURLOPT_QUOTE, ctx->quote_list);

    if (!req.mail_from.empty()) curl_easy_setopt(easy, CURLOPT_MAIL_FROM, req.mail_from.c_str());
    for (const auto& r : req.mail_rcpt) {
        ctx->mail_rcpt_list = curl_slist_append(ctx->mail_rcpt_list, r.c_str());
    }
    if (ctx->mail_rcpt_list) curl_easy_setopt(easy, CURLOPT_MAIL_RCPT, ctx->mail_rcpt_list);
    if (!req.mail_auth.empty()) curl_easy_setopt(easy, CURLOPT_MAIL_AUTH, req.mail_auth.c_str());
#if LIBCURL_VERSION_NUM >= 0x080200
    if (req.mail_rcpt_allowfails) curl_easy_setopt(easy, CURLOPT_MAIL_RCPT_ALLOWFAILS, 1L);
#endif
    if (!req.ssh_knownhosts.empty()) curl_easy_setopt(easy, CURLOPT_SSH_KNOWNHOSTS, req.ssh_knownhosts.c_str());
    if (!req.ssh_hostpubsha256.empty()) {
        curl_easy_setopt(easy, CURLOPT_SSH_HOST_PUBLIC_KEY_SHA256, req.ssh_hostpubsha256.c_str());
    }
    if (!req.ssh_pubkey.empty()) curl_easy_setopt(easy, CURLOPT_SSH_PUBLIC_KEYFILE, req.ssh_pubkey.c_str());

    // Callbacks
    curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, write_body_cb);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, ctx);
    curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, header_line_cb);
    curl_easy_setopt(easy, CURLOPT_HEADERDATA, ctx);
    curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(easy, CURLOPT_XFERINFOFUNCTION, xfer_progress_cb);
    curl_easy_setopt(easy, CURLOPT_XFERINFODATA, ctx);

    if (req.verbose || req.trace_enabled) {
        curl_easy_setopt(easy, CURLOPT_VERBOSE, 1L);
        curl_easy_setopt(easy, CURLOPT_DEBUGFUNCTION, debug_trace_cb);
        curl_easy_setopt(easy, CURLOPT_DEBUGDATA, ctx);
    }

    return {};
}

void finalize_easy_info(CURL* easy, CURLcode code, TransferContext* ctx, const Request& req) {
    long os_err = 0;
    curl_easy_getinfo(easy, CURLINFO_OS_ERRNO, &os_err);
    ctx->res.native_error_code = static_cast<long>(code);
    ctx->res.status = map_curl_code(code, os_err, ctx->errbuf.data());
    if (code != CURLE_OK) {
        ctx->res.error_message = ctx->errbuf[0] != '\0' ? ctx->errbuf.data() : curl_easy_strerror(code);
    }

    long http_code = 0;
    curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &http_code);
    ctx->res.http_status = http_code;

    long connect_code = 0;
    curl_easy_getinfo(easy, CURLINFO_HTTP_CONNECTCODE, &connect_code);
    ctx->res.connect_code = connect_code;

    long http_ver = 0;
    curl_easy_getinfo(easy, CURLINFO_HTTP_VERSION, &http_ver);
    ctx->res.http_version_used = format_http_version_used(http_ver);

    char* eff_url = nullptr;
    curl_easy_getinfo(easy, CURLINFO_EFFECTIVE_URL, &eff_url);
    ctx->res.effective_url = eff_url ? security::SecurityValidator::redact_url(eff_url)
                                     : security::SecurityValidator::redact_url(req.url);

    char* redir_url = nullptr;
    curl_easy_getinfo(easy, CURLINFO_REDIRECT_URL, &redir_url);
    if (redir_url) ctx->res.redirect_url = security::SecurityValidator::redact_url(redir_url);

#if LIBCURL_VERSION_NUM >= 0x074800
    char* eff_method = nullptr;
    curl_easy_getinfo(easy, CURLINFO_EFFECTIVE_METHOD, &eff_method);
    if (eff_method) ctx->res.effective_method = eff_method;
#endif
#if LIBCURL_VERSION_NUM >= 0x073400
    char* scheme_ptr = nullptr;
    curl_easy_getinfo(easy, CURLINFO_SCHEME, &scheme_ptr);
    if (scheme_ptr) ctx->res.scheme_used = to_lower_ascii(scheme_ptr);
#endif

    char* primary_ip = nullptr;
    curl_easy_getinfo(easy, CURLINFO_PRIMARY_IP, &primary_ip);
    if (primary_ip) ctx->res.remote_ip = primary_ip;

    long primary_port = 0;
    curl_easy_getinfo(easy, CURLINFO_PRIMARY_PORT, &primary_port);
    ctx->res.remote_port = primary_port;

    char* local_ip = nullptr;
    curl_easy_getinfo(easy, CURLINFO_LOCAL_IP, &local_ip);
    if (local_ip) ctx->res.local_ip = local_ip;

    long local_port = 0;
    curl_easy_getinfo(easy, CURLINFO_LOCAL_PORT, &local_port);
    ctx->res.local_port = local_port;

    long num_connects = 0;
    curl_easy_getinfo(easy, CURLINFO_NUM_CONNECTS, &num_connects);
    ctx->res.num_connects = num_connects;

    long ssl_v = 0;
    curl_easy_getinfo(easy, CURLINFO_SSL_VERIFYRESULT, &ssl_v);
    ctx->res.ssl_verify_result = ssl_v;

    long redirs = 0;
    curl_easy_getinfo(easy, CURLINFO_REDIRECT_COUNT, &redirs);
    ctx->res.redirect_count = redirs;

    curl_off_t t_dns = 0, t_conn = 0, t_tls = 0, t_pre = 0, t_redir = 0, t_ttfb = 0, t_total = 0;
    curl_easy_getinfo(easy, CURLINFO_NAMELOOKUP_TIME_T, &t_dns);
    curl_easy_getinfo(easy, CURLINFO_CONNECT_TIME_T, &t_conn);
    curl_easy_getinfo(easy, CURLINFO_APPCONNECT_TIME_T, &t_tls);
    curl_easy_getinfo(easy, CURLINFO_PRETRANSFER_TIME_T, &t_pre);
    curl_easy_getinfo(easy, CURLINFO_REDIRECT_TIME_T, &t_redir);
    curl_easy_getinfo(easy, CURLINFO_STARTTRANSFER_TIME_T, &t_ttfb);
    curl_easy_getinfo(easy, CURLINFO_TOTAL_TIME_T, &t_total);

    ctx->res.timing.dns_us = static_cast<int64_t>(t_dns);
    ctx->res.timing.connect_us = static_cast<int64_t>(t_conn);
    ctx->res.timing.tls_us = static_cast<int64_t>(t_tls);
    ctx->res.timing.pretransfer_us = static_cast<int64_t>(t_pre);
    ctx->res.timing.redirect_us = static_cast<int64_t>(t_redir);
    ctx->res.timing.ttfb_us = static_cast<int64_t>(t_ttfb);
    ctx->res.timing.total_us = static_cast<int64_t>(t_total);

    curl_off_t dl = 0, ul = 0;
    curl_easy_getinfo(easy, CURLINFO_SIZE_DOWNLOAD_T, &dl);
    curl_easy_getinfo(easy, CURLINFO_SIZE_UPLOAD_T, &ul);
    ctx->res.bytes_downloaded = dl > 0 ? static_cast<uint64_t>(dl) : ctx->res.body.size();
    ctx->res.bytes_uploaded = ul > 0 ? static_cast<uint64_t>(ul) : 0;

    long hdr_sz = 0, req_sz = 0;
    curl_easy_getinfo(easy, CURLINFO_HEADER_SIZE, &hdr_sz);
    curl_easy_getinfo(easy, CURLINFO_REQUEST_SIZE, &req_sz);
    ctx->res.size_header = hdr_sz > 0 ? static_cast<uint64_t>(hdr_sz) : 0;
    ctx->res.size_request = req_sz > 0 ? static_cast<uint64_t>(req_sz) : 0;

#if LIBCURL_VERSION_NUM >= 0x073b00
    curl_off_t ft = -1;
    if (curl_easy_getinfo(easy, CURLINFO_FILETIME_T, &ft) == CURLE_OK) {
        ctx->res.filetime_epoch = static_cast<int64_t>(ft);
    }
#endif

    capture_tls_metadata(easy, ctx->res);

    if (code == CURLE_OK && !req.etag_save_path.empty()) {
        if (auto etag = ctx->res.find_header("ETag")) {
            std::ofstream ofs(req.etag_save_path, std::ios::trunc);
            if (ofs) ofs << *etag << "\n";
        }
    }
}

} // namespace

struct LibcurlBackend::Impl {
    size_t max_host_connections = 6;
    size_t max_total_connections = 64;
    ShareLocks locks;
    CURLSH* share = nullptr;
    std::atomic<bool> shutdown_flag{false};

    Impl(size_t max_host, size_t max_total)
        : max_host_connections(max_host), max_total_connections(max_total) {
        ensure_curl_global_init();
        share = curl_share_init();
        if (share) {
            curl_share_setopt(share, CURLSHOPT_USERDATA, &locks);
            curl_share_setopt(share, CURLSHOPT_LOCKFUNC, curl_share_lock_cb);
            curl_share_setopt(share, CURLSHOPT_UNLOCKFUNC, curl_share_unlock_cb);
            curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
            curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
            curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE);
            curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
        }
    }

    ~Impl() {
        if (share) {
            curl_share_cleanup(share);
            share = nullptr;
        }
    }
};

LibcurlBackend::LibcurlBackend(size_t max_host_connections, size_t max_total_connections)
    : impl_(std::make_unique<Impl>(max_host_connections, max_total_connections)) {}

LibcurlBackend::~LibcurlBackend() {
    shutdown();
}

void LibcurlBackend::shutdown() {
    if (impl_) {
        impl_->shutdown_flag.store(true, std::memory_order_relaxed);
    }
}

RuntimeCapabilities LibcurlBackend::capabilities() const {
    ensure_curl_global_init();
    RuntimeCapabilities caps;
    caps.pax_version = "0.1.0";

    const curl_version_info_data* info = curl_version_info(CURLVERSION_NOW);
    if (!info) return caps;

    caps.curl_version = info->version ? info->version : "";
    caps.ssl_version = info->ssl_version ? info->ssl_version : "";
    caps.http2 = (info->features & CURL_VERSION_HTTP2) != 0;
#ifdef CURL_VERSION_HTTP3
    caps.http3 = (info->features & CURL_VERSION_HTTP3) != 0;
#endif
    caps.ipv6 = (info->features & CURL_VERSION_IPV6) != 0;
    caps.async_dns = (info->features & CURL_VERSION_ASYNCHDNS) != 0;
    caps.libz = (info->features & CURL_VERSION_LIBZ) != 0;
#ifdef CURL_VERSION_BROTLI
    caps.brotli = (info->features & CURL_VERSION_BROTLI) != 0;
#endif
#ifdef CURL_VERSION_ZSTD
    caps.zstd = (info->features & CURL_VERSION_ZSTD) != 0;
#endif
    if (info->protocols) {
        for (const char* const* p = info->protocols; *p != nullptr; ++p) {
            caps.protocols.emplace_back(*p);
        }
    }
    caps.libssh2 = (info->libssh_version != nullptr) || caps.supports_protocol("sftp");
    return caps;
}

Response LibcurlBackend::execute(const Request& req) {
    auto results = execute_batch({req}, 1);
    return results.empty() ? Response{} : std::move(results.front());
}

std::vector<Response> LibcurlBackend::execute_batch(
    const std::vector<Request>& requests,
    size_t max_concurrency
) {
    std::vector<Response> out(requests.size());
    if (requests.empty()) return out;

    CURLM* multi = curl_multi_init();
    if (!multi) {
        for (auto& r : out) {
            r.status = StatusCode::InternalError;
            r.error_message = "Failed to initialize CURLM handle";
        }
        return out;
    }

    curl_multi_setopt(multi, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX);
    curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, static_cast<long>(impl_->max_host_connections));
    curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, static_cast<long>(impl_->max_total_connections));

    const size_t limit = std::max<size_t>(1, max_concurrency);
    std::vector<std::unique_ptr<TransferContext>> contexts(requests.size());
    std::vector<CURL*> active_handles(requests.size(), nullptr);

    size_t next_to_launch = 0;
    size_t in_flight = 0;

    auto launch_one = [&](size_t idx) {
        auto ctx = std::make_unique<TransferContext>();
        ctx->shutdown_flag = &impl_->shutdown_flag;
        CURL* easy = curl_easy_init();
        if (!easy) {
            ctx->res.status = StatusCode::InternalError;
            ctx->res.error_message = "curl_easy_init failed";
            out[idx] = std::move(ctx->res);
            return;
        }
        if (auto prep_err = configure_easy_handle(easy, impl_->share, ctx.get(), requests[idx]); !prep_err.ok()) {
            curl_easy_cleanup(easy);
            ctx->res.status = prep_err.code;
            ctx->res.error_message = prep_err.message;
            out[idx] = std::move(ctx->res);
            return;
        }
        contexts[idx] = std::move(ctx);
        active_handles[idx] = easy;
        curl_multi_add_handle(multi, easy);
        ++in_flight;
    };

    while (next_to_launch < requests.size() && in_flight < limit) {
        launch_one(next_to_launch++);
    }

    int still_running = 0;
    while (in_flight > 0) {
        CURLMcode mc = curl_multi_perform(multi, &still_running);
        if (mc != CURLM_OK) {
            break;
        }

        int msgs_left = 0;
        while (CURLMsg* msg = curl_multi_info_read(multi, &msgs_left)) {
            if (msg->msg == CURLMSG_DONE) {
                CURL* easy = msg->easy_handle;
                void* priv = nullptr;
                curl_easy_getinfo(easy, CURLINFO_PRIVATE, &priv);
                auto* ctx = static_cast<TransferContext*>(priv);
                size_t found_idx = requests.size();
                for (size_t i = 0; i < requests.size(); ++i) {
                    if (active_handles[i] == easy) {
                        found_idx = i;
                        break;
                    }
                }
                if (ctx && found_idx < requests.size()) {
                    finalize_easy_info(easy, msg->data.result, ctx, requests[found_idx]);
                    curl_multi_remove_handle(multi, easy);
                    curl_easy_cleanup(easy); // Also flushes CURLOPT_COOKIEJAR if configured
                    active_handles[found_idx] = nullptr;
                    if (!requests[found_idx].cookies.cookie_jar_path.empty()) {
                        (void)security::SecurityValidator::harden_sensitive_file_permissions(
                            requests[found_idx].cookies.cookie_jar_path);
                    }
                    out[found_idx] = std::move(ctx->res);
                    contexts[found_idx].reset();
                    --in_flight;
                }
            }
        }

        while (next_to_launch < requests.size() && in_flight < limit) {
            launch_one(next_to_launch++);
        }

        if (in_flight > 0 && still_running > 0) {
            curl_multi_poll(multi, nullptr, 0, 50, nullptr);
        }
    }

    for (size_t i = 0; i < requests.size(); ++i) {
        if (active_handles[i]) {
            curl_multi_remove_handle(multi, active_handles[i]);
            curl_easy_cleanup(active_handles[i]);
        }
    }
    curl_multi_cleanup(multi);
    return out;
}

} // namespace pax::transport
