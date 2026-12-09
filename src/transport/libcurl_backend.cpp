#include "pax/transport.hpp"
#include "pax/security.hpp"

#include <curl/curl.h>

#ifdef PAX_HAS_OPENSSL
#include <openssl/ssl.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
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
            return StatusCode::ProtocolError;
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
    struct curl_slist* resolve_list = nullptr;
    struct curl_slist* connect_to_list = nullptr;
    curl_mime* mime = nullptr;
    FILE* upload_fp = nullptr;
    std::string effective_url_built;
    const std::atomic<bool>* shutdown_flag = nullptr;

    ~TransferContext() {
        if (header_list) curl_slist_free_all(header_list);
        if (resolve_list) curl_slist_free_all(resolve_list);
        if (connect_to_list) curl_slist_free_all(connect_to_list);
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

int debug_trace_cb(CURL*, curl_infotype type, char* data, size_t size, void* userptr) {
    auto* ctx = static_cast<TransferContext*>(userptr);
    if (!ctx || !data || size == 0) return 0;
    if (type == CURLINFO_TEXT || type == CURLINFO_HEADER_IN || type == CURLINFO_HEADER_OUT) {
        const char* prefix = (type == CURLINFO_HEADER_OUT) ? "> "
                           : (type == CURLINFO_HEADER_IN) ? "< " : "* ";
        std::string_view block(data, size);
        size_t pos = 0;
        while (pos < block.size()) {
            const auto nl = block.find('\n', pos);
            const size_t end = (nl == std::string_view::npos) ? block.size() : nl;
            std::string line(block.substr(pos, end - pos));
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (!line.empty()) {
                ctx->res.trace_lines.push_back(
                    security::SecurityValidator::redact_trace_line(std::string(prefix) + line));
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
    }
    return 0;
}

long map_http_version_opt(HttpVersionPreference pref) {
    switch (pref) {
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
    curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, ctx->errbuf.data());
    curl_easy_setopt(easy, CURLOPT_PRIVATE, ctx);

    // Handle -G (--get) appending query payload onto URL
    ctx->effective_url_built = req.url;
    if (req.get_with_data && !req.body.empty()) {
        std::string query(reinterpret_cast<const char*>(req.body.data()), req.body.size());
        ctx->effective_url_built += (ctx->effective_url_built.find('?') == std::string::npos) ? '?' : '&';
        ctx->effective_url_built += query;
    }
    curl_easy_setopt(easy, CURLOPT_URL, ctx->effective_url_built.c_str());

    // Method selection
    if (req.head_only || to_lower_ascii(req.method) == "head") {
        curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
    } else if (req.get_with_data) {
        curl_easy_setopt(easy, CURLOPT_HTTPGET, 1L);
    } else if (!req.method.empty()) {
        curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST, req.method.c_str());
    }

    // Headers
    for (const auto& h : req.headers) {
        std::string formatted = h.name;
        if (h.value.empty()) {
            formatted += ":"; // Suppresses curl default header when value is empty
        } else {
            formatted += ": " + h.value;
        }
        ctx->header_list = curl_slist_append(ctx->header_list, formatted.c_str());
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
            if (part.is_file) {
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

    // TLS
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, req.tls.verify_peer ? 1L : 0L);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, req.tls.verify_host ? 2L : 0L);
    long ssl_ver = CURL_SSLVERSION_TLSv1_2;
    if (req.tls.min_version == TlsVersion::Tls1_3) ssl_ver = CURL_SSLVERSION_TLSv1_3;
    if (req.tls.max_version.has_value()) {
        if (*req.tls.max_version == TlsVersion::Tls1_2) ssl_ver |= CURL_SSLVERSION_MAX_TLSv1_2;
        else if (*req.tls.max_version == TlsVersion::Tls1_3) ssl_ver |= CURL_SSLVERSION_MAX_TLSv1_3;
    }
    curl_easy_setopt(easy, CURLOPT_SSLVERSION, ssl_ver);
    curl_easy_setopt(easy, CURLOPT_SSL_SESSIONID_CACHE, req.tls.enable_session_reuse ? 1L : 0L);

    if (!req.tls.ca_bundle_path.empty()) {
        curl_easy_setopt(easy, CURLOPT_CAINFO, req.tls.ca_bundle_path.c_str());
    } else {
#if defined(_WIN32) && defined(CURLSSLOPT_NATIVE_CA)
        curl_easy_setopt(easy, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
#endif
    }
    if (!req.tls.ca_path.empty()) {
        curl_easy_setopt(easy, CURLOPT_CAPATH, req.tls.ca_path.c_str());
    }
    if (!req.tls.client_cert_path.empty()) {
        curl_easy_setopt(easy, CURLOPT_SSLCERT, req.tls.client_cert_path.c_str());
    }
    if (!req.tls.client_key_path.empty()) {
        curl_easy_setopt(easy, CURLOPT_SSLKEY, req.tls.client_key_path.c_str());
    }
    if (!req.tls.client_key_password.empty()) {
        curl_easy_setopt(easy, CURLOPT_KEYPASSWD, req.tls.client_key_password.c_str());
    }

    // Auth
    if (!req.auth.username.empty() || !req.auth.password.empty()) {
        curl_easy_setopt(easy, CURLOPT_USERNAME, req.auth.username.c_str());
        curl_easy_setopt(easy, CURLOPT_PASSWORD, req.auth.password.c_str());
    }
    switch (req.auth.scheme) {
        case AuthScheme::Basic: curl_easy_setopt(easy, CURLOPT_HTTPAUTH, CURLAUTH_BASIC); break;
        case AuthScheme::Digest: curl_easy_setopt(easy, CURLOPT_HTTPAUTH, CURLAUTH_DIGEST); break;
        case AuthScheme::Ntlm: curl_easy_setopt(easy, CURLOPT_HTTPAUTH, CURLAUTH_NTLM); break;
        case AuthScheme::Negotiate: curl_easy_setopt(easy, CURLOPT_HTTPAUTH, CURLAUTH_NEGOTIATE); break;
        case AuthScheme::Bearer:
            curl_easy_setopt(easy, CURLOPT_HTTPAUTH, CURLAUTH_BEARER);
            if (!req.auth.bearer_token.empty()) {
                curl_easy_setopt(easy, CURLOPT_XOAUTH2_BEARER, req.auth.bearer_token.c_str());
            }
            break;
        case AuthScheme::Any: curl_easy_setopt(easy, CURLOPT_HTTPAUTH, CURLAUTH_ANY); break;
        case AuthScheme::None: break;
    }

    // Proxy
    if (!req.proxy.url.empty()) {
        curl_easy_setopt(easy, CURLOPT_PROXY, req.proxy.url.c_str());
    }
    if (!req.proxy.username.empty() || !req.proxy.password.empty()) {
        curl_easy_setopt(easy, CURLOPT_PROXYUSERNAME, req.proxy.username.c_str());
        curl_easy_setopt(easy, CURLOPT_PROXYPASSWORD, req.proxy.password.c_str());
    }
    if (!req.proxy.no_proxy.empty()) {
        curl_easy_setopt(easy, CURLOPT_NOPROXY, req.proxy.no_proxy.c_str());
    }
    if (req.proxy.http_tunnel) {
        curl_easy_setopt(easy, CURLOPT_HTTPPROXYTUNNEL, 1L);
    }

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

    // HTTP version & DNS & Compression & Range & Timeouts
    curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, map_http_version_opt(req.http_version));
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
    if (req.max_recv_speed_bps > 0) {
        curl_easy_setopt(easy, CURLOPT_MAX_RECV_SPEED_LARGE, static_cast<curl_off_t>(req.max_recv_speed_bps));
    }
    if (req.max_send_speed_bps > 0) {
        curl_easy_setopt(easy, CURLOPT_MAX_SEND_SPEED_LARGE, static_cast<curl_off_t>(req.max_send_speed_bps));
    }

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

    long http_ver = 0;
    curl_easy_getinfo(easy, CURLINFO_HTTP_VERSION, &http_ver);
    ctx->res.http_version_used = format_http_version_used(http_ver);

    char* eff_url = nullptr;
    curl_easy_getinfo(easy, CURLINFO_EFFECTIVE_URL, &eff_url);
    ctx->res.effective_url = eff_url ? security::SecurityValidator::redact_url(eff_url)
                                     : security::SecurityValidator::redact_url(req.url);

    char* primary_ip = nullptr;
    curl_easy_getinfo(easy, CURLINFO_PRIMARY_IP, &primary_ip);
    if (primary_ip) ctx->res.remote_ip = primary_ip;

    long primary_port = 0;
    curl_easy_getinfo(easy, CURLINFO_PRIMARY_PORT, &primary_port);
    ctx->res.remote_port = primary_port;

    long redirs = 0;
    curl_easy_getinfo(easy, CURLINFO_REDIRECT_COUNT, &redirs);
    ctx->res.redirect_count = redirs;

    curl_off_t t_dns = 0, t_conn = 0, t_tls = 0, t_pre = 0, t_ttfb = 0, t_total = 0;
    curl_easy_getinfo(easy, CURLINFO_NAMELOOKUP_TIME_T, &t_dns);
    curl_easy_getinfo(easy, CURLINFO_CONNECT_TIME_T, &t_conn);
    curl_easy_getinfo(easy, CURLINFO_APPCONNECT_TIME_T, &t_tls);
    curl_easy_getinfo(easy, CURLINFO_PRETRANSFER_TIME_T, &t_pre);
    curl_easy_getinfo(easy, CURLINFO_STARTTRANSFER_TIME_T, &t_ttfb);
    curl_easy_getinfo(easy, CURLINFO_TOTAL_TIME_T, &t_total);

    ctx->res.timing.dns_us = static_cast<int64_t>(t_dns);
    ctx->res.timing.connect_us = static_cast<int64_t>(t_conn);
    ctx->res.timing.tls_us = static_cast<int64_t>(t_tls);
    ctx->res.timing.pretransfer_us = static_cast<int64_t>(t_pre);
    ctx->res.timing.ttfb_us = static_cast<int64_t>(t_ttfb);
    ctx->res.timing.total_us = static_cast<int64_t>(t_total);

    curl_off_t dl = 0, ul = 0;
    curl_easy_getinfo(easy, CURLINFO_SIZE_DOWNLOAD_T, &dl);
    curl_easy_getinfo(easy, CURLINFO_SIZE_UPLOAD_T, &ul);
    ctx->res.bytes_downloaded = dl > 0 ? static_cast<uint64_t>(dl) : ctx->res.body.size();
    ctx->res.bytes_uploaded = ul > 0 ? static_cast<uint64_t>(ul) : 0;

    capture_tls_metadata(easy, ctx->res);

    if (!req.cookies.cookie_jar_path.empty()) {
        // Flush cookie jar cleanly by triggering handle cleanup/write after loop, permissions hardened by caller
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
