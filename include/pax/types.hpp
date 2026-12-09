#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pax {

enum class StatusCode : int {
    Ok = 0,
    InvalidArgument = 1,
    SecurityViolation = 2,
    DnsFailure = 3,
    ConnectFailure = 4,
    TlsFailure = 5,
    ProxyFailure = 6,
    Timeout = 7,
    ProtocolError = 8,
    Unsupported = 9,
    Cancelled = 10,
    IoError = 11,
    InternalError = 99
};

struct Error {
    StatusCode code = StatusCode::Ok;
    std::string message;
    std::string stage;
    long native_code = 0;

    [[nodiscard]] bool ok() const noexcept { return code == StatusCode::Ok; }
};

template <typename T>
struct Result {
    std::optional<T> value;
    Error error;

    [[nodiscard]] bool ok() const noexcept { return value.has_value() && error.ok(); }
    explicit operator bool() const noexcept { return ok(); }

    static Result<T> success(T val) {
        Result<T> r;
        r.value = std::move(val);
        return r;
    }

    static Result<T> failure(StatusCode code, std::string msg, std::string stage = {}, long native = 0) {
        Result<T> r;
        r.error = Error{code, std::move(msg), std::move(stage), native};
        return r;
    }
};

enum class HttpVersionPreference {
    Auto,
    Http1_0,
    Http1_1,
    Http2,
    Http2Tls,
    Http3,
    Http3Only
};

enum class IpResolveMode {
    Any,
    IPv4,
    IPv6
};

enum class TlsVersion {
    Default,
    Tls1_0,
    Tls1_1,
    Tls1_2,
    Tls1_3
};

enum class ProxyType {
    Auto,
    Http,
    Http1_0,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Socks5Hostname
};

enum class AuthScheme {
    None,
    Basic,
    Digest,
    Bearer,
    Ntlm,
    Negotiate,
    Any
};

struct Header {
    std::string name;
    std::string value;
};

struct FormPart {
    std::string name;
    std::string value;
    std::string file_path;
    std::string content_type;
    std::string filename;
    bool is_file = false;
    bool allow_file_syntax = true; // false for --form-string
};

struct TlsConfig {
    bool verify_peer = true;
    bool verify_host = true;
    bool insecure_explicit = false;
    TlsVersion min_version = TlsVersion::Tls1_2;
    std::optional<TlsVersion> max_version;
    std::string ca_bundle_path;
    std::string ca_path;
    bool ca_native = false;
    std::string client_cert_path;
    std::string cert_type;
    std::string client_key_path;
    std::string key_type;
    std::string client_key_password;
    std::string pinned_pubkey;
    std::string crl_file;
    std::string ciphers;
    std::string tls13_ciphers;
    std::string curves;
    bool verify_status = false;
    bool no_alpn = false;
    bool no_sessionid = false;
    bool false_start = false;
    bool tls_earlydata = false;
    std::string hsts_file;
    std::string alt_svc_file;
    bool enable_session_reuse = true;
};

struct ProxyConfig {
    std::string url;
    ProxyType type = ProxyType::Auto;
    std::string preproxy;
    std::string username;
    std::string password;
    AuthScheme auth_scheme = AuthScheme::None;
    std::string no_proxy;
    bool http_tunnel = false;
    bool suppress_connect_headers = false;
    std::vector<Header> headers;
    std::string ca_bundle_path;
    std::string ca_path;
    bool insecure = false;
    bool proxy_http2 = false;
};

struct AuthConfig {
    AuthScheme scheme = AuthScheme::None;
    std::string username;
    std::string password;
    std::string bearer_token;
    std::string aws_sigv4;
    int netrc_mode = 0; // 0=off, 1=optional, 2=required
    std::string netrc_file;
    std::string delegation;
    std::string service_name;
};

struct CookieConfig {
    std::string inline_or_file;
    std::string cookie_jar_path;
    bool new_session = false;
};

struct RetryConfig {
    int max_retries = -1; // -1 lets Intelligence Engine apply transient-safe auto policy
    int64_t retry_delay_ms = -1;
    int64_t retry_max_time_ms = 0;
    bool retry_all_errors = false;
    bool retry_connrefused = false;
};

struct TimingBreakdown {
    int64_t dns_us = 0;
    int64_t connect_us = 0;
    int64_t tls_us = 0;
    int64_t pretransfer_us = 0;
    int64_t redirect_us = 0;
    int64_t ttfb_us = 0;
    int64_t total_us = 0;
    int64_t transfer_us() const noexcept {
        return total_us > ttfb_us ? (total_us - ttfb_us) : 0;
    }
};

struct ExecutionNode {
    std::string stage;
    std::string status; // "ok", "skipped", "failed"
    int64_t duration_us = 0;
    int attempt = 1;
    std::string detail;
};

struct ExecutionGraphData {
    std::string request_id;
    std::vector<ExecutionNode> nodes;
    [[nodiscard]] std::string to_human_string() const;
    [[nodiscard]] std::string to_json() const;
};

struct DiagnosticFinding {
    std::string category; // DNS, TCP, Proxy, TLS, Protocol, HTTP, Security, Performance
    std::string severity; // info, warning, error
    std::string summary;
    std::string recommendation;
};

struct DiagnosticReport {
    bool success = true;
    std::vector<DiagnosticFinding> findings;
    std::vector<std::string> intelligence_notes;
    std::map<std::string, std::string> security_headers;
    std::vector<std::string> waf_or_challenge_signals;
    [[nodiscard]] std::string to_human_string() const;
    [[nodiscard]] std::string to_json() const;
};

struct Request {
    std::string url;
    std::string method; // Empty -> GET (or HEAD if head_only, or POST if body/form given)
    std::string request_target;
    bool head_only = false;
    bool get_with_data = false;
    std::vector<std::string> url_queries;

    std::vector<Header> headers;
    std::optional<std::string> user_agent;
    std::optional<std::string> referer;
    bool referer_auto = false;

    std::vector<uint8_t> body;
    bool has_explicit_body = false;
    std::vector<FormPart> form_parts;
    std::string upload_file_path;
    bool append_upload = false;

    bool follow_redirects = false;
    bool location_trusted = false;
    int max_redirects = 50;
    unsigned int post_redir_mask = 0; // bit 1: 301, bit 2: 302, bit 4: 303

    TlsConfig tls;
    ProxyConfig proxy;
    AuthConfig auth;
    CookieConfig cookies;
    RetryConfig retry;

    HttpVersionPreference http_version = HttpVersionPreference::Auto;
    bool http2_prior_knowledge = false;
    bool http09_allowed = false;
    bool raw_http = false;
    bool path_as_is = false;
    bool ignore_content_length = false;

    IpResolveMode ip_resolve = IpResolveMode::Any;
    std::vector<std::string> resolve_entries;    // host:port:addr
    std::vector<std::string> connect_to_entries; // host1:port1:host2:port2
    std::string dns_servers;
    std::string doh_url;
    bool doh_insecure = false;
    std::string interface_name;
    long local_port = 0;
    long local_port_range = 0;
    std::string unix_socket_path;
    std::string abstract_unix_socket_path;

    std::string allowed_protocols;
    std::string allowed_redir_protocols;
    std::string proto_default;

    std::optional<bool> compressed; // nullopt -> Intelligence Engine default
    std::string range;
    int64_t resume_from = -1; // -1 disabled, -2 auto ('-C -'), >=0 byte offset

    int64_t connect_timeout_ms = 0;
    int64_t max_time_ms = 0;
    int64_t expect100_timeout_ms = 0;
    int64_t max_recv_speed_bps = 0;
    int64_t max_send_speed_bps = 0;
    int64_t low_speed_limit_bps = 0;
    int64_t low_speed_time_sec = 0;
    int64_t max_filesize_bytes = 0;
    int64_t happy_eyeballs_timeout_ms = -1;

    bool tcp_nodelay = true;
    bool tcp_fastopen = false;
    bool no_keepalive = false;
    int64_t keepalive_time_sec = 0;
    int64_t keepalive_cnt = 0;

    int time_condition = 0; // 0=none, 1=If-Modified-Since, 2=If-Unmodified-Since
    int64_t time_value_epoch = 0;
    bool remote_time = false;
    std::string etag_save_path;
    std::string etag_compare_path;

    // Extended protocol options (FTP/Mail/SSH)
    std::optional<bool> ftp_pasv;
    std::string ftp_port;
    bool ftp_create_dirs = false;
    bool ftp_ssl_control = false;
    bool ssl_reqd = false;
    bool list_only = false;
    bool use_ascii = false;
    std::vector<std::string> quote_commands;
    std::string mail_from;
    std::vector<std::string> mail_rcpt;
    std::string mail_auth;
    bool mail_rcpt_allowfails = false;
    std::string ssh_knownhosts;
    std::string ssh_hostpubsha256;
    std::string ssh_pubkey;

    bool fail_on_http_error = false;
    bool fail_with_body = false;
    bool include_headers_in_output = false;
    bool verbose = false;
    bool trace_enabled = false;
    bool trace_ascii = false;
    bool trace_time = false;
    std::string trace_file;

    std::string output_path;
    std::string output_dir;
    std::string dump_header_path;
    bool create_dirs = false;
    bool remote_name = false;
    bool remote_header_name = false;
    bool no_clobber = false;
    bool skip_existing = false;
    bool remove_on_error = false;
    bool out_null = false;
    bool unbuffered = false;
    bool globoff = false;

    // Optional streaming write callback (used by scheduler / large downloads)
    std::function<size_t(const uint8_t* data, size_t len)> stream_sink;
    std::function<bool()> cancel_check;
};

struct Response {
    StatusCode status = StatusCode::Ok;
    std::string error_message;
    long native_error_code = 0;

    long http_status = 0;
    long connect_code = 0;
    std::string effective_method;
    std::string http_version_used;
    std::string scheme_used;
    std::string effective_url;
    std::string redirect_url;
    std::string remote_ip;
    long remote_port = 0;
    std::string local_ip;
    long local_port = 0;
    long num_connects = 0;
    long redirect_count = 0;
    long ssl_verify_result = 0;
    int64_t filetime_epoch = -1;
    uint64_t size_header = 0;
    uint64_t size_request = 0;
    std::string tls_version_used;
    std::string tls_cipher;

    std::vector<Header> headers;
    std::vector<uint8_t> body;
    uint64_t bytes_downloaded = 0;
    uint64_t bytes_uploaded = 0;

    TimingBreakdown timing;
    ExecutionGraphData graph;
    DiagnosticReport diagnostics;
    std::vector<std::string> trace_lines;
    std::string raw_headers_block;

    [[nodiscard]] bool ok() const noexcept { return status == StatusCode::Ok; }
    [[nodiscard]] std::optional<std::string> find_header(std::string_view name) const;
    [[nodiscard]] std::string body_as_string() const;
    [[nodiscard]] std::string to_json_summary() const;
};

struct RuntimeCapabilities {
    std::string pax_version;
    std::string curl_version;
    std::string ssl_version;
    bool http2 = false;
    bool http3 = false;
    bool ipv6 = false;
    bool async_dns = false;
    bool libz = false;
    bool brotli = false;
    bool zstd = false;
    bool libssh2 = false;
    std::vector<std::string> protocols;

    [[nodiscard]] bool supports_protocol(std::string_view scheme) const;
    [[nodiscard]] std::string to_json() const;
    [[nodiscard]] std::string to_human_string() const;
};

[[nodiscard]] const char* status_code_name(StatusCode code) noexcept;
[[nodiscard]] std::string to_lower_ascii(std::string_view s);
[[nodiscard]] std::string trim_ascii(std::string_view s);
[[nodiscard]] std::string json_escape(std::string_view s);

} // namespace pax
