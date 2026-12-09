#include "pax/protocols.hpp"

namespace pax::protocols {

namespace {

struct ProtoSpec {
    const char* scheme;
    const char* family;
    bool encrypted;
    const char* notes;
};

constexpr ProtoSpec kKnownProtocols[] = {
    {"http",  "web",       false, "HTTP/1.0 and HTTP/1.1 via LibcurlBackend + Intelligence Engine"},
    {"https", "web",       true,  "HTTPS (TLS 1.2+/1.3, HTTP/2 ALPN, HTTP/3 when enabled)"},
    {"ws",    "web",       false, "WebSocket (RFC 6455) capability discovered dynamically from transport"},
    {"wss",   "web",       true,  "Secure WebSocket (RFC 6455 over TLS)"},
    {"ftp",   "file",      false, "File Transfer Protocol via libcurl adapter"},
    {"ftps",  "file",      true,  "FTP over explicit/implicit TLS"},
    {"sftp",  "file",      true,  "SSH File Transfer Protocol (requires libssh2 in transport)"},
    {"scp",   "file",      true,  "Secure Copy over SSH (requires libssh2 in transport)"},
    {"smtp",  "mail",      false, "Simple Mail Transfer Protocol"},
    {"smtps", "mail",      true,  "SMTP over TLS"},
    {"imap",  "mail",      false, "Internet Message Access Protocol"},
    {"imaps", "mail",      true,  "IMAP over TLS"},
    {"pop3",  "mail",      false, "Post Office Protocol v3"},
    {"pop3s", "mail",      true,  "POP3 over TLS"},
    {"ldap",  "directory", false, "Lightweight Directory Access Protocol"},
    {"ldaps", "directory", true,  "LDAP over TLS"},
    {"mqtt",  "messaging", false, "MQTT pub/sub protocol"},
    {"mqtts", "messaging", true,  "MQTT over TLS"},
    {"file",  "file",      false, "Local file URI"}
};

} // namespace

std::vector<ProtocolInfo> ProtocolAdapterRegistry::inspect(const RuntimeCapabilities& caps) {
    std::vector<ProtocolInfo> out;
    out.reserve(sizeof(kKnownProtocols) / sizeof(kKnownProtocols[0]));
    for (const auto& spec : kKnownProtocols) {
        out.push_back(ProtocolInfo{
            spec.scheme,
            spec.family,
            spec.encrypted,
            caps.supports_protocol(spec.scheme),
            spec.notes
        });
    }
    return out;
}

ProtocolInfo ProtocolAdapterRegistry::classify(std::string_view scheme, const RuntimeCapabilities& caps) {
    const std::string lower = to_lower_ascii(scheme);
    for (const auto& spec : kKnownProtocols) {
        if (lower == spec.scheme) {
            return ProtocolInfo{
                spec.scheme,
                spec.family,
                spec.encrypted,
                caps.supports_protocol(spec.scheme),
                spec.notes
            };
        }
    }
    return ProtocolInfo{
        lower,
        "unknown",
        false,
        caps.supports_protocol(lower),
        "Unclassified scheme"
    };
}

} // namespace pax::protocols
