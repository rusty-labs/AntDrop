#include "core/net_utils.hpp"
#include "core/crypto.hpp"
#include "core/log.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <mutex>

namespace dft {

namespace {

constexpr uint32_t kStunMagicCookie = 0x2112A442;
constexpr uint16_t kStunBindingRequest = 0x0001;
constexpr uint16_t kStunBindingSuccess = 0x0101;
constexpr uint16_t kAttrMappedAddress = 0x0001;
constexpr uint16_t kAttrXorMappedAddress = 0x0020;

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

struct StunServerHost {
    const char* host;
    uint16_t port;
};

constexpr StunServerHost kPublicStunServers[] = {
    {"stun.l.google.com", 19302},
    {"stun1.l.google.com", 19302},
    {"stun.cloudflare.com", 3478},
};

bool resolve_ipv4(const char* host, uint16_t port, sockaddr_in& out_addr) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    char port_str[16];
    std::snprintf(port_str, sizeof(port_str), "%u", port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return false;
    }
    std::memcpy(&out_addr, res->ai_addr, sizeof(sockaddr_in));
    freeaddrinfo(res);
    return true;
}

std::string ip4_to_string(uint32_t host_order_ip) {
    in_addr addr{};
    addr.s_addr = htonl(host_order_ip);
    char buf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return std::string(buf);
}

// Simple HTTP-over-TCP SOAP helper for UPnP IGD AddPortMapping
bool parse_http_url(const std::string& url, std::string& host, uint16_t& port, std::string& path) {
    const std::string prefix = "http://";
    if (url.rfind(prefix, 0) != 0) return false;
    size_t host_start = prefix.size();
    size_t path_pos = url.find('/', host_start);
    std::string hostport = (path_pos == std::string::npos) ? url.substr(host_start) : url.substr(host_start, path_pos - host_start);
    path = (path_pos == std::string::npos) ? "/" : url.substr(path_pos);
    size_t colon = hostport.find(':');
    if (colon == std::string::npos) {
        host = hostport;
        port = 80;
    } else {
        host = hostport.substr(0, colon);
        port = static_cast<uint16_t>(std::atoi(hostport.substr(colon + 1).c_str()));
        if (port == 0) port = 80;
    }
    return !host.empty();
}

std::string http_tcp_exchange(const std::string& host, uint16_t port, const std::string& req, int timeout_ms) {
    sockaddr_in addr{};
    if (!resolve_ipv4(host.c_str(), port, addr)) return {};

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return {};

    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

    if (connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        return {};
    }

    size_t sent = 0;
    while (sent < req.size()) {
        int n = send(s, req.data() + sent, static_cast<int>(req.size() - sent), 0);
        if (n <= 0) {
            closesocket(s);
            return {};
        }
        sent += static_cast<size_t>(n);
    }

    std::string resp;
    char buf[4096];
    for (;;) {
        int n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
        if (resp.size() > 256 * 1024) break;
    }
    closesocket(s);
    return resp;
}

} // namespace

const char* nat_type_str(NatTypeHint t) {
    switch (t) {
        case NatTypeHint::Unknown: return "Unknown";
        case NatTypeHint::OpenOrLan: return "Open / Direct";
        case NatTypeHint::ConeNat: return "Same mapping for tested STUN servers (inbound filtering unknown)";
        case NatTypeHint::SymmetricNat: return "Different mappings for tested STUN servers";
    }
    return "Unknown";
}

bool ensure_winsock() {
    static std::once_flag once;
    static bool ok = false;
    std::call_once(once, []() {
        WSADATA wsa{};
        ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    });
    return ok;
}

uintptr_t create_udp_socket(uint16_t local_port, uint16_t& out_bound_port, int buf_bytes) {
    if (!ensure_winsock()) return static_cast<uintptr_t>(INVALID_SOCKET);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        log_err("socket(AF_INET, SOCK_DGRAM) failed: " + std::to_string(WSAGetLastError()));
        return static_cast<uintptr_t>(INVALID_SOCKET);
    }

    // Large OS buffers for max throughput without packet drops
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf_bytes), sizeof(buf_bytes));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf_bytes), sizeof(buf_bytes));

    // Disable Windows UDP CONNRESET ICMP quirk (10054) on unconnected UDP sockets
    BOOL new_behavior = FALSE;
    DWORD bytes_ret = 0;
    constexpr DWORD kSioUdpConnreset = _WSAIOW(IOC_VENDOR, 12);
    WSAIoctl(s, kSioUdpConnreset, &new_behavior, sizeof(new_behavior), nullptr, 0, &bytes_ret, nullptr, nullptr);

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind_addr.sin_port = htons(local_port);

    if (bind(s, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) != 0) {
        log_err("bind UDP port " + std::to_string(local_port) + " failed: " + std::to_string(WSAGetLastError()));
        closesocket(s);
        return static_cast<uintptr_t>(INVALID_SOCKET);
    }

    sockaddr_in actual{};
    int len = sizeof(actual);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&actual), &len) == 0) {
        out_bound_port = ntohs(actual.sin_port);
    } else {
        out_bound_port = local_port;
    }

    u_long nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);
    return static_cast<uintptr_t>(s);
}

void close_udp_socket(uintptr_t sock) {
    SOCKET s = static_cast<SOCKET>(sock);
    if (s != INVALID_SOCKET) {
        closesocket(s);
    }
}

std::vector<std::string> get_local_ipv4_addresses(bool include_loopback) {
    std::vector<std::string> result;
    ULONG buf_len = 16 * 1024;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                     nullptr, addrs, &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                   nullptr, addrs, &buf_len);
    }
    if (ret == NO_ERROR) {
        for (auto* a = addrs; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp) continue;
            if (!include_loopback && a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
                if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
                    char ip[INET_ADDRSTRLEN]{};
                    inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
                    std::string s(ip);
                    // Skip APIPA 169.254.x.x
                    if (s.rfind("169.254.", 0) == 0) continue;
                    if (std::find(result.begin(), result.end(), s) == result.end()) {
                        result.push_back(s);
                    }
                }
            }
        }
    }
    if (include_loopback && std::find(result.begin(), result.end(), "127.0.0.1") == result.end()) {
        result.push_back("127.0.0.1");
    }
    return result;
}

bool parse_ipv4_endpoint(const std::string& text, Endpoint& out) {
    auto colon = text.rfind(':');
    if (colon == std::string::npos) return false;
    std::string ip = text.substr(0, colon);
    std::string port_s = text.substr(colon + 1);
    in_addr addr{};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) return false;
    long p = std::strtol(port_s.c_str(), nullptr, 10);
    if (p <= 0 || p > 65535) return false;
    out.ip = ip;
    out.port = static_cast<uint16_t>(p);
    return true;
}

std::vector<uint8_t> build_stun_binding_request(const uint8_t tx_id[12]) {
    std::vector<uint8_t> pkt(20, 0);
    write_be16(&pkt[0], kStunBindingRequest);
    write_be16(&pkt[2], 0); // message length = 0
    write_be32(&pkt[4], kStunMagicCookie);
    std::memcpy(&pkt[8], tx_id, 12);
    return pkt;
}

bool parse_stun_binding_response(const uint8_t* data, size_t len,
                                 const uint8_t expected_tx_id[12],
                                 Endpoint& out_mapped) {
    if (!data || len < 20) return false;
    uint16_t msg_type = read_be16(data);
    uint16_t msg_len = read_be16(data + 2);
    uint32_t cookie = read_be32(data + 4);
    if (msg_type != kStunBindingSuccess || cookie != kStunMagicCookie) return false;
    if (expected_tx_id && std::memcmp(data + 8, expected_tx_id, 12) != 0) return false;
    if (20 + msg_len > len) return false;

    bool found_xor = false;
    Endpoint xor_ep{};
    bool found_plain = false;
    Endpoint plain_ep{};

    size_t pos = 20;
    size_t end = 20 + msg_len;
    while (pos + 4 <= end) {
        uint16_t attr_type = read_be16(data + pos);
        uint16_t attr_len = read_be16(data + pos + 2);
        pos += 4;
        if (pos + attr_len > end) break;

        if (attr_type == kAttrXorMappedAddress && attr_len >= 8) {
            uint8_t family = data[pos + 1];
            if (family == 0x01) { // IPv4
                uint16_t xport = read_be16(data + pos + 2);
                uint32_t xip = read_be32(data + pos + 4);
                xor_ep.port = xport ^ static_cast<uint16_t>(kStunMagicCookie >> 16);
                xor_ep.ip = ip4_to_string(xip ^ kStunMagicCookie);
                found_xor = true;
            }
        } else if (attr_type == kAttrMappedAddress && attr_len >= 8) {
            uint8_t family = data[pos + 1];
            if (family == 0x01) {
                plain_ep.port = read_be16(data + pos + 2);
                plain_ep.ip = ip4_to_string(read_be32(data + pos + 4));
                found_plain = true;
            }
        }

        // Attributes are padded to 4-byte boundary
        size_t padded = (attr_len + 3u) & ~3u;
        pos += padded;
    }

    if (found_xor) {
        out_mapped = xor_ep;
        return true;
    }
    if (found_plain) {
        out_mapped = plain_ep;
        return true;
    }
    return false;
}

StunResult discover_stun_mapped_endpoint(uintptr_t udp_sock, int timeout_ms) {
    StunResult res;
    SOCKET s = static_cast<SOCKET>(udp_sock);
    if (s == INVALID_SOCKET) return res;

    struct Pending {
        sockaddr_in addr{};
        uint8_t tx_id[12]{};
        bool answered = false;
        Endpoint mapped{};
        std::string server_name;
    };

    std::vector<Pending> probes;
    for (const auto& srv : kPublicStunServers) {
        Pending p;
        if (resolve_ipv4(srv.host, srv.port, p.addr)) {
            random_bytes(p.tx_id, 12);
            p.server_name = srv.host;
            auto req = build_stun_binding_request(p.tx_id);
            sendto(s, reinterpret_cast<const char*>(req.data()), static_cast<int>(req.size()), 0,
                   reinterpret_cast<const sockaddr*>(&p.addr), sizeof(p.addr));
            probes.push_back(std::move(p));
        }
    }

    if (probes.empty()) {
        log_warn("STUN: Could not resolve any public STUN servers (offline?)");
        return res;
    }

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    auto next_retry = std::chrono::steady_clock::now() + std::chrono::milliseconds(450);

    uint8_t rx[2048];
    while (std::chrono::steady_clock::now() < deadline) {
        bool all_done = std::all_of(probes.begin(), probes.end(), [](const Pending& p) { return p.answered; });
        if (all_done) break;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        timeval tv{};
        tv.tv_usec = 50000; // 50 ms
        int sel = select(0, &rfds, nullptr, nullptr, &tv);
        if (sel > 0) {
            sockaddr_in from{};
            int from_len = sizeof(from);
            int n = recvfrom(s, reinterpret_cast<char*>(rx), sizeof(rx), 0,
                             reinterpret_cast<sockaddr*>(&from), &from_len);
            if (n >= 20) {
                for (auto& p : probes) {
                    if (!p.answered) {
                        Endpoint ep;
                        if (parse_stun_binding_response(rx, static_cast<size_t>(n), p.tx_id, ep)) {
                            p.answered = true;
                            p.mapped = ep;
                            res.all_mapped.push_back(ep);
                            log_nat("STUN (" + p.server_name + ") -> " + ep.to_string());
                            break;
                        }
                    }
                }
            }
        }

        if (std::chrono::steady_clock::now() >= next_retry) {
            for (const auto& p : probes) {
                if (!p.answered) {
                    auto req = build_stun_binding_request(p.tx_id);
                    sendto(s, reinterpret_cast<const char*>(req.data()), static_cast<int>(req.size()), 0,
                           reinterpret_cast<const sockaddr*>(&p.addr), sizeof(p.addr));
                }
            }
            next_retry = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
        }
    }

    if (!res.all_mapped.empty()) {
        res.success = true;
        res.mapped = res.all_mapped[0];
        if (res.all_mapped.size() >= 2) {
            bool all_same = std::all_of(res.all_mapped.begin(), res.all_mapped.end(),
                                        [&](const Endpoint& e) { return e == res.all_mapped[0]; });
            res.nat_hint = all_same ? NatTypeHint::ConeNat : NatTypeHint::SymmetricNat;
        }
    } else {
        log_warn("STUN discovery timed out (no internet or UDP blocked)");
    }
    return res;
}

bool send_stun_keepalive(uintptr_t udp_sock) {
    SOCKET s = static_cast<SOCKET>(udp_sock);
    if (s == INVALID_SOCKET) return false;
    sockaddr_in addr{};
    if (!resolve_ipv4(kPublicStunServers[0].host, kPublicStunServers[0].port, addr)) return false;
    uint8_t tx[12]{};
    random_bytes(tx, 12);
    auto req = build_stun_binding_request(tx);
    int sent = sendto(s, reinterpret_cast<const char*>(req.data()), static_cast<int>(req.size()), 0,
                      reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    return sent == static_cast<int>(req.size());
}

bool try_upnp_map_udp_port(uint16_t local_port, Endpoint& out_external_endpoint, int timeout_ms) {
    if (!ensure_winsock()) return false;

    auto local_ips = get_local_ipv4_addresses(false);
    if (local_ips.empty()) return false;
    std::string my_ip = local_ips[0];

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;

    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

    sockaddr_in mcast{};
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(1900);
    inet_pton(AF_INET, "239.255.255.250", &mcast.sin_addr);

    const char* search_targets[] = {
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1"
    };

    std::string location;
    for (const char* st : search_targets) {
        std::string req =
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 1\r\n"
            "ST: " + std::string(st) + "\r\n\r\n";

        sendto(s, req.data(), static_cast<int>(req.size()), 0,
               reinterpret_cast<const sockaddr*>(&mcast), sizeof(mcast));

        char buf[2048];
        sockaddr_in from{};
        int flen = sizeof(from);
        int n = recvfrom(s, buf, sizeof(buf) - 1, 0, reinterpret_cast<sockaddr*>(&from), &flen);
        if (n > 0) {
            buf[n] = '\0';
            std::string resp(buf);
            // Case-insensitive search for LOCATION:
            std::string lower = resp;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            auto pos = lower.find("location:");
            if (pos != std::string::npos) {
                pos += 9;
                while (pos < resp.size() && (resp[pos] == ' ' || resp[pos] == '\t')) ++pos;
                auto eol = resp.find_first_of("\r\n", pos);
                location = resp.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
                break;
            }
        }
    }
    closesocket(s);

    if (location.empty()) return false;

    std::string host, path;
    uint16_t port = 80;
    if (!parse_http_url(location, host, port, path)) return false;

    std::string desc_req = "GET " + path + " HTTP/1.1\r\nHost: " + host + ":" + std::to_string(port) + "\r\nConnection: close\r\n\r\n";
    std::string desc = http_tcp_exchange(host, port, desc_req, timeout_ms);
    if (desc.empty()) return false;

    // Look for WANIPConnection or WANPPPConnection serviceType + controlURL
    std::string service_type = "urn:schemas-upnp-org:service:WANIPConnection:1";
    auto svc_pos = desc.find(service_type);
    if (svc_pos == std::string::npos) {
        service_type = "urn:schemas-upnp-org:service:WANPPPConnection:1";
        svc_pos = desc.find(service_type);
    }
    if (svc_pos == std::string::npos) return false;

    auto ctrl_start = desc.find("<controlURL>", svc_pos);
    auto ctrl_end = desc.find("</controlURL>", svc_pos);
    if (ctrl_start == std::string::npos || ctrl_end == std::string::npos || ctrl_end <= ctrl_start) return false;
    ctrl_start += 12;
    std::string ctrl_url = desc.substr(ctrl_start, ctrl_end - ctrl_start);
    if (!ctrl_url.empty() && ctrl_url[0] != '/') ctrl_url = "/" + ctrl_url;

    // AddPortMapping SOAP request
    std::string soap_body =
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:AddPortMapping xmlns:u=\"" + service_type + "\">"
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>" + std::to_string(local_port) + "</NewExternalPort>"
        "<NewProtocol>UDP</NewProtocol>"
        "<NewInternalPort>" + std::to_string(local_port) + "</NewInternalPort>"
        "<NewInternalClient>" + my_ip + "</NewInternalClient>"
        "<NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>AntDrop</NewPortMappingDescription>"
        "<NewLeaseDuration>3600</NewLeaseDuration>"
        "</u:AddPortMapping></s:Body></s:Envelope>";

    std::string soap_req =
        "POST " + ctrl_url + " HTTP/1.1\r\n"
        "Host: " + host + ":" + std::to_string(port) + "\r\n"
        "Content-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPAction: \"" + service_type + "#AddPortMapping\"\r\n"
        "Content-Length: " + std::to_string(soap_body.size()) + "\r\n"
        "Connection: close\r\n\r\n" + soap_body;

    std::string soap_resp = http_tcp_exchange(host, port, soap_req, timeout_ms);
    if (soap_resp.find("200 OK") == std::string::npos) return false;

    // Also query GetExternalIPAddress
    std::string ext_body =
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:GetExternalIPAddress xmlns:u=\"" + service_type + "\"></u:GetExternalIPAddress></s:Body></s:Envelope>";
    std::string ext_req =
        "POST " + ctrl_url + " HTTP/1.1\r\n"
        "Host: " + host + ":" + std::to_string(port) + "\r\n"
        "Content-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPAction: \"" + service_type + "#GetExternalIPAddress\"\r\n"
        "Content-Length: " + std::to_string(ext_body.size()) + "\r\n"
        "Connection: close\r\n\r\n" + ext_body;

    std::string ext_resp = http_tcp_exchange(host, port, ext_req, timeout_ms);
    auto ip_s = ext_resp.find("<NewExternalIPAddress>");
    auto ip_e = ext_resp.find("</NewExternalIPAddress>");
    if (ip_s != std::string::npos && ip_e != std::string::npos && ip_e > ip_s) {
        ip_s += 22;
        out_external_endpoint.ip = ext_resp.substr(ip_s, ip_e - ip_s);
        out_external_endpoint.port = local_port;
    } else {
        out_external_endpoint.ip.clear();
        out_external_endpoint.port = local_port;
    }
    log_nat("UPnP IGD mapped UDP port " + std::to_string(local_port) +
            (out_external_endpoint.ip.empty() ? "" : (" -> " + out_external_endpoint.to_string())));
    return true;
}

} // namespace dft
