#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace dft {

struct Endpoint {
    std::string ip;
    uint16_t port = 0;

    bool operator==(const Endpoint& o) const {
        return ip == o.ip && port == o.port;
    }
    std::string to_string() const {
        return ip + ":" + std::to_string(port);
    }
};

enum class NatTypeHint {
    Unknown,
    OpenOrLan,
    ConeNat,       // Same mapping observed for multiple STUN servers; filtering is unknown
    SymmetricNat   // Different mappings observed for STUN servers
};

const char* nat_type_str(NatTypeHint t);

struct StunResult {
    bool success = false;
    Endpoint mapped;
    NatTypeHint nat_hint = NatTypeHint::Unknown;
    std::vector<Endpoint> all_mapped;
};

// Ensures WSAStartup is initialized for the process.
bool ensure_winsock();

// Creates a non-blocking IPv4 UDP socket bound to 0.0.0.0:port (0 = ephemeral)
// with large send/recv buffers for maximum throughput.
// Returns INVALID_SOCKET (~0ULL) on error.
uintptr_t create_udp_socket(uint16_t local_port, uint16_t& out_bound_port, int buf_bytes = 8 * 1024 * 1024);
void close_udp_socket(uintptr_t sock);

// Enumerates local IPv4 interface addresses (excluding loopback unless include_loopback).
std::vector<std::string> get_local_ipv4_addresses(bool include_loopback = false);

// Parses "ip:port" IPv4 string.
bool parse_ipv4_endpoint(const std::string& text, Endpoint& out);

// RFC 5389 STUN Binding Request helpers (also unit-testable directly).
std::vector<uint8_t> build_stun_binding_request(const uint8_t tx_id[12]);
bool parse_stun_binding_response(const uint8_t* data, size_t len,
                                 const uint8_t expected_tx_id[12],
                                 Endpoint& out_mapped);

// Runs STUN discovery on an existing bound UDP socket against multiple public STUN servers.
// IMPORTANT: Uses the exact same socket so the NAT mapping matches the transport socket.
StunResult discover_stun_mapped_endpoint(uintptr_t udp_sock, int timeout_ms = 1800);

// Sends a single STUN binding request to keep the NAT pinhole alive.
bool send_stun_keepalive(uintptr_t udp_sock);

// Optional best-effort UPnP IGD UDP port mapping for local_port -> external_port.
// Returns true if router accepted AddPortMapping.
bool try_upnp_map_udp_port(uint16_t local_port, Endpoint& out_external_endpoint, int timeout_ms = 1200);

} // namespace dft
