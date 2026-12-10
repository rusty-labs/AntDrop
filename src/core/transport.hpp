#pragma once

#include "core/crypto.hpp"
#include "core/net_utils.hpp"
#include "core/token.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace dft {

constexpr size_t kMaxDataChunkPayload = 1320;
constexpr size_t kMaxDataInFlightPkts = 16384;

enum class TransportState {
    Disconnected,
    Gathering,
    WaitingForPeer, // Code generated, listening on bound UDP socket
    Punching,       // Sending UDP hole-punch packets to Remote Client
    Connected,
    Closed
};

struct TransportStats {
    TransportState state = TransportState::Disconnected;
    Endpoint local_bound;
    Endpoint stun_public;
    NatTypeHint nat_hint = NatTypeHint::Unknown;
    bool upnp_mapped = false;
    Endpoint peer_endpoint;
    std::string safety_code;
    double rtt_ms = 0.0;
    uint32_t cwnd_pkts = 0;
    uint64_t bytes_sent = 0;
    uint64_t bytes_recv = 0;
    uint64_t packets_retransmitted = 0;
};

struct DataChunkView {
    uint32_t transfer_id = 0;
    uint64_t offset = 0;
    const uint8_t* data = nullptr;
    uint16_t len = 0;
};

class Transport {
public:
    using OnConnectedCb = std::function<void(const std::string& safety_code, const Endpoint& peer)>;
    using OnDisconnectedCb = std::function<void(const std::string& reason)>;
    using OnControlMsgCb = std::function<void(const std::vector<uint8_t>& msg)>;
    using OnDataChunkCb = std::function<void(const DataChunkView& chunk)>;
    using OnStateChangedCb = std::function<void(TransportState state)>;

    Transport();
    ~Transport();

    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;

    void set_callbacks(OnConnectedCb on_conn,
                       OnDisconnectedCb on_disc,
                       OnControlMsgCb on_ctrl,
                       OnDataChunkCb on_data,
                       OnStateChangedCb on_state = nullptr);

    // Generates our local Connection Code (binds UDP socket, runs STUN/UPnP)
    // and starts listening for an incoming Remote Client connection.
    bool generate_code(uint16_t preferred_port,
                       bool enable_upnp,
                       bool skip_external_discovery,
                       std::string& out_my_code);

    // Connects to a Remote Client using their Connection Code.
    // Reuses our already-bound socket/code if generate_code() was already called
    // (enabling simultaneous mutual NAT hole punching), or creates one automatically
    // for 1-step direct connection.
    bool connect_with_code(const std::string& remote_code,
                           bool enable_upnp,
                           bool skip_external_discovery,
                           std::string& out_my_code);

    void stop();

    // True when this side's public key is lexicographically smaller (deterministic tie-breaker).
    bool is_canonical_initiator() const;

    bool send_control(const std::vector<uint8_t>& msg);
    bool send_data_chunk(uint32_t transfer_id, uint64_t offset, const uint8_t* data, uint16_t len);
    size_t available_send_window() const;
    void set_local_rwnd_packets(uint32_t pkts);
    void cancel_pending_data(uint32_t transfer_id);

    TransportStats stats() const;
    bool is_connected() const { return state_.load() == TransportState::Connected; }

    void set_test_drop_rate(double rate) { test_drop_rate_.store(rate); }

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::atomic<TransportState> state_{TransportState::Disconnected};
    std::atomic<double> test_drop_rate_{0.0};
};

} // namespace dft
