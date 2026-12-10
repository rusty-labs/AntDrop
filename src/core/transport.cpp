#include "core/transport.hpp"
#include "core/log.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <random>

namespace dft {

namespace {

constexpr uint32_t kWireMagic = 0x44465431; // "DFT1"
constexpr uint8_t kOuterHandshakeInit = 0x01;
constexpr uint8_t kOuterEncrypted = 0x02;
constexpr size_t kOuterHeaderBytes = 13; // magic(4) + type(1) + pkt_seq(8)

constexpr uint8_t kInnerHandshakeAck = 0x02;
constexpr uint8_t kInnerKeepalive = 0x10;
constexpr uint8_t kInnerAckSack = 0x11;
constexpr uint8_t kInnerCtrlData = 0x20;
constexpr uint8_t kInnerDataChunk = 0x30;

uint64_t now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

void write_u16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

void write_u32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
}

void write_u64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
}

uint16_t read_u16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t read_u32(const uint8_t* p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (i * 8);
    return v;
}

uint64_t read_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (i * 8);
    return v;
}

bool to_sockaddr(const Endpoint& ep, sockaddr_in& out) {
    std::memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    out.sin_port = htons(ep.port);
    return inet_pton(AF_INET, ep.ip.c_str(), &out.sin_addr) == 1;
}

Endpoint from_sockaddr(const sockaddr_in& addr) {
    char buf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &addr.sin_addr, buf, sizeof(buf));
    return Endpoint{buf, ntohs(addr.sin_port)};
}

} // namespace

struct Transport::Impl {
    Transport* owner = nullptr;

    OnConnectedCb on_conn;
    OnDisconnectedCb on_disc;
    OnControlMsgCb on_ctrl;
    OnDataChunkCb on_data;
    OnStateChangedCb on_state;

    uintptr_t sock = static_cast<uintptr_t>(INVALID_SOCKET);
    bool is_host = false; // canonical initiator: my_pub < peer_pub
    EcdhKeyPair ecdh;
    std::string cached_my_code;
    std::array<uint8_t, 16> session_id{};
    SessionKeys keys;
    AesGcmCipher send_cipher;
    AesGcmCipher recv_cipher;
    bool keys_ready = false;

    Endpoint local_bound;
    Endpoint stun_public;
    NatTypeHint nat_hint = NatTypeHint::Unknown;
    bool upnp_mapped = false;

    std::mutex peer_mu;
    std::vector<sockaddr_in> punch_targets;
    bool peer_locked = false;
    sockaddr_in peer_addr{};
    Endpoint peer_ep;

    bool derive_for_peer_locked(const std::array<uint8_t, kPubKeyBytes>& peer_pub) {
        if (peer_pub == ecdh.public_key()) return false;
        bool canonical_init = (std::memcmp(ecdh.public_key().data(), peer_pub.data(), kPubKeyBytes) < 0);
        auto tid = compute_transcript_id(ecdh.public_key(), peer_pub);
        SessionKeys derived;
        if (!ecdh.derive_session_keys(peer_pub, tid, canonical_init, derived)) return false;
        is_host = canonical_init;
        session_id = tid;
        keys = std::move(derived);
        send_cipher.set_key(keys.send_key);
        recv_cipher.set_key(keys.recv_key);
        keys_ready = true;
        return true;
    }

    std::thread io_thread;
    std::atomic<bool> stop_flag{false};

    // Outgoing encryption packet sequence
    uint64_t next_pkt_seq = 1;
    // Incoming anti-replay window
    uint64_t rx_max_seq = 0;
    uint64_t rx_replay_mask[4]{};

    // Control stream (reliable ordered)
    std::mutex ctrl_mu;
    uint32_t next_ctrl_tx_seq = 1;
    struct PendingCtrl {
        uint32_t seq = 0;
        std::vector<uint8_t> payload;
        uint64_t last_tx_us = 0;
    };
    std::deque<PendingCtrl> ctrl_unacked;
    uint32_t expected_ctrl_rx_seq = 1;
    std::map<uint32_t, std::vector<uint8_t>> ctrl_ooo;

    // Data stream (high-speed SACK + sliding window + pacing)
    mutable std::mutex data_mu;
    struct QueuedChunk {
        uint32_t transfer_id = 0;
        uint64_t offset = 0;
        std::vector<uint8_t> data;
    };
    std::deque<QueuedChunk> data_send_queue;

    struct InFlightPkt {
        uint64_t data_seq = 0;
        uint32_t transfer_id = 0;
        uint64_t offset = 0;
        std::vector<uint8_t> data;
        uint64_t first_tx_us = 0;
        uint64_t last_tx_us = 0;
        uint32_t sack_skips = 0;
        bool acked = false;
        bool cancelled = false;
    };
    uint64_t next_tx_data_seq = 1;
    uint64_t tx_base_data_seq = 1;
    std::deque<InFlightPkt> inflight;
    size_t inflight_active_count = 0;

    // Congestion control
    double cwnd = 64.0;
    double ssthresh = 8192.0;
    uint32_t peer_rwnd_pkts = 16384;
    double srtt_us = 25000.0;
    double rttvar_us = 12000.0;
    bool rtt_initialized = false;
    uint64_t last_loss_epoch_us = 0;
    double pacing_tokens = 16.0;
    uint64_t last_pacing_us = 0;

    // Diagnostics (guarded by data_mu unless atomic)
    uint64_t diag_loss_events = 0;
    uint64_t diag_fast_rexmit = 0;
    uint64_t diag_rto_rexmit = 0;
    uint64_t diag_queue_full = 0;
    uint64_t diag_stall_empty_q = 0;
    uint64_t diag_stall_win = 0;
    uint64_t diag_stall_tokens = 0;
    uint64_t diag_pump_sent = 0;
    uint64_t diag_pump_calls = 0;
    uint64_t diag_sack_acks = 0;
    uint64_t diag_snap_sent = 0;
    uint64_t diag_snap_recv = 0;
    uint64_t diag_snap_rexmit = 0;
    uint64_t diag_snap_us = 0;
    std::atomic<uint64_t> diag_rx_data_pkts{0};
    std::atomic<uint64_t> diag_rx_dups{0};
    uint64_t diag_snap_rx_pkts = 0;

    // Receiver data tracking for SACK
    uint64_t rx_cum_data_ack = 0;
    std::vector<bool> rx_seen; // ring/window starting at rx_cum_data_ack + 1
    std::atomic<uint32_t> local_rwnd_pkts{16384};
    bool ack_dirty = false;
    uint32_t rx_since_last_ack = 0;
    uint64_t last_ack_tx_us = 0;
    uint64_t last_rx_echo_ts_us = 0;

    // Stats
    std::atomic<uint64_t> bytes_sent{0};
    std::atomic<uint64_t> bytes_recv{0};
    std::atomic<uint64_t> pkts_retransmitted{0};
    std::atomic<uint64_t> last_peer_rx_us{0};
    std::atomic<uint32_t> stat_cwnd{64};
    std::atomic<uint64_t> stat_rtt_us{0};

    std::mt19937_64 rng{std::random_device{}()};
    std::atomic<int> last_send_error{0};
    uint64_t rx_foreign_logged = 0;

    void set_state(TransportState st) {
        owner->state_.store(st);
        if (on_state) on_state(st);
    }

    bool check_and_record_replay(uint64_t seq) {
        if (seq == 0) return false;
        if (seq > rx_max_seq) {
            uint64_t shift = seq - rx_max_seq;
            if (shift >= 256) {
                std::memset(rx_replay_mask, 0, sizeof(rx_replay_mask));
            } else {
                // Shift 256-bit mask left by `shift`
                for (uint64_t s = 0; s < shift; ++s) {
                    rx_replay_mask[3] = (rx_replay_mask[3] << 1) | (rx_replay_mask[2] >> 63);
                    rx_replay_mask[2] = (rx_replay_mask[2] << 1) | (rx_replay_mask[1] >> 63);
                    rx_replay_mask[1] = (rx_replay_mask[1] << 1) | (rx_replay_mask[0] >> 63);
                    rx_replay_mask[0] <<= 1;
                }
            }
            rx_max_seq = seq;
            rx_replay_mask[0] |= 1ULL;
            return true;
        }
        uint64_t diff = rx_max_seq - seq;
        if (diff >= 256) return false;
        size_t word = static_cast<size_t>(diff / 64);
        size_t bit = static_cast<size_t>(diff % 64);
        uint64_t mask = 1ULL << bit;
        if (rx_replay_mask[word] & mask) return false; // duplicate
        rx_replay_mask[word] |= mask;
        return true;
    }

    void make_nonce(bool sending, uint64_t seq, uint8_t nonce[kGcmNonceBytes]) const {
        // Initiator->Peer uses 'A', Peer->Initiator uses 'B'
        bool sender_is_host = sending ? is_host : !is_host;
        nonce[0] = sender_is_host ? 'A' : 'B';
        nonce[1] = 'D';
        nonce[2] = 'F';
        nonce[3] = 'T';
        write_u64(nonce + 4, seq);
    }

    bool send_raw_udp(const sockaddr_in& to, const uint8_t* buf, size_t len) {
        double drop = owner->test_drop_rate_.load();
        if (drop > 0.0) {
            std::uniform_real_distribution<double> dist(0.0, 1.0);
            if (dist(rng) < drop) {
                return true; // simulate dropped UDP datagram
            }
        }
        SOCKET s = static_cast<SOCKET>(sock);
        if (s == INVALID_SOCKET) return false;
        int n = sendto(s, reinterpret_cast<const char*>(buf), static_cast<int>(len), 0,
                       reinterpret_cast<const sockaddr*>(&to), sizeof(to));
        if (n == static_cast<int>(len)) {
            bytes_sent.fetch_add(len, std::memory_order_relaxed);
            return true;
        }
        last_send_error.store(WSAGetLastError());
        return false;
    }

    bool send_encrypted_to(const sockaddr_in& to, const uint8_t* plaintext, size_t pt_len) {
        if (!keys_ready) return false;
        uint64_t seq = next_pkt_seq++;
        uint8_t pkt[1600];
        if (kOuterHeaderBytes + pt_len + kGcmTagBytes > sizeof(pkt)) return false;

        write_u32(pkt, kWireMagic);
        pkt[4] = kOuterEncrypted;
        write_u64(pkt + 5, seq);

        uint8_t nonce[kGcmNonceBytes];
        make_nonce(true, seq, nonce);
        uint8_t* ct = pkt + kOuterHeaderBytes;
        uint8_t* tag = ct + pt_len;

        if (!send_cipher.encrypt(nonce, pkt, kOuterHeaderBytes, plaintext, pt_len, ct, tag)) {
            return false;
        }
        return send_raw_udp(to, pkt, kOuterHeaderBytes + pt_len + kGcmTagBytes);
    }

    bool send_encrypted(const uint8_t* plaintext, size_t pt_len) {
        sockaddr_in to{};
        {
            std::lock_guard<std::mutex> lk(peer_mu);
            if (!peer_locked) return false;
            to = peer_addr;
        }
        return send_encrypted_to(to, plaintext, pt_len);
    }

    bool send_handshake_init(const sockaddr_in& to) {
        if (!keys_ready) return false;
        // outer(13) + session_id(16) + pubkey(64) + hmac(32) = 125 bytes
        uint8_t pkt[13 + 16 + kPubKeyBytes + kSha256Bytes]{};
        write_u32(pkt, kWireMagic);
        pkt[4] = kOuterHandshakeInit;
        write_u64(pkt + 5, 0);

        uint8_t* body = pkt + kOuterHeaderBytes;
        std::memcpy(body, session_id.data(), 16);
        std::memcpy(body + 16, ecdh.public_key().data(), kPubKeyBytes);

        std::array<uint8_t, kSha256Bytes> mac{};
        if (!hmac_sha256(keys.send_key.data(), keys.send_key.size(),
                         body, 16 + kPubKeyBytes, mac)) {
            return false;
        }
        std::memcpy(body + 16 + kPubKeyBytes, mac.data(), kSha256Bytes);
        return send_raw_udp(to, pkt, sizeof(pkt));
    }

    void send_handshake_ack(const sockaddr_in& to) {
        uint8_t pt[1 + 16]{};
        pt[0] = kInnerHandshakeAck;
        std::memcpy(pt + 1, session_id.data(), 16);
        send_encrypted_to(to, pt, sizeof(pt));
    }

    void send_ack_sack() {
        uint8_t pt[1 + 8 + 32 + 8 + 4]{};
        pt[0] = kInnerAckSack;
        write_u64(pt + 1, rx_cum_data_ack);

        uint64_t masks[4]{};
        size_t limit = std::min<size_t>(rx_seen.size(), 256);
        for (size_t i = 0; i < limit; ++i) {
            if (rx_seen[i]) {
                masks[i / 64] |= (1ULL << (i % 64));
            }
        }
        for (int w = 0; w < 4; ++w) {
            write_u64(pt + 9 + w * 8, masks[w]);
        }
        write_u64(pt + 41, last_rx_echo_ts_us);
        write_u32(pt + 49, local_rwnd_pkts.load());
        send_encrypted(pt, sizeof(pt));
        ack_dirty = false;
        rx_since_last_ack = 0;
        last_ack_tx_us = now_us();
    }

    void update_rtt(uint64_t echo_ts_us) {
        if (echo_ts_us == 0) return;
        uint64_t now = now_us();
        if (now <= echo_ts_us) return;
        double sample = static_cast<double>(now - echo_ts_us);
        if (sample > 10'000'000.0) return; // ignore absurd outliers > 10s
        if (!rtt_initialized) {
            srtt_us = sample;
            rttvar_us = sample * 0.5;
            rtt_initialized = true;
        } else {
            double err = std::abs(srtt_us - sample);
            rttvar_us = 0.75 * rttvar_us + 0.25 * err;
            srtt_us = 0.875 * srtt_us + 0.125 * sample;
        }
        stat_rtt_us.store(static_cast<uint64_t>(srtt_us));
    }

    void handle_ack_sack(const uint8_t* p, size_t len) {
        if (len < 53) return;
        uint64_t cum_ack = read_u64(p + 1);
        uint64_t masks[4];
        for (int w = 0; w < 4; ++w) masks[w] = read_u64(p + 9 + w * 8);
        uint64_t echo_ts = read_u64(p + 41);
        uint32_t rwnd = read_u32(p + 49);

        update_rtt(echo_ts);

        uint64_t now = now_us();
        uint32_t newly_acked = 0;
        uint64_t highest_sacked = cum_ack;

        std::lock_guard<std::mutex> lk(data_mu);
        peer_rwnd_pkts = std::max<uint32_t>(32, rwnd);
        ++diag_sack_acks;

        for (auto& pkt : inflight) {
            if (pkt.acked) continue;
            bool is_acked = false;
            if (pkt.data_seq <= cum_ack) {
                is_acked = true;
            } else {
                uint64_t diff = pkt.data_seq - cum_ack - 1;
                if (diff < 256 && ((masks[diff / 64] >> (diff % 64)) & 1ULL)) {
                    is_acked = true;
                    if (pkt.data_seq > highest_sacked) highest_sacked = pkt.data_seq;
                }
            }
            if (is_acked) {
                pkt.acked = true;
                if (inflight_active_count > 0) {
                    --inflight_active_count;
                }
                ++newly_acked;
            }
        }

        // Track out-of-order SACK skips for fast retransmit
        bool trigger_loss = false;
        for (auto& pkt : inflight) {
            if (!pkt.acked && pkt.data_seq < highest_sacked) {
                ++pkt.sack_skips;
                if (pkt.sack_skips == 3) {
                    // Force immediate retransmit on next pump
                    pkt.last_tx_us = 0;
                    trigger_loss = true;
                    ++diag_fast_rexmit;
                }
            }
        }

        while (!inflight.empty() && inflight.front().acked) {
            tx_base_data_seq = inflight.front().data_seq + 1;
            inflight.pop_front();
        }

        if (newly_acked > 0) {
            for (uint32_t i = 0; i < newly_acked; ++i) {
                if (cwnd < ssthresh) {
                    cwnd += 1.0;
                } else {
                    cwnd += 1.0 / cwnd;
                }
            }
            cwnd = std::min(cwnd, static_cast<double>(kMaxDataInFlightPkts));
        }

        if (trigger_loss && (now - last_loss_epoch_us > std::max<uint64_t>(20000, static_cast<uint64_t>(srtt_us)))) {
            last_loss_epoch_us = now;
            ++diag_loss_events;
            cwnd = std::max(16.0, cwnd * 0.75);
            ssthresh = cwnd;
        }
        stat_cwnd.store(static_cast<uint32_t>(cwnd));
    }

    void handle_data_chunk(const uint8_t* p, size_t len) {
        // type(1) + data_seq(8) + tx_ts(8) + xfer_id(4) + offset(8) + data_len(2)
        if (len < 31) return;
        uint64_t data_seq = read_u64(p + 1);
        uint64_t tx_ts = read_u64(p + 9);
        uint32_t transfer_id = read_u32(p + 17);
        uint64_t offset = read_u64(p + 21);
        uint16_t dlen = read_u16(p + 29);
        if (31 + dlen > len) return;

        last_rx_echo_ts_us = tx_ts;
        ack_dirty = true;
        ++rx_since_last_ack;
        diag_rx_data_pkts.fetch_add(1, std::memory_order_relaxed);

        bool duplicate = false;
        if (data_seq <= rx_cum_data_ack) {
            duplicate = true;
        } else {
            size_t idx = static_cast<size_t>(data_seq - rx_cum_data_ack - 1);
            if (idx >= 32768) {
                // Far beyond buffer window; drop to avoid unbounded growth
                return;
            }
            if (idx >= rx_seen.size()) {
                rx_seen.resize(idx + 1, false);
            }
            if (rx_seen[idx]) {
                duplicate = true;
            } else {
                rx_seen[idx] = true;
                size_t advance = 0;
                while (advance < rx_seen.size() && rx_seen[advance]) {
                    ++advance;
                }
                if (advance > 0) {
                    rx_cum_data_ack += advance;
                    rx_seen.erase(rx_seen.begin(), rx_seen.begin() + static_cast<ptrdiff_t>(advance));
                }
            }
        }

        if (duplicate) diag_rx_dups.fetch_add(1, std::memory_order_relaxed);

        if (!duplicate && transfer_id != 0 && dlen > 0 && on_data) {
            DataChunkView view{transfer_id, offset, p + 31, dlen};
            on_data(view);
        }

        if (rx_since_last_ack >= 16) {
            send_ack_sack();
        }
    }

    void handle_ctrl_data(const uint8_t* p, size_t len) {
        // type(1) + ctrl_seq(4) + ctrl_ack(4) + payload_len(2)
        if (len < 11) return;
        uint32_t cseq = read_u32(p + 1);
        uint32_t cack = read_u32(p + 5);
        uint16_t plen = read_u16(p + 9);
        if (11 + plen > len) return;

        std::vector<std::vector<uint8_t>> ready_msgs;
        bool need_ack_ping = false;
        {
            std::lock_guard<std::mutex> lk(ctrl_mu);
            while (!ctrl_unacked.empty() && ctrl_unacked.front().seq <= cack) {
                ctrl_unacked.pop_front();
            }
            if (cseq > 0 && plen > 0) {
                if (cseq == expected_ctrl_rx_seq) {
                    ready_msgs.emplace_back(p + 11, p + 11 + plen);
                    ++expected_ctrl_rx_seq;
                    while (true) {
                        auto it = ctrl_ooo.find(expected_ctrl_rx_seq);
                        if (it == ctrl_ooo.end()) break;
                        ready_msgs.push_back(std::move(it->second));
                        ctrl_ooo.erase(it);
                        ++expected_ctrl_rx_seq;
                    }
                    need_ack_ping = true;
                } else if (cseq > expected_ctrl_rx_seq) {
                    ctrl_ooo.try_emplace(cseq, p + 11, p + 11 + plen);
                    need_ack_ping = true;
                } else {
                    need_ack_ping = true; // duplicate, re-ack
                }
            }
        }

        if (need_ack_ping) {
            uint8_t ack_pkt[11]{};
            ack_pkt[0] = kInnerCtrlData;
            write_u32(ack_pkt + 1, 0);
            {
                std::lock_guard<std::mutex> lk(ctrl_mu);
                write_u32(ack_pkt + 5, expected_ctrl_rx_seq - 1);
            }
            write_u16(ack_pkt + 9, 0);
            send_encrypted(ack_pkt, sizeof(ack_pkt));
        }

        if (on_ctrl) {
            for (auto& m : ready_msgs) {
                on_ctrl(m);
            }
        }
    }

    void process_udp_packet(const uint8_t* data, size_t len, const sockaddr_in& from) {
        if (len < kOuterHeaderBytes) return;
        if (read_u32(data) != kWireMagic) return;

        if (rx_foreign_logged < 5 && owner->state_.load() != TransportState::Connected) {
            ++rx_foreign_logged;
            log_nat("Received DFT packet (" + std::to_string(len) + " bytes) from " +
                    from_sockaddr(from).to_string());
        }

        uint8_t outer_type = data[4];
        uint64_t pkt_seq = read_u64(data + 5);

        if (outer_type == kOuterHandshakeInit) {
            if (len != 13 + 16 + kPubKeyBytes + kSha256Bytes) return;
            const uint8_t* body = data + kOuterHeaderBytes;

            std::array<uint8_t, kPubKeyBytes> peer_pub{};
            std::memcpy(peer_pub.data(), body + 16, kPubKeyBytes);
            auto expected_tid = compute_transcript_id(ecdh.public_key(), peer_pub);
            if (std::memcmp(body, expected_tid.data(), 16) != 0) return;

            bool newly_connected = false;
            std::string safety;
            Endpoint ep = from_sockaddr(from);
            {
                std::lock_guard<std::mutex> lk(peer_mu);
                if (!keys_ready) {
                    if (!derive_for_peer_locked(peer_pub)) return;
                } else if (expected_tid != session_id) {
                    log_warn("Received handshake from " + ep.to_string() +
                             " for a different code/key — make sure both clients use each other's latest code!");
                    return;
                }
                std::array<uint8_t, kSha256Bytes> expected_mac{};
                if (!hmac_sha256(keys.recv_key.data(), keys.recv_key.size(),
                                 body, 16 + kPubKeyBytes, expected_mac)) {
                    return;
                }
                if (std::memcmp(expected_mac.data(), body + 16 + kPubKeyBytes, kSha256Bytes) != 0) {
                    log_warn("Rejected HANDSHAKE_INIT with invalid MAC");
                    return;
                }
                if (!peer_locked) {
                    peer_locked = true;
                    peer_addr = from;
                    peer_ep = ep;
                    newly_connected = true;
                }
                safety = keys.safety_code;
            }
            last_peer_rx_us.store(now_us());
            send_handshake_ack(from);
            if (newly_connected) {
                log_net("Direct P2P connected to Remote Client (" + ep.to_string() +
                        ") | Safety code: " + safety);
                set_state(TransportState::Connected);
                if (on_conn) on_conn(safety, ep);
            }
            return;
        }

        if (outer_type == kOuterEncrypted) {
            bool ready = false;
            {
                std::lock_guard<std::mutex> lk(peer_mu);
                ready = keys_ready;
            }
            if (!ready || len < kOuterHeaderBytes + 1 + kGcmTagBytes) return;
            size_t ct_len = len - kOuterHeaderBytes - kGcmTagBytes;
            uint8_t pt[1600];
            if (ct_len > sizeof(pt)) return;

            uint8_t nonce[kGcmNonceBytes];
            make_nonce(false, pkt_seq, nonce);
            if (!recv_cipher.decrypt(nonce, data, kOuterHeaderBytes,
                                     data + kOuterHeaderBytes, ct_len,
                                     data + kOuterHeaderBytes + ct_len, pt)) {
                return; // Auth failed
            }
            if (!check_and_record_replay(pkt_seq)) {
                return; // Replay or duplicate
            }

            bytes_recv.fetch_add(len, std::memory_order_relaxed);
            last_peer_rx_us.store(now_us());

            uint8_t inner_type = pt[0];
            if (inner_type == kInnerHandshakeAck) {
                if (ct_len < 17) return;
                if (std::memcmp(pt + 1, session_id.data(), 16) != 0) return;
                bool newly_connected = false;
                Endpoint ep = from_sockaddr(from);
                {
                    std::lock_guard<std::mutex> lk(peer_mu);
                    if (!peer_locked) {
                        peer_locked = true;
                        peer_addr = from;
                        peer_ep = ep;
                        newly_connected = true;
                    }
                }
                if (newly_connected) {
                    log_net("Direct P2P connected to " + ep.to_string() +
                            " | Safety code: " + keys.safety_code);
                    set_state(TransportState::Connected);
                    if (on_conn) on_conn(keys.safety_code, ep);
                }
            } else if (inner_type == kInnerKeepalive) {
                // Keepalive acknowledged passively via last_peer_rx_us
            } else if (inner_type == kInnerAckSack) {
                handle_ack_sack(pt, ct_len);
            } else if (inner_type == kInnerCtrlData) {
                handle_ctrl_data(pt, ct_len);
            } else if (inner_type == kInnerDataChunk) {
                handle_data_chunk(pt, ct_len);
            }
        }
    }

    void pump_control(uint64_t now) {
        std::vector<PendingCtrl> to_send;
        uint32_t ack_val = 0;
        {
            std::lock_guard<std::mutex> lk(ctrl_mu);
            ack_val = expected_ctrl_rx_seq - 1;
            for (auto& c : ctrl_unacked) {
                if (c.last_tx_us == 0 || (now - c.last_tx_us >= 150000)) {
                    c.last_tx_us = now;
                    to_send.push_back(c);
                }
            }
        }
        for (const auto& c : to_send) {
            uint8_t buf[1500];
            if (11 + c.payload.size() > sizeof(buf)) continue;
            buf[0] = kInnerCtrlData;
            write_u32(buf + 1, c.seq);
            write_u32(buf + 5, ack_val);
            write_u16(buf + 9, static_cast<uint16_t>(c.payload.size()));
            std::memcpy(buf + 11, c.payload.data(), c.payload.size());
            send_encrypted(buf, 11 + c.payload.size());
        }
    }

    bool pump_data(uint64_t now) {
        // Compute pacing budget
        if (last_pacing_us == 0) last_pacing_us = now;
        uint64_t dt_us = now - last_pacing_us;
        last_pacing_us = now;

        double rtt_est = std::max(500.0, srtt_us);
        double rate_pkts_per_us = (cwnd * 1.35) / rtt_est;
        pacing_tokens = std::min(std::max(32.0, cwnd * 0.25), pacing_tokens + dt_us * rate_pkts_per_us);

        uint64_t rto_us = std::clamp<uint64_t>(
            static_cast<uint64_t>(srtt_us * 1.5 + 4.0 * rttvar_us), 30000ULL, 1500000ULL);

        struct TxItem {
            uint64_t data_seq;
            uint32_t transfer_id;
            uint64_t offset;
            std::vector<uint8_t> data;
            bool is_retransmit;
        };
        std::vector<TxItem> batch;
        batch.reserve(32);

        {
            std::lock_guard<std::mutex> lk(data_mu);
            uint32_t effective_win = std::min<uint32_t>(
                static_cast<uint32_t>(cwnd), peer_rwnd_pkts);

            // 1. Retransmissions first (fast retransmit or RTO)
            for (auto& pkt : inflight) {
                if (pkt.acked) continue;
                if (pkt.last_tx_us == 0 || (now - pkt.last_tx_us >= rto_us)) {
                    if (pacing_tokens < 1.0 && batch.size() >= 1) break;
                    if (pkt.last_tx_us != 0) ++diag_rto_rexmit;
                    pkt.last_tx_us = now;
                    pacing_tokens = std::max(0.0, pacing_tokens - 1.0);
                    batch.push_back({pkt.data_seq, pkt.transfer_id, pkt.offset, pkt.data, true});
                    if (batch.size() >= 32) break;
                }
            }

            // 2. New chunks up to effective_win & pacing budget
            while (!data_send_queue.empty() &&
                   inflight_active_count < effective_win &&
                   inflight.size() < kMaxDataInFlightPkts &&
                   pacing_tokens >= 1.0 &&
                   batch.size() < 64) {
                auto q = std::move(data_send_queue.front());
                data_send_queue.pop_front();

                InFlightPkt inf;
                inf.data_seq = next_tx_data_seq++;
                inf.transfer_id = q.transfer_id;
                inf.offset = q.offset;
                inf.data = std::move(q.data);
                inf.first_tx_us = now;
                inf.last_tx_us = now;
                ++inflight_active_count;
                pacing_tokens -= 1.0;

                batch.push_back({inf.data_seq, inf.transfer_id, inf.offset, inf.data, false});
                inflight.push_back(std::move(inf));
            }

            ++diag_pump_calls;
            diag_pump_sent += batch.size();
            if (data_send_queue.empty()) {
                ++diag_stall_empty_q;
            } else if (inflight_active_count >= effective_win) {
                ++diag_stall_win;
            } else if (pacing_tokens < 1.0) {
                ++diag_stall_tokens;
            }
        }

        for (const auto& item : batch) {
            uint8_t pkt[1500];
            if (31 + item.data.size() > sizeof(pkt)) continue;
            pkt[0] = kInnerDataChunk;
            write_u64(pkt + 1, item.data_seq);
            write_u64(pkt + 9, now);
            write_u32(pkt + 17, item.transfer_id);
            write_u64(pkt + 21, item.offset);
            write_u16(pkt + 29, static_cast<uint16_t>(item.data.size()));
            std::memcpy(pkt + 31, item.data.data(), item.data.size());
            send_encrypted(pkt, 31 + item.data.size());
            if (item.is_retransmit) {
                pkts_retransmitted.fetch_add(1, std::memory_order_relaxed);
            }
        }

        return !batch.empty();
    }

    void log_diag(uint64_t now) {
        if (diag_snap_us == 0) {
            diag_snap_us = now;
            return;
        }
        if (now - diag_snap_us < 2'000'000ULL) return;

        double secs = static_cast<double>(now - diag_snap_us) / 1e6;
        uint64_t sent = bytes_sent.load(), recv = bytes_recv.load();
        uint64_t rexmit = pkts_retransmitted.load();
        uint64_t rx_pkts = diag_rx_data_pkts.load();
        uint64_t d_sent = sent - diag_snap_sent;
        uint64_t d_recv = recv - diag_snap_recv;
        uint64_t d_rexmit = rexmit - diag_snap_rexmit;
        uint64_t d_rx_pkts = rx_pkts - diag_snap_rx_pkts;
        diag_snap_us = now;
        diag_snap_sent = sent;
        diag_snap_recv = recv;
        diag_snap_rexmit = rexmit;
        diag_snap_rx_pkts = rx_pkts;

        // Only log while a transfer is moving data in either direction
        if (d_rexmit == 0 && d_rx_pkts == 0 && diag_pump_sent == 0) return;

        uint64_t calls, pump_sent, loss, fast, rto, qfull, s_empty, s_win, s_tok, sacks;
        size_t queued, inflight_n, active;
        double cw, ss, srtt, rttvar;
        uint32_t prwnd;
        {
            std::lock_guard<std::mutex> lk(data_mu);
            calls = diag_pump_calls; pump_sent = diag_pump_sent; loss = diag_loss_events;
            fast = diag_fast_rexmit; rto = diag_rto_rexmit; qfull = diag_queue_full;
            s_empty = diag_stall_empty_q; s_win = diag_stall_win; s_tok = diag_stall_tokens;
            sacks = diag_sack_acks;
            queued = data_send_queue.size(); inflight_n = inflight.size(); active = inflight_active_count;
            cw = cwnd; ss = ssthresh; srtt = srtt_us; rttvar = rttvar_us; prwnd = peer_rwnd_pkts;
            diag_pump_calls = diag_pump_sent = 0;
            diag_loss_events = diag_fast_rexmit = diag_rto_rexmit = diag_queue_full = 0;
            diag_stall_empty_q = diag_stall_win = diag_stall_tokens = 0;
            diag_sack_acks = 0;
        }
        char b[640];
        std::snprintf(b, sizeof(b),
            "[DIAG %.1fs] tx=%.2f MB/s rx=%.2f MB/s | cwnd=%.0f ssthresh=%.0f peer_rwnd=%u local_rwnd=%u | "
            "rtt=%.1fms var=%.1fms | inflight=%zu(active %zu) queued=%zu | "
            "pkts_sent=%llu rexmit=%llu (fast=%llu rto=%llu) loss_events=%llu | "
            "pump_calls=%llu stalls: queue_empty=%llu window=%llu pacing=%llu | queue_full_rejects=%llu | "
            "sack_acks=%llu rx_data_pkts=%llu rx_dups=%llu send_err=%d",
            secs, static_cast<double>(d_sent) / secs / 1048576.0,
            static_cast<double>(d_recv) / secs / 1048576.0,
            cw, ss, prwnd, local_rwnd_pkts.load(),
            srtt / 1000.0, rttvar / 1000.0, inflight_n, active, queued,
            static_cast<unsigned long long>(pump_sent), static_cast<unsigned long long>(d_rexmit),
            static_cast<unsigned long long>(fast), static_cast<unsigned long long>(rto),
            static_cast<unsigned long long>(loss),
            static_cast<unsigned long long>(calls), static_cast<unsigned long long>(s_empty),
            static_cast<unsigned long long>(s_win), static_cast<unsigned long long>(s_tok),
            static_cast<unsigned long long>(qfull), static_cast<unsigned long long>(sacks),
            static_cast<unsigned long long>(d_rx_pkts),
            static_cast<unsigned long long>(diag_rx_dups.exchange(0)), last_send_error.load());
        log_net(b);
    }

    void io_loop() {
        uint64_t last_punch_us = 0;
        uint64_t last_punch_log_us = 0;
        uint64_t punch_pkts_sent = 0;
        uint64_t punch_send_fail = 0;
        uint64_t last_stun_ka_us = now_us();
        uint64_t last_keepalive_us = now_us();

        std::vector<uint8_t> rx_buf(4096);
        while (!stop_flag.load()) {
            uint64_t now = now_us();
            TransportState st = owner->state_.load();

            // 1. Drain all available UDP datagrams
            SOCKET s = static_cast<SOCKET>(sock);
            if (s != INVALID_SOCKET) {
                for (int i = 0; i < 256; ++i) {
                    sockaddr_in from{};
                    int flen = sizeof(from);
                    int n = recvfrom(s, reinterpret_cast<char*>(rx_buf.data()),
                                     static_cast<int>(rx_buf.size()), 0,
                                     reinterpret_cast<sockaddr*>(&from), &flen);
                    if (n <= 0) break;
                    process_udp_packet(rx_buf.data(), static_cast<size_t>(n), from);
                }
            }

            now = now_us();
            st = owner->state_.load();

            if (st == TransportState::WaitingForPeer) {
                if (now - last_stun_ka_us >= 15'000'000ULL) {
                    send_stun_keepalive(sock);
                    last_stun_ka_us = now;
                }
            } else if (st == TransportState::Punching) {
                if (now - last_stun_ka_us >= 15'000'000ULL) {
                    send_stun_keepalive(sock);
                    last_stun_ka_us = now;
                }
                if (now - last_punch_us >= 100'000ULL) { // 100ms punch cadence
                    std::vector<sockaddr_in> targets;
                    {
                        std::lock_guard<std::mutex> lk(peer_mu);
                        targets = punch_targets;
                    }
                    for (const auto& t : targets) {
                        if (send_handshake_init(t)) {
                            ++punch_pkts_sent;
                        } else if (++punch_send_fail <= 3) {
                            Endpoint te = from_sockaddr(t);
                            log_warn("Punch probe to " + te.to_string() + " failed to send (WSA error " +
                                     std::to_string(last_send_error.load()) + ")");
                        }
                    }
                    last_punch_us = now;
                    if (last_punch_log_us == 0) last_punch_log_us = now;
                    if (now - last_punch_log_us >= 5'000'000ULL) {
                        log_nat("Still hole punching (" + std::to_string(punch_pkts_sent) +
                                " probes sent, waiting for Remote Client response / firewall)...");
                        last_punch_log_us = now;
                    }
                }
            } else if (st == TransportState::Connected) {
                pump_control(now);
                bool sent_data = pump_data(now);

                log_diag(now);

                if (ack_dirty && (now - last_ack_tx_us >= 4000ULL || rx_since_last_ack >= 16)) {
                    send_ack_sack();
                }

                if (now - last_keepalive_us >= 5'000'000ULL) {
                    uint8_t ka[9];
                    ka[0] = kInnerKeepalive;
                    write_u64(ka + 1, now);
                    send_encrypted(ka, sizeof(ka));
                    last_keepalive_us = now;
                }

                uint64_t last_rx = last_peer_rx_us.load();
                if (last_rx > 0 && now - last_rx > 45'000'000ULL) {
                    log_warn("Peer timed out (no packets for 45s)");
                    set_state(TransportState::Disconnected);
                    if (on_disc) on_disc("Connection timed out (45s)");
                    break;
                }

                if (sent_data) {
                    continue; // stay hot while actively streaming
                }
            }

            // Sleep briefly using select() on the UDP socket so incoming packets wake us up immediately
            if (s != INVALID_SOCKET) {
                fd_set rfds;
                FD_ZERO(&rfds);
                FD_SET(s, &rfds);
                timeval tv{};
                bool active_work = false;
                if (st == TransportState::Connected) {
                    std::lock_guard<std::mutex> lk(data_mu);
                    active_work = !inflight.empty() || !data_send_queue.empty() || ack_dirty;
                }
                tv.tv_usec = active_work ? 1000 : 10000; // 1ms active / 10ms idle
                select(0, &rfds, nullptr, nullptr, &tv);
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
    }

    std::vector<Endpoint> gather_candidates(uint16_t bound_port,
                                            bool enable_upnp,
                                            bool skip_external_discovery) {
        std::vector<Endpoint> cands;
        auto local_ips = get_local_ipv4_addresses(false);
        for (const auto& ip : local_ips) {
            cands.push_back(Endpoint{ip, bound_port});
        }

        if (!skip_external_discovery) {
            if (enable_upnp) {
                Endpoint upnp_ep;
                if (try_upnp_map_udp_port(bound_port, upnp_ep)) {
                    upnp_mapped = true;
                    if (!upnp_ep.ip.empty()) {
                        cands.push_back(upnp_ep);
                    }
                } else {
                    log_nat("UPnP: router did not respond or port mapping unavailable");
                }
            }
            StunResult sr = discover_stun_mapped_endpoint(sock);
            if (sr.success) {
                stun_public = sr.mapped;
                nat_hint = sr.nat_hint;
                cands.push_back(sr.mapped);
                log_nat("NAT hint: " + std::string(nat_type_str(nat_hint)));
            }
        } else {
            nat_hint = NatTypeHint::OpenOrLan;
        }

        cands.push_back(Endpoint{"127.0.0.1", bound_port});
        return cands;
    }

    void set_punch_targets(const std::vector<Endpoint>& eps) {
        std::lock_guard<std::mutex> lk(peer_mu);
        punch_targets.clear();
        for (const auto& ep : eps) {
            sockaddr_in sa{};
            if (to_sockaddr(ep, sa)) {
                punch_targets.push_back(sa);
            }
        }
    }

    static std::string format_candidates(const std::vector<Endpoint>& eps) {
        std::string s;
        for (size_t i = 0; i < eps.size(); ++i) {
            if (i > 0) s += ", ";
            s += eps[i].to_string();
        }
        return s;
    }
};

Transport::Transport() : impl_(std::make_unique<Impl>()) {
    impl_->owner = this;
}

Transport::~Transport() {
    stop();
}

void Transport::set_callbacks(OnConnectedCb on_conn,
                              OnDisconnectedCb on_disc,
                              OnControlMsgCb on_ctrl,
                              OnDataChunkCb on_data,
                              OnStateChangedCb on_state) {
    impl_->on_conn = std::move(on_conn);
    impl_->on_disc = std::move(on_disc);
    impl_->on_ctrl = std::move(on_ctrl);
    impl_->on_data = std::move(on_data);
    impl_->on_state = std::move(on_state);
}

bool Transport::generate_code(uint16_t preferred_port,
                              bool enable_upnp,
                              bool skip_external_discovery,
                              std::string& out_my_code) {
    auto c_conn = impl_->on_conn;
    auto c_disc = impl_->on_disc;
    auto c_ctrl = impl_->on_ctrl;
    auto c_data = impl_->on_data;
    auto c_state = impl_->on_state;

    stop();
    impl_ = std::make_unique<Impl>();
    impl_->owner = this;
    impl_->on_conn = std::move(c_conn);
    impl_->on_disc = std::move(c_disc);
    impl_->on_ctrl = std::move(c_ctrl);
    impl_->on_data = std::move(c_data);
    impl_->on_state = std::move(c_state);

    impl_->set_state(TransportState::Gathering);

    uint16_t bound_port = 0;
    impl_->sock = create_udp_socket(preferred_port, bound_port);
    if (impl_->sock == static_cast<uintptr_t>(INVALID_SOCKET)) {
        impl_->set_state(TransportState::Disconnected);
        return false;
    }
    impl_->local_bound = Endpoint{"0.0.0.0", bound_port};

    if (!impl_->ecdh.generate()) {
        log_err("Failed to initialize cryptographic keys");
        stop();
        return false;
    }

    auto cands = impl_->gather_candidates(bound_port, enable_upnp, skip_external_discovery);
    ConnectionCode code;
    code.pub_key = impl_->ecdh.public_key();
    code.candidates = cands;
    out_my_code = encode_connection_code(code);
    if (out_my_code.empty()) {
        stop();
        return false;
    }
    impl_->cached_my_code = out_my_code;

    log_nat("Listening on UDP :" + std::to_string(bound_port) +
            " | Candidates: [" + Impl::format_candidates(cands) + "]");

    impl_->set_state(TransportState::WaitingForPeer);
    impl_->stop_flag.store(false);
    impl_->io_thread = std::thread([this]() { impl_->io_loop(); });
    return true;
}

bool Transport::connect_with_code(const std::string& remote_code,
                                  bool enable_upnp,
                                  bool skip_external_discovery,
                                  std::string& out_my_code) {
    ConnectionCode remote;
    if (!decode_connection_code(remote_code, remote)) {
        log_err("Invalid Remote Client code format");
        return false;
    }

    TransportState cur = state_.load();
    if (cur == TransportState::Connected) {
        out_my_code = impl_->cached_my_code;
        return true;
    }
    if ((cur == TransportState::WaitingForPeer || cur == TransportState::Punching) &&
        impl_->sock != static_cast<uintptr_t>(INVALID_SOCKET)) {
        // Reuse our already-bound socket & generated code so mutual hole punching hits the exact NAT mapping!
        {
            std::lock_guard<std::mutex> lk(impl_->peer_mu);
            if (!impl_->derive_for_peer_locked(remote.pub_key)) {
                log_err("Cannot connect to your own Connection Code");
                return false;
            }
        }
        impl_->set_punch_targets(remote.candidates);
        out_my_code = impl_->cached_my_code;
        log_nat("Connecting to Remote Client [" + Impl::format_candidates(remote.candidates) +
                "] from existing UDP :" + std::to_string(impl_->local_bound.port));
        impl_->set_state(TransportState::Punching);
        return true;
    }

    if (!generate_code(0, enable_upnp, skip_external_discovery, out_my_code)) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(impl_->peer_mu);
        if (!impl_->derive_for_peer_locked(remote.pub_key)) {
            log_err("Cannot connect to your own Connection Code");
            stop();
            return false;
        }
    }
    impl_->set_punch_targets(remote.candidates);
    log_nat("Connecting to Remote Client [" + Impl::format_candidates(remote.candidates) +
            "] from UDP :" + std::to_string(impl_->local_bound.port));
    impl_->set_state(TransportState::Punching);
    return true;
}

bool Transport::is_canonical_initiator() const {
    return impl_->is_host;
}

void Transport::stop() {
    if (impl_) {
        impl_->stop_flag.store(true);
        if (impl_->io_thread.joinable()) {
            impl_->io_thread.join();
        }
        if (impl_->sock != static_cast<uintptr_t>(INVALID_SOCKET)) {
            close_udp_socket(impl_->sock);
            impl_->sock = static_cast<uintptr_t>(INVALID_SOCKET);
        }
        impl_->set_state(TransportState::Disconnected);
    }
}

bool Transport::send_control(const std::vector<uint8_t>& msg) {
    if (!is_connected() || msg.empty() || msg.size() > 1400) return false;
    std::lock_guard<std::mutex> lk(impl_->ctrl_mu);
    Impl::PendingCtrl pc;
    pc.seq = impl_->next_ctrl_tx_seq++;
    pc.payload = msg;
    pc.last_tx_us = 0; // send ASAP on pump_control
    impl_->ctrl_unacked.push_back(std::move(pc));
    return true;
}

bool Transport::send_data_chunk(uint32_t transfer_id, uint64_t offset, const uint8_t* data, uint16_t len) {
    if (!is_connected() || len > kMaxDataChunkPayload) return false;
    std::lock_guard<std::mutex> lk(impl_->data_mu);
    size_t queued_plus_inflight = impl_->data_send_queue.size() + impl_->inflight_active_count;
    size_t limit = std::min<size_t>(kMaxDataInFlightPkts,
                                    std::max<size_t>(128, static_cast<size_t>(impl_->cwnd * 2.0)));
    if (queued_plus_inflight >= limit) {
        ++impl_->diag_queue_full;
        return false;
    }

    Impl::QueuedChunk qc;
    qc.transfer_id = transfer_id;
    qc.offset = offset;
    qc.data.assign(data, data + len);
    impl_->data_send_queue.push_back(std::move(qc));
    return true;
}

size_t Transport::available_send_window() const {
    if (!is_connected()) return 0;
    std::lock_guard<std::mutex> lk(impl_->data_mu);
    size_t limit = std::min<size_t>(kMaxDataInFlightPkts,
                                    std::max<size_t>(128, static_cast<size_t>(impl_->cwnd * 2.0)));
    size_t used = impl_->data_send_queue.size() + impl_->inflight_active_count;
    return (used < limit) ? (limit - used) : 0;
}

void Transport::set_local_rwnd_packets(uint32_t pkts) {
    impl_->local_rwnd_pkts.store(pkts);
}

void Transport::cancel_pending_data(uint32_t transfer_id) {
    std::lock_guard<std::mutex> lk(impl_->data_mu);
    auto it = impl_->data_send_queue.begin();
    while (it != impl_->data_send_queue.end()) {
        if (it->transfer_id == transfer_id) {
            it = impl_->data_send_queue.erase(it);
        } else {
            ++it;
        }
    }
    for (auto& pkt : impl_->inflight) {
        if (pkt.transfer_id == transfer_id && !pkt.acked && !pkt.cancelled) {
            pkt.cancelled = true;
            pkt.transfer_id = 0;
            pkt.data.clear();
        }
    }
}

TransportStats Transport::stats() const {
    TransportStats st;
    st.state = state_.load();
    st.local_bound = impl_->local_bound;
    st.stun_public = impl_->stun_public;
    st.nat_hint = impl_->nat_hint;
    st.upnp_mapped = impl_->upnp_mapped;
    {
        std::lock_guard<std::mutex> lk(impl_->peer_mu);
        st.peer_endpoint = impl_->peer_ep;
    }
    st.safety_code = impl_->keys.safety_code;
    st.rtt_ms = static_cast<double>(impl_->stat_rtt_us.load()) / 1000.0;
    st.cwnd_pkts = impl_->stat_cwnd.load();
    st.bytes_sent = impl_->bytes_sent.load();
    st.bytes_recv = impl_->bytes_recv.load();
    st.packets_retransmitted = impl_->pkts_retransmitted.load();
    return st;
}

} // namespace dft
