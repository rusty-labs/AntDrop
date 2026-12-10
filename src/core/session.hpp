#pragma once

#include "core/crypto.hpp"
#include "core/transport.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace dft {

enum class TransferDirection {
    Outgoing,
    Incoming
};

enum class TransferStatus {
    Queued,
    WaitingPeer,
    Transferring,
    Paused,
    Verifying,
    Completed,
    Cancelled,
    Error
};

const char* transfer_status_str(TransferStatus st);

struct TransferInfo {
    uint32_t id = 0;
    TransferDirection direction = TransferDirection::Outgoing;
    std::string filename;
    std::string local_path;
    uint64_t total_bytes = 0;
    uint64_t bytes_done = 0;
    double speed_bps = 0.0;
    double avg_speed_bps = 0.0; // whole-transfer average, set on completion
    double eta_seconds = -1.0;
    TransferStatus status = TransferStatus::Queued;
    std::string error_msg;
};

struct ChatMessage {
    std::string timestamp;
    bool from_me = false;
    std::string text;
};

class Session {
public:
    using OnTransferUpdateCb = std::function<void()>;
    using OnChatCb = std::function<void(const ChatMessage&)>;
    using OnConnectionCb = std::function<void(bool connected, const std::string& safety_code, const Endpoint& peer)>;

    Session();
    ~Session();

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    void set_callbacks(OnTransferUpdateCb on_xfer_update,
                       OnChatCb on_chat,
                       OnConnectionCb on_conn);

    void set_download_dir(const std::string& dir_utf8);
    std::string download_dir() const;

    // Symmetrical 2-field connection API
    bool generate_local_code(uint16_t preferred_port, bool enable_upnp, bool skip_external_discovery, std::string& out_my_code);
    bool connect_remote_code(const std::string& remote_code, bool enable_upnp, bool skip_external_discovery, std::string& out_my_code);
    void disconnect();

    TransportStats transport_stats() const;
    bool is_connected() const { return transport_.is_connected(); }

    // Queue & Transfer controls
    uint32_t enqueue_file(const std::string& file_path_utf8);
    bool pause_transfer(uint32_t id);
    bool resume_transfer(uint32_t id);
    bool cancel_transfer(uint32_t id);
    bool move_transfer_up(uint32_t id);
    bool move_transfer_down(uint32_t id);
    void pause_all();
    void resume_all();

    std::vector<TransferInfo> transfers_snapshot() const;

    // Chat
    bool send_chat(const std::string& text_utf8);
    std::vector<ChatMessage> chat_snapshot() const;

    void set_test_drop_rate(double r) { transport_.set_test_drop_rate(r); }

private:
    struct Impl;
    Transport transport_;
    std::unique_ptr<Impl> impl_;
};

} // namespace dft
