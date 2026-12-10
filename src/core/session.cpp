#include "core/session.hpp"
#include "core/log.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <thread>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace fs = std::filesystem;

namespace dft {

namespace {

fs::path path_from_utf8(const std::string& s) {
    return fs::path(std::u8string(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}

std::string path_to_utf8(const fs::path& p) {
    auto u = p.u8string();
    return std::string(reinterpret_cast<const char*>(u.data()), u.size());
}

// Resume relies on finding the same <name>.dftpart again, so the default
// download folder must not depend on the directory the app was launched from.
fs::path default_download_dir() {
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (n > 0 && n < std::size(buf)) return fs::path(buf).parent_path() / "Downloads";
    return fs::current_path() / "Downloads";
}

// Control message opcodes
constexpr uint8_t kMsgChat = 0x01;
constexpr uint8_t kMsgFileOffer = 0x10;
constexpr uint8_t kMsgFileAccept = 0x11;
constexpr uint8_t kMsgFilePause = 0x12;
constexpr uint8_t kMsgFileResume = 0x13;
constexpr uint8_t kMsgFileCancel = 0x14;
constexpr uint8_t kMsgFileDone = 0x15;
constexpr uint8_t kMsgFileAck = 0x16;
constexpr uint8_t kMsgFileReset = 0x17;

void append_u16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
}
void append_u32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xFF));
}
void append_u64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xFF));
}
uint16_t get_u16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
uint32_t get_u32(const uint8_t* p) {
    uint32_t x = 0;
    for (int i = 0; i < 4; ++i) x |= static_cast<uint32_t>(p[i]) << (i * 8);
    return x;
}
uint64_t get_u64(const uint8_t* p) {
    uint64_t x = 0;
    for (int i = 0; i < 8; ++i) x |= static_cast<uint64_t>(p[i]) << (i * 8);
    return x;
}

std::string current_hhmmss() {
    auto now = std::chrono::system_clock::now();
    auto tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
    localtime_s(&tm_buf, &tt);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    return buf;
}

std::string sanitize_filename(const std::string& raw) {
    fs::path p = path_from_utf8(raw);
    std::string base = path_to_utf8(p.filename());
    std::string clean;
    clean.reserve(base.size());
    for (unsigned char c : base) {
        if (c < 32 || c == '<' || c == '>' || c == ':' || c == '"' ||
            c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
            clean.push_back('_');
        } else {
            clean.push_back(static_cast<char>(c));
        }
    }
    if (clean.empty() || clean == "." || clean == "..") {
        clean = "received_file.bin";
    }
    return clean;
}

fs::path make_unique_path(const fs::path& dir, const std::string& filename) {
    fs::path target = dir / path_from_utf8(filename);
    std::error_code ec;
    if (!fs::exists(target, ec)) return target;

    std::string stem = path_to_utf8(target.stem());
    std::string ext = path_to_utf8(target.extension());
    for (int i = 1; i < 10000; ++i) {
        fs::path cand = dir / path_from_utf8(stem + " (" + std::to_string(i) + ")" + ext);
        if (!fs::exists(cand, ec)) return cand;
    }
    return target;
}

bool compute_file_prefix_sha256(const fs::path& path, uint64_t prefix_bytes, std::array<uint8_t, kSha256Bytes>& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return false;
    Sha256 h;
    if (!h.init()) return false;
    std::vector<uint8_t> buf(256 * 1024);
    uint64_t rem = prefix_bytes;
    while (rem > 0) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(rem, buf.size()));
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(to_read));
        std::streamsize got = ifs.gcount();
        if (got <= 0) return false;
        h.update(buf.data(), static_cast<size_t>(got));
        rem -= static_cast<uint64_t>(got);
    }
    return h.finish(out);
}

} // namespace

const char* transfer_status_str(TransferStatus st) {
    switch (st) {
        case TransferStatus::Queued: return "Queued";
        case TransferStatus::WaitingPeer: return "Waiting Peer";
        case TransferStatus::Transferring: return "Transferring";
        case TransferStatus::Paused: return "Paused";
        case TransferStatus::Verifying: return "Verifying";
        case TransferStatus::Completed: return "Completed";
        case TransferStatus::Cancelled: return "Cancelled";
        case TransferStatus::Error: return "Error";
    }
    return "Unknown";
}

struct Session::Impl {
    Session* owner = nullptr;

    OnTransferUpdateCb on_xfer_update;
    OnChatCb on_chat;
    OnConnectionCb on_conn;

    mutable std::mutex mu;
    std::string download_dir_utf8;
    bool is_host_role = true;
    uint32_t next_id_seq = 1;

    struct InternalTransfer {
        TransferInfo info;
        uint64_t confirmed_resume_offset = 0;
        bool peer_accepted = false;
        bool ever_accepted = false;
        bool pause_requested = false;
        bool cancel_requested = false;

        // Speed tracking
        uint64_t last_speed_bytes = 0;
        std::chrono::steady_clock::time_point last_speed_tp = std::chrono::steady_clock::now();
        std::deque<std::pair<std::chrono::steady_clock::time_point, uint64_t>> speed_samples;
        double eta_smooth = -1.0;

        // Whole-transfer average: active time accumulates only across progress events (gaps > 2s = paused/stalled)
        bool progress_started = false;
        uint64_t progress_start_bytes = 0;
        double active_seconds = 0.0;
        std::chrono::steady_clock::time_point last_progress_tp{};

        void note_progress(uint64_t prev_bytes) {
            auto now = std::chrono::steady_clock::now();
            if (!progress_started) {
                progress_started = true;
                progress_start_bytes = prev_bytes;
                active_seconds = 0.0;
            } else {
                double gap = std::chrono::duration<double>(now - last_progress_tp).count();
                if (gap < 2.0) active_seconds += gap;
            }
            last_progress_tp = now;
        }

        void finalize_avg_speed() {
            if (!progress_started) return;
            uint64_t bytes = info.total_bytes > progress_start_bytes ? info.total_bytes - progress_start_bytes : 0;
            info.avg_speed_bps = static_cast<double>(bytes) / std::max(active_seconds, 0.001);
        }

        void reset_speed_window() {
            speed_samples.clear();
            eta_smooth = -1.0;
        }

        // Receiver state
        std::string part_path_utf8;
        std::ofstream rx_file;
        uint64_t rx_contiguous = 0;
        uint64_t last_space_check = 0;
        std::vector<uint8_t> rx_wbuf; // data accepted but not yet written to disk
        std::map<uint64_t, std::vector<uint8_t>> rx_ooo;
        std::unique_ptr<Sha256> rx_sha;
        bool sender_done_received = false;
        std::array<uint8_t, kSha256Bytes> expected_sha{};
    };

    std::vector<std::shared_ptr<InternalTransfer>> transfers;
    std::vector<ChatMessage> chat_history;

    // Incoming data chunk queue (decouples network io_thread from disk writes)
    struct RxChunk {
        uint32_t transfer_id = 0;
        uint64_t offset = 0;
        std::vector<uint8_t> data;
    };
    std::mutex rx_mu;
    std::condition_variable rx_cv;
    std::deque<RxChunk> rx_queue;

    std::condition_variable tx_cv;
    std::atomic<bool> stop_threads{false};
    std::thread tx_thread;
    std::thread rx_thread;
    std::thread stats_thread;

    std::shared_ptr<InternalTransfer> find_locked(uint32_t id) {
        for (auto& t : transfers) {
            if (t->info.id == id) return t;
        }
        return nullptr;
    }

    void notify_update() {
        if (on_xfer_update) on_xfer_update();
    }

    void pause_interrupted_transfers() {
        {
            std::lock_guard<std::mutex> lk(mu);
            for (auto& t : transfers) {
                if (t->info.status != TransferStatus::Transferring &&
                    t->info.status != TransferStatus::WaitingPeer &&
                    t->info.status != TransferStatus::Verifying) continue;
                t->pause_requested = true;
                t->peer_accepted = false;
                t->info.status = TransferStatus::Paused;
                t->info.speed_bps = 0.0;
                t->info.eta_seconds = -1.0;
                if (t->info.direction == TransferDirection::Incoming && t->rx_file.is_open()) {
                    flush_rx_buffer(*t);
                    t->rx_file.flush();
                    if (!t->rx_file) log_err("Failed to flush partial file: " + t->part_path_utf8);
                }
            }
        }
        tx_cv.notify_all();
        notify_update();
    }

    void send_file_offer(const InternalTransfer& t) {
        std::vector<uint8_t> msg;
        msg.push_back(kMsgFileOffer);
        append_u32(msg, t.info.id);
        append_u64(msg, t.info.total_bytes);
        uint16_t nlen = static_cast<uint16_t>(std::min<size_t>(t.info.filename.size(), 900));
        append_u16(msg, nlen);
        msg.insert(msg.end(), t.info.filename.begin(), t.info.filename.begin() + nlen);
        owner->transport_.send_control(msg);
    }

    void send_file_accept(uint32_t id, uint64_t resume_offset, const std::array<uint8_t, kSha256Bytes>* prefix_sha) {
        std::vector<uint8_t> msg;
        msg.push_back(kMsgFileAccept);
        append_u32(msg, id);
        append_u64(msg, resume_offset);
        if (prefix_sha) {
            msg.push_back(1);
            msg.insert(msg.end(), prefix_sha->begin(), prefix_sha->end());
        } else {
            msg.push_back(0);
        }
        owner->transport_.send_control(msg);
    }

    void send_simple_ctrl(uint8_t opcode, uint32_t id, uint64_t offset = 0) {
        std::vector<uint8_t> msg;
        msg.push_back(opcode);
        append_u32(msg, id);
        append_u64(msg, offset);
        owner->transport_.send_control(msg);
    }

    void send_file_done(uint32_t id, const std::array<uint8_t, kSha256Bytes>& sha) {
        std::vector<uint8_t> msg;
        msg.push_back(kMsgFileDone);
        append_u32(msg, id);
        msg.insert(msg.end(), sha.begin(), sha.end());
        owner->transport_.send_control(msg);
    }

    void send_file_ack(uint32_t id, bool ok, const std::string& err) {
        std::vector<uint8_t> msg;
        msg.push_back(kMsgFileAck);
        append_u32(msg, id);
        msg.push_back(ok ? 1 : 0);
        uint16_t elen = static_cast<uint16_t>(std::min<size_t>(err.size(), 500));
        append_u16(msg, elen);
        msg.insert(msg.end(), err.begin(), err.begin() + elen);
        owner->transport_.send_control(msg);
    }

    static constexpr size_t kRxWriteBuffer = 8u << 20;

    // Writes buffered data to disk. Caller holds mu.
    bool flush_rx_buffer(InternalTransfer& t) {
        if (t.rx_wbuf.empty()) return true;
        if (t.rx_file.is_open()) {
            t.rx_file.write(reinterpret_cast<const char*>(t.rx_wbuf.data()),
                            static_cast<std::streamsize>(t.rx_wbuf.size()));
        }
        t.rx_wbuf.clear();
        if (t.rx_file.is_open() && !t.rx_file) {
            t.info.status = TransferStatus::Error;
            t.info.error_msg = "Disk write failed";
            log_err("Disk write failed for " + t.part_path_utf8);
            return false;
        }
        return true;
    }

    void rx_append(InternalTransfer& t, const uint8_t* p, size_t n) {
        if (!t.rx_file.is_open()) return;
        if (t.rx_wbuf.capacity() < kRxWriteBuffer) t.rx_wbuf.reserve(kRxWriteBuffer);
        t.rx_wbuf.insert(t.rx_wbuf.end(), p, p + n);
        if (t.rx_wbuf.size() >= kRxWriteBuffer) flush_rx_buffer(t);
    }

    static constexpr uint64_t kDiskSpaceMargin = 8ull << 20;
    static constexpr uint64_t kDiskCheckInterval = 2ull << 20;

    // True if the volume holding the part file can hold the rest of the file.
    bool disk_space_ok(const InternalTransfer& t, uint64_t done, std::string& msg) {
        std::error_code ec;
        fs::path dir = path_from_utf8(t.part_path_utf8).parent_path();
        fs::space_info si = fs::space(dir, ec);
        if (ec) return true;
        uint64_t remaining = t.info.total_bytes > done ? t.info.total_bytes - done : 0;
        uint64_t need = remaining + kDiskSpaceMargin;
        if (si.available >= need) return true;
        auto mb = [](uint64_t b) { return std::to_string(b >> 20) + " MB"; };
        msg = "Not enough disk space (need " + mb(need) + ", free " + mb(si.available) + ")";
        return false;
    }

    bool open_receiver_file(const std::shared_ptr<InternalTransfer>& t, bool truncate_new, uint64_t resume_offset) {
        if (t->rx_file.is_open()) t->rx_file.close();
        t->rx_wbuf.clear();
        fs::path part_path = path_from_utf8(t->part_path_utf8);
        std::error_code ec;
        fs::create_directories(part_path.parent_path(), ec);

        if (truncate_new) {
            t->rx_file.open(part_path, std::ios::binary | std::ios::trunc);
            t->rx_contiguous = 0;
            t->rx_sha = std::make_unique<Sha256>();
            t->rx_sha->init();
        } else {
            // Verify & hash existing prefix [0 .. resume_offset) before appending
            t->rx_sha = std::make_unique<Sha256>();
            t->rx_sha->init();
            {
                std::ifstream ifs(part_path, std::ios::binary);
                if (!ifs.is_open()) return false;
                std::vector<uint8_t> buf(256 * 1024);
                uint64_t rem = resume_offset;
                while (rem > 0) {
                    size_t take = static_cast<size_t>(std::min<uint64_t>(rem, buf.size()));
                    ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(take));
                    std::streamsize got = ifs.gcount();
                    if (got <= 0) return false;
                    t->rx_sha->update(buf.data(), static_cast<size_t>(got));
                    rem -= static_cast<uint64_t>(got);
                }
            }
            t->rx_file.open(part_path, std::ios::binary | std::ios::in | std::ios::out);
            if (!t->rx_file.is_open()) return false;
            t->rx_file.seekp(static_cast<std::streamoff>(resume_offset));
            t->rx_contiguous = resume_offset;
        }
        t->rx_ooo.clear();
        return t->rx_file.is_open();
    }

    void finalize_incoming_if_ready(const std::shared_ptr<InternalTransfer>& t) {
        if (!t->sender_done_received || t->rx_contiguous != t->info.total_bytes) return;
        if (t->info.status == TransferStatus::Completed || t->info.status == TransferStatus::Error) return;

        t->info.status = TransferStatus::Verifying;
        flush_rx_buffer(*t);
        std::vector<uint8_t>().swap(t->rx_wbuf);
        if (t->info.status == TransferStatus::Error) {
            send_file_ack(t->info.id, false, t->info.error_msg);
            return;
        }
        if (t->rx_file.is_open()) {
            t->rx_file.flush();
            t->rx_file.close();
        }

        std::array<uint8_t, kSha256Bytes> actual{};
        bool ok = t->rx_sha && t->rx_sha->finish(actual) && (actual == t->expected_sha);
        if (ok) {
            std::error_code ec;
            fs::path part_p = path_from_utf8(t->part_path_utf8);
            fs::path final_p = make_unique_path(path_from_utf8(download_dir_utf8), t->info.filename);
            fs::rename(part_p, final_p, ec);
            if (ec) {
                t->info.status = TransferStatus::Error;
                t->info.error_msg = "Failed to rename completed file";
                log_err("Rename failed for " + t->info.filename + ": " + ec.message());
                send_file_ack(t->info.id, false, t->info.error_msg);
            } else {
                t->info.local_path = path_to_utf8(final_p);
                t->info.status = TransferStatus::Completed;
                t->finalize_avg_speed();
                t->info.speed_bps = 0.0;
                t->info.eta_seconds = 0.0;
                log_xfer("Received & verified: " + t->info.filename +
                         " (SHA-256: " + Sha256::to_hex(actual).substr(0, 16) + "...)");
                send_file_ack(t->info.id, true, "");
            }
        } else {
            t->info.status = TransferStatus::Error;
            t->info.error_msg = "SHA-256 checksum mismatch - file kept, may be corrupted";
            std::error_code ec;
            fs::path final_p = make_unique_path(path_from_utf8(download_dir_utf8), t->info.filename);
            fs::rename(path_from_utf8(t->part_path_utf8), final_p, ec);
            if (!ec) {
                t->info.local_path = path_to_utf8(final_p);
                log_err("SHA-256 mismatch for incoming file: " + t->info.filename +
                        " (file kept at " + t->info.local_path + ")");
            } else {
                log_err("SHA-256 mismatch for incoming file: " + t->info.filename +
                        " (partial file kept at " + t->part_path_utf8 + ")");
            }
            t->info.speed_bps = 0.0;
            t->info.eta_seconds = -1.0;
            send_file_ack(t->info.id, false, "SHA-256 checksum mismatch");
        }
    }

    void handle_control_message(const std::vector<uint8_t>& msg) {
        if (msg.empty()) return;
        uint8_t op = msg[0];
        bool should_notify = false;

        if (op == kMsgChat) {
            if (msg.size() < 3) return;
            uint16_t len = get_u16(&msg[1]);
            if (3 + len > msg.size()) return;
            ChatMessage cm;
            cm.timestamp = current_hhmmss();
            cm.from_me = false;
            cm.text.assign(reinterpret_cast<const char*>(&msg[3]), len);
            {
                std::lock_guard<std::mutex> lk(mu);
                chat_history.push_back(cm);
            }
            if (on_chat) on_chat(cm);
            return;
        }

        if (msg.size() < 5) return;
        uint32_t id = get_u32(&msg[1]);

        switch (op) {
            case kMsgFileOffer: {
                if (msg.size() < 15) return;
                uint64_t fsize = get_u64(&msg[5]);
                uint16_t nlen = get_u16(&msg[13]);
                if (15 + nlen > msg.size()) return;
                std::string raw_name(reinterpret_cast<const char*>(&msg[15]), nlen);
                std::string clean_name = sanitize_filename(raw_name);

                std::shared_ptr<InternalTransfer> t;
                uint64_t resume_off = 0;
                std::array<uint8_t, kSha256Bytes> prefix_sha{};
                bool has_prefix = false;

                {
                    std::lock_guard<std::mutex> lk(mu);
                    t = find_locked(id);
                    if (!t) {
                        t = std::make_shared<InternalTransfer>();
                        t->info.id = id;
                        t->info.direction = TransferDirection::Incoming;
                        t->info.filename = clean_name;
                        t->info.total_bytes = fsize;
                        t->info.status = TransferStatus::Transferring;

                        fs::path dir = path_from_utf8(download_dir_utf8);
                        std::error_code ec;
                        fs::create_directories(dir, ec);
                        fs::path part_p = dir / path_from_utf8(clean_name + ".dftpart");
                        t->part_path_utf8 = path_to_utf8(part_p);
                        t->info.local_path = path_to_utf8(dir / path_from_utf8(clean_name));

                        for (auto& previous : transfers) {
                            if (previous->info.direction != TransferDirection::Incoming ||
                                previous->part_path_utf8 != t->part_path_utf8 ||
                                !previous->rx_file.is_open()) continue;
                            if (previous->info.status != TransferStatus::Paused) {
                                t->info.status = TransferStatus::Error;
                                t->info.error_msg = "Another transfer is using the partial file";
                                break;
                            }
                            previous->rx_file.flush();
                            if (!previous->rx_file) {
                                t->info.status = TransferStatus::Error;
                                t->info.error_msg = "Failed to flush partial file";
                                break;
                            }
                            previous->rx_file.close();
                            previous->info.status = TransferStatus::Error;
                            previous->info.error_msg = "Replaced by a new transfer";
                        }

                        if (t->info.status != TransferStatus::Error && fs::exists(part_p, ec)) {
                            uint64_t psize = fs::file_size(part_p, ec);
                            log_xfer("Found partial file " + path_to_utf8(part_p) + " (" +
                                     std::to_string(psize) + " bytes)");
                            if (ec || psize > fsize) {
                                t->info.status = TransferStatus::Error;
                                t->info.error_msg = "Partial file is inaccessible or larger than the offered file";
                            } else if (psize > 0) {
                                has_prefix = compute_file_prefix_sha256(part_p, psize, prefix_sha);
                                if (has_prefix) resume_off = psize;
                                else {
                                    t->info.status = TransferStatus::Error;
                                    t->info.error_msg = "Failed to read partial file";
                                }
                            }
                        } else if (ec) {
                            t->info.status = TransferStatus::Error;
                            t->info.error_msg = "Failed to inspect partial file";
                        }

                        if (t->info.status != TransferStatus::Error) {
                            std::string space_msg;
                            if (!disk_space_ok(*t, resume_off, space_msg)) {
                                t->info.status = TransferStatus::Error;
                                t->info.error_msg = space_msg;
                                log_err(space_msg + " for " + clean_name);
                            }
                        }

                        if (t->info.status != TransferStatus::Error &&
                            !open_receiver_file(t, !has_prefix, resume_off)) {
                            t->info.status = TransferStatus::Error;
                            t->info.error_msg = "Failed to open output file";
                        }
                        t->info.bytes_done = resume_off;
                        t->last_speed_bytes = resume_off;
                        t->last_speed_tp = std::chrono::steady_clock::now();
                        transfers.push_back(t);
                    } else {
                        resume_off = t->rx_contiguous;
                    }
                }

                if (t->info.status == TransferStatus::Error) {
                    send_file_ack(id, false, t->info.error_msg);
                } else {
                    log_xfer("Incoming file offer: " + clean_name + " (" + std::to_string(fsize) + " bytes) -> " +
                             t->part_path_utf8 +
                             (has_prefix ? (", attempting resume at " + std::to_string(resume_off)) : ""));
                    send_file_accept(id, resume_off, has_prefix ? &prefix_sha : nullptr);
                }
                should_notify = true;
                break;
            }

            case kMsgFileAccept: {
                if (msg.size() < 14) return;
                uint64_t resume_off = get_u64(&msg[5]);
                uint8_t has_sha = msg[13];
                std::shared_ptr<InternalTransfer> t;
                {
                    std::lock_guard<std::mutex> lk(mu);
                    t = find_locked(id);
                }
                if (!t || t->info.direction != TransferDirection::Outgoing) return;

                if (resume_off > t->info.total_bytes ||
                    (has_sha && msg.size() < 14 + kSha256Bytes)) {
                    std::lock_guard<std::mutex> lk(mu);
                    t->info.status = TransferStatus::Error;
                    t->info.error_msg = "Invalid partial-file response";
                    log_err(t->info.error_msg + " for " + t->info.filename);
                    tx_cv.notify_all();
                    should_notify = true;
                    break;
                }
                if (resume_off > 0) log_xfer("Receiver has " + std::to_string(resume_off) + " bytes of " + t->info.filename);
                if (has_sha && resume_off > 0) {
                    std::array<uint8_t, kSha256Bytes> remote_sha{};
                    std::memcpy(remote_sha.data(), &msg[14], kSha256Bytes);
                    std::array<uint8_t, kSha256Bytes> local_sha{};
                    if (!compute_file_prefix_sha256(path_from_utf8(t->info.local_path), resume_off, local_sha) ||
                        local_sha != remote_sha) {
                        log_warn("Partial file prefix mismatch for " + t->info.filename + ", restarting from 0");
                        send_simple_ctrl(kMsgFileReset, id, 0);
                        return;
                    }
                }

                {
                    std::lock_guard<std::mutex> lk(mu);
                    t->confirmed_resume_offset = resume_off;
                    t->info.bytes_done = t->confirmed_resume_offset;
                    t->last_speed_bytes = t->confirmed_resume_offset;
                    t->last_speed_tp = std::chrono::steady_clock::now();
                    t->peer_accepted = true;
                    t->ever_accepted = true;
                    if (!t->pause_requested && !t->cancel_requested) {
                        t->info.status = TransferStatus::Transferring;
                    }
                }
                tx_cv.notify_all();
                should_notify = true;
                break;
            }

            case kMsgFileReset: {
                bool reset_ok = false;
                {
                    std::lock_guard<std::mutex> lk(mu);
                    auto t = find_locked(id);
                    if (t && t->info.direction == TransferDirection::Incoming) {
                        reset_ok = open_receiver_file(t, true, 0);
                        if (reset_ok) {
                            t->info.bytes_done = 0;
                            t->last_speed_bytes = 0;
                        } else {
                            t->info.status = TransferStatus::Error;
                            t->info.error_msg = "Failed to reset partial file";
                        }
                    }
                }
                if (reset_ok) send_file_accept(id, 0, nullptr);
                else send_file_ack(id, false, "Failed to reset partial file");
                should_notify = true;
                break;
            }

            case kMsgFilePause: {
                owner->transport_.cancel_pending_data(id);
                uint64_t rx_off = 0;
                bool is_rx = false;
                {
                    std::lock_guard<std::mutex> lk(mu);
                    auto t = find_locked(id);
                    if (t && t->info.status != TransferStatus::Completed && t->info.status != TransferStatus::Cancelled) {
                        t->pause_requested = true;
                        t->peer_accepted = false;
                        t->info.status = TransferStatus::Paused;
                        t->info.speed_bps = 0.0;
                        t->info.eta_seconds = -1.0;
                        if (t->info.direction == TransferDirection::Incoming) {
                            if (t->rx_file.is_open()) { flush_rx_buffer(*t); t->rx_file.flush(); }
                            rx_off = t->rx_contiguous;
                            is_rx = true;
                        }
                        log_xfer("Paused by peer: " + t->info.filename);
                    }
                }
                if (is_rx) {
                    // Report exact contiguous byte offset back to sender
                    send_simple_ctrl(kMsgFilePause, id, rx_off);
                } else if (msg.size() >= 13) {
                    uint64_t peer_off = get_u64(&msg[5]);
                    std::lock_guard<std::mutex> lk(mu);
                    auto t = find_locked(id);
                    if (t && peer_off > 0 && peer_off <= t->info.total_bytes) {
                        t->confirmed_resume_offset = peer_off;
                        t->info.bytes_done = peer_off;
                    }
                }
                tx_cv.notify_all();
                should_notify = true;
                break;
            }

            case kMsgFileResume: {
                uint64_t rx_off = 0;
                bool send_accept = false;
                bool no_space = false;
                {
                    std::lock_guard<std::mutex> lk(mu);
                    auto t = find_locked(id);
                    if (t && t->info.status == TransferStatus::Paused) {
                        std::string space_msg;
                        if (t->info.direction == TransferDirection::Incoming &&
                            !disk_space_ok(*t, t->rx_contiguous, space_msg)) {
                            no_space = true;
                            rx_off = t->rx_contiguous;
                            t->info.error_msg = space_msg;
                            log_warn("Cannot resume " + t->info.filename + ": " + space_msg);
                        }
                    }
                    if (no_space) {
                        // stay paused; tell the sender to stop again
                    } else if (t && t->info.status == TransferStatus::Paused) {
                        t->pause_requested = false;
                        if (t->info.direction == TransferDirection::Outgoing) {
                            if (msg.size() >= 13) {
                                uint64_t peer_off = get_u64(&msg[5]);
                                t->confirmed_resume_offset = peer_off;
                                t->info.bytes_done = peer_off;
                            }
                            t->peer_accepted = true;
                            t->info.status = TransferStatus::Queued;
                            t->last_speed_bytes = t->info.bytes_done;
                            t->last_speed_tp = std::chrono::steady_clock::now();
                        } else {
                            t->info.status = TransferStatus::Transferring;
                            t->last_speed_bytes = t->rx_contiguous;
                            t->last_speed_tp = std::chrono::steady_clock::now();
                            rx_off = t->rx_contiguous;
                            send_accept = true;
                        }
                        log_xfer("Resumed: " + t->info.filename);
                    }
                }
                if (no_space) {
                    send_simple_ctrl(kMsgFilePause, id, rx_off);
                } else if (send_accept) {
                    send_file_accept(id, rx_off, nullptr);
                }
                tx_cv.notify_all();
                should_notify = true;
                break;
            }

            case kMsgFileCancel: {
                owner->transport_.cancel_pending_data(id);
                {
                    std::lock_guard<std::mutex> lk(mu);
                    auto t = find_locked(id);
                    if (t) {
                        t->cancel_requested = true;
                        t->info.status = TransferStatus::Cancelled;
                        t->info.speed_bps = 0.0;
                        t->info.eta_seconds = -1.0;
                        if (t->rx_file.is_open()) t->rx_file.close();
                        if (!t->part_path_utf8.empty()) {
                            std::error_code ec;
                            fs::remove(path_from_utf8(t->part_path_utf8), ec);
                        }
                        log_xfer("Cancelled by peer: " + t->info.filename);
                    }
                }
                tx_cv.notify_all();
                should_notify = true;
                break;
            }

            case kMsgFileDone: {
                if (msg.size() < 5 + kSha256Bytes) return;
                std::lock_guard<std::mutex> lk(mu);
                auto t = find_locked(id);
                if (t && t->info.direction == TransferDirection::Incoming) {
                    std::memcpy(t->expected_sha.data(), &msg[5], kSha256Bytes);
                    t->sender_done_received = true;
                    finalize_incoming_if_ready(t);
                    should_notify = true;
                }
                break;
            }

            case kMsgFileAck: {
                if (msg.size() < 8) return;
                bool ok = (msg[5] != 0);
                uint16_t elen = get_u16(&msg[6]);
                std::string err;
                if (8 + elen <= msg.size()) {
                    err.assign(reinterpret_cast<const char*>(&msg[8]), elen);
                }
                {
                    std::lock_guard<std::mutex> lk(mu);
                    auto t = find_locked(id);
                    if (t && t->info.direction == TransferDirection::Outgoing) {
                        if (ok) {
                            t->info.bytes_done = t->info.total_bytes;
                            t->info.status = TransferStatus::Completed;
                            t->finalize_avg_speed();
                            t->info.speed_bps = 0.0;
                            t->info.eta_seconds = 0.0;
                            log_xfer("Peer verified & completed: " + t->info.filename);
                        } else {
                            t->info.status = TransferStatus::Error;
                            t->info.error_msg = err.empty() ? "Peer verification failed" : err;
                            log_err("Peer reported error for " + t->info.filename + ": " + t->info.error_msg);
                        }
                    }
                }
                tx_cv.notify_all();
                should_notify = true;
                break;
            }
        }

        if (should_notify) notify_update();
    }

    void rx_worker_loop() {
        while (!stop_threads.load()) {
            std::deque<RxChunk> batch;
            {
                std::unique_lock<std::mutex> lk(rx_mu);
                rx_cv.wait(lk, [&]() { return stop_threads.load() || !rx_queue.empty(); });
                if (stop_threads.load()) break;
                batch.swap(rx_queue);
            }

            // Backpressure signal based on queue depth
            size_t qsz = batch.size();
            owner->transport_.set_local_rwnd_packets(qsz > 12000 ? 512 : 16384);

            bool any_completed = false;
            std::vector<std::pair<uint32_t, uint64_t>> paused_for_space;
            for (auto& c : batch) {
                std::lock_guard<std::mutex> lk(mu);
                auto t = find_locked(c.transfer_id);
                if (!t || t->info.direction != TransferDirection::Incoming) continue;
                if (t->info.status == TransferStatus::Cancelled ||
                    t->info.status == TransferStatus::Completed ||
                    t->info.status == TransferStatus::Error) {
                    continue;
                }
                if (c.offset + c.data.size() <= t->rx_contiguous) {
                    continue; // duplicate
                }
                if (c.offset <= t->rx_contiguous) {
                    size_t skip = static_cast<size_t>(t->rx_contiguous - c.offset);
                    const uint8_t* ptr = c.data.data() + skip;
                    size_t len = c.data.size() - skip;
                    if (t->rx_file.is_open()) rx_append(*t, ptr, len);
                    if (t->rx_sha) t->rx_sha->update(ptr, len);
                    t->rx_contiguous += len;
                } else {
                    t->rx_ooo.try_emplace(c.offset, std::move(c.data));
                }

                // Flush contiguous out-of-order chunks
                while (!t->rx_ooo.empty()) {
                    auto it = t->rx_ooo.begin();
                    if (it->first > t->rx_contiguous) break;
                    if (it->first + it->second.size() > t->rx_contiguous) {
                        size_t skip = static_cast<size_t>(t->rx_contiguous - it->first);
                        const uint8_t* ptr = it->second.data() + skip;
                        size_t len = it->second.size() - skip;
                        if (t->rx_file.is_open()) rx_append(*t, ptr, len);
                        if (t->rx_sha) t->rx_sha->update(ptr, len);
                        t->rx_contiguous += len;
                    }
                    t->rx_ooo.erase(it);
                }

                t->note_progress(t->info.bytes_done);
                t->info.bytes_done = t->rx_contiguous;
                if (t->sender_done_received && t->rx_contiguous == t->info.total_bytes) {
                    finalize_incoming_if_ready(t);
                    any_completed = true;
                } else if (t->info.status == TransferStatus::Transferring &&
                           t->rx_contiguous - t->last_space_check >= kDiskCheckInterval) {
                    t->last_space_check = t->rx_contiguous;
                    std::string space_msg;
                    if (!disk_space_ok(*t, t->rx_contiguous, space_msg)) {
                        if (t->rx_file.is_open()) flush_rx_buffer(*t);
                        if (t->rx_file.is_open()) t->rx_file.flush();
                        t->pause_requested = true;
                        t->peer_accepted = false;
                        t->info.status = TransferStatus::Paused;
                        t->info.speed_bps = 0.0;
                        t->info.eta_seconds = -1.0;
                        t->info.error_msg = space_msg;
                        log_warn("Paused " + t->info.filename + ": " + space_msg);
                        paused_for_space.emplace_back(t->info.id, t->rx_contiguous);
                    }
                }
            }

            for (auto& p : paused_for_space) {
                owner->transport_.cancel_pending_data(p.first);
                send_simple_ctrl(kMsgFilePause, p.first, p.second);
                any_completed = true;
            }
            if (any_completed) notify_update();
        }
    }

    void tx_worker_loop() {
        std::vector<uint8_t> read_buf(256 * 1024);
        while (!stop_threads.load()) {
            std::shared_ptr<InternalTransfer> job;
            {
                std::unique_lock<std::mutex> lk(mu);
                tx_cv.wait_for(lk, std::chrono::milliseconds(100), [&]() {
                    if (stop_threads.load()) return true;
                    if (!owner->transport_.is_connected()) return false;
                    for (const auto& t : transfers) {
                        if (t->info.direction == TransferDirection::Outgoing &&
                            (t->info.status == TransferStatus::Queued ||
                             t->info.status == TransferStatus::Transferring ||
                             t->info.status == TransferStatus::WaitingPeer)) {
                            return true;
                        }
                    }
                    return false;
                });
                if (stop_threads.load()) break;
                if (!owner->transport_.is_connected()) continue;

                // Pick active or first queued outgoing transfer
                for (const auto& t : transfers) {
                    if (t->info.direction == TransferDirection::Outgoing &&
                        (t->info.status == TransferStatus::Transferring ||
                         t->info.status == TransferStatus::WaitingPeer)) {
                        job = t;
                        break;
                    }
                }
                if (!job) {
                    for (const auto& t : transfers) {
                        if (t->info.direction == TransferDirection::Outgoing &&
                            t->info.status == TransferStatus::Queued) {
                            job = t;
                            break;
                        }
                    }
                }
            }

            if (!job) continue;

            // 1. Send FILE_OFFER if not yet accepted
            bool need_offer = false;
            {
                std::lock_guard<std::mutex> lk(mu);
                if (!job->peer_accepted && job->info.status == TransferStatus::Queued) {
                    job->info.status = TransferStatus::WaitingPeer;
                    need_offer = true;
                }
            }
            if (need_offer) {
                log_xfer("Offering file: " + job->info.filename + " (" + std::to_string(job->info.total_bytes) + " bytes)");
                send_file_offer(*job);
                notify_update();
            }

            // Wait until peer accepts, or paused/cancelled/disconnected
            {
                std::unique_lock<std::mutex> lk(mu);
                tx_cv.wait_for(lk, std::chrono::milliseconds(100), [&]() {
                    return stop_threads.load() ||
                           !owner->transport_.is_connected() ||
                           job->peer_accepted ||
                           job->pause_requested ||
                           job->cancel_requested;
                });
                if (stop_threads.load() || !owner->transport_.is_connected() ||
                    job->pause_requested || job->cancel_requested || !job->peer_accepted) {
                    continue;
                }
            }

            // 2. Stream file from confirmed_resume_offset
            uint64_t start_off = 0;
            std::string path_copy;
            uint64_t total_sz = 0;
            {
                std::lock_guard<std::mutex> lk(mu);
                start_off = job->confirmed_resume_offset;
                path_copy = job->info.local_path;
                total_sz = job->info.total_bytes;
                job->info.status = TransferStatus::Transferring;
                job->last_speed_bytes = start_off;
                job->last_speed_tp = std::chrono::steady_clock::now();
            }
            notify_update();

            std::ifstream ifs(path_from_utf8(path_copy), std::ios::binary);
            if (!ifs.is_open()) {
                std::lock_guard<std::mutex> lk(mu);
                job->info.status = TransferStatus::Error;
                job->info.error_msg = "Failed to open source file";
                log_err("Cannot open source file: " + path_copy);
                notify_update();
                continue;
            }

            Sha256 file_sha;
            file_sha.init();
            // Hash prefix [0 .. start_off) if resuming
            if (start_off > 0) {
                uint64_t rem = start_off;
                while (rem > 0 && !stop_threads.load()) {
                    size_t take = static_cast<size_t>(std::min<uint64_t>(rem, read_buf.size()));
                    ifs.read(reinterpret_cast<char*>(read_buf.data()), static_cast<std::streamsize>(take));
                    std::streamsize got = ifs.gcount();
                    if (got <= 0) break;
                    file_sha.update(read_buf.data(), static_cast<size_t>(got));
                    rem -= static_cast<uint64_t>(got);
                }
            }

            uint64_t offset = start_off;
            bool interrupted = false;
            while (offset < total_sz && !stop_threads.load() && owner->transport_.is_connected()) {
                {
                    std::lock_guard<std::mutex> lk(mu);
                    if (job->pause_requested || job->cancel_requested) {
                        interrupted = true;
                        break;
                    }
                }

                size_t to_read = static_cast<size_t>(std::min<uint64_t>(total_sz - offset, read_buf.size()));
                ifs.read(reinterpret_cast<char*>(read_buf.data()), static_cast<std::streamsize>(to_read));
                std::streamsize got = ifs.gcount();
                if (got <= 0) break;

                file_sha.update(read_buf.data(), static_cast<size_t>(got));

                size_t pos = 0;
                while (pos < static_cast<size_t>(got) && !stop_threads.load() && owner->transport_.is_connected()) {
                    {
                        std::lock_guard<std::mutex> lk(mu);
                        if (job->pause_requested || job->cancel_requested) {
                            interrupted = true;
                            break;
                        }
                    }
                    uint16_t chunk_len = static_cast<uint16_t>(
                        std::min<size_t>(kMaxDataChunkPayload, static_cast<size_t>(got) - pos));
                    if (owner->transport_.send_data_chunk(job->info.id, offset + pos,
                                                          read_buf.data() + pos, chunk_len)) {
                        pos += chunk_len;
                        std::lock_guard<std::mutex> lk(mu);
                        job->note_progress(job->info.bytes_done);
                        job->info.bytes_done = offset + pos;
                    } else {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    }
                }
                if (interrupted) break;
                offset += static_cast<size_t>(got);
            }

            if (!interrupted && offset == total_sz && owner->transport_.is_connected()) {
                std::array<uint8_t, kSha256Bytes> final_sha{};
                file_sha.finish(final_sha);
                {
                    std::lock_guard<std::mutex> lk(mu);
                    job->info.status = TransferStatus::Verifying;
                }
                send_file_done(job->info.id, final_sha);
                notify_update();

                // Wait for peer verification ACK (unless paused/cancelled/disconnected)
                std::unique_lock<std::mutex> lk(mu);
                tx_cv.wait_for(lk, std::chrono::seconds(30), [&]() {
                    return stop_threads.load() ||
                           !owner->transport_.is_connected() ||
                           job->info.status == TransferStatus::Completed ||
                           job->info.status == TransferStatus::Error ||
                           job->cancel_requested;
                });
            }
        }
    }

    void stats_loop() {
        while (!stop_threads.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            if (stop_threads.load()) break;

            bool active = false;
            auto now = std::chrono::steady_clock::now();
            {
                std::lock_guard<std::mutex> lk(mu);
                for (auto& t : transfers) {
                    if (t->info.status == TransferStatus::Transferring) {
                        active = true;
                        double dt = std::chrono::duration<double>(now - t->last_speed_tp).count();
                        if (dt >= 0.2) {
                            // Sliding ~5s window; drop stale history left over from a pause
                            if (!t->speed_samples.empty() &&
                                std::chrono::duration<double>(now - t->speed_samples.back().first).count() > 1.5) {
                                t->reset_speed_window();
                            }
                            if (t->speed_samples.empty()) {
                                t->speed_samples.emplace_back(t->last_speed_tp, t->last_speed_bytes);
                            }
                            t->speed_samples.emplace_back(now, t->info.bytes_done);
                            while (t->speed_samples.size() > 2 &&
                                   std::chrono::duration<double>(now - t->speed_samples.front().first).count() > 5.0) {
                                t->speed_samples.pop_front();
                            }
                            const auto& oldest = t->speed_samples.front();
                            double span = std::chrono::duration<double>(now - oldest.first).count();
                            uint64_t delta = (t->info.bytes_done >= oldest.second)
                                                 ? (t->info.bytes_done - oldest.second)
                                                 : 0;
                            double win_bps = span > 0.0 ? static_cast<double>(delta) / span : 0.0;
                            if (t->info.speed_bps <= 0.0) {
                                t->info.speed_bps = win_bps;
                            } else {
                                t->info.speed_bps = 0.8 * t->info.speed_bps + 0.2 * win_bps;
                            }
                            t->last_speed_bytes = t->info.bytes_done;
                            t->last_speed_tp = now;

                            if (t->info.speed_bps > 1.0 && t->info.total_bytes > t->info.bytes_done) {
                                double raw_eta =
                                    static_cast<double>(t->info.total_bytes - t->info.bytes_done) / t->info.speed_bps;
                                t->eta_smooth = t->eta_smooth < 0.0 ? raw_eta : 0.85 * t->eta_smooth + 0.15 * raw_eta;
                                t->info.eta_seconds = t->eta_smooth;
                            } else {
                                t->info.eta_seconds = 0.0;
                            }
                        }
                    }
                }
            }
            if (active) notify_update();
        }
    }
};

Session::Session() : impl_(std::make_unique<Impl>()) {
    impl_->owner = this;
    impl_->download_dir_utf8 = path_to_utf8(default_download_dir());

    transport_.set_callbacks(
        [this](const std::string& safety, const Endpoint& peer) {
            if (impl_->on_conn) impl_->on_conn(true, safety, peer);
            impl_->tx_cv.notify_all();
        },
        [this](const std::string& /*reason*/) {
            impl_->pause_interrupted_transfers();
            if (impl_->on_conn) impl_->on_conn(false, "", Endpoint{});
        },
        [this](const std::vector<uint8_t>& msg) {
            impl_->handle_control_message(msg);
        },
        [this](const DataChunkView& chunk) {
            {
                std::lock_guard<std::mutex> lk(impl_->rx_mu);
                impl_->rx_queue.push_back(Impl::RxChunk{
                    chunk.transfer_id, chunk.offset,
                    std::vector<uint8_t>(chunk.data, chunk.data + chunk.len)
                });
            }
            impl_->rx_cv.notify_one();
        });

    impl_->rx_thread = std::thread([this]() { impl_->rx_worker_loop(); });
    impl_->tx_thread = std::thread([this]() { impl_->tx_worker_loop(); });
    impl_->stats_thread = std::thread([this]() { impl_->stats_loop(); });
}

Session::~Session() {
    disconnect();
    impl_->stop_threads.store(true);
    impl_->rx_cv.notify_all();
    impl_->tx_cv.notify_all();
    if (impl_->rx_thread.joinable()) impl_->rx_thread.join();
    if (impl_->tx_thread.joinable()) impl_->tx_thread.join();
    if (impl_->stats_thread.joinable()) impl_->stats_thread.join();
}

void Session::set_callbacks(OnTransferUpdateCb on_xfer_update,
                            OnChatCb on_chat,
                            OnConnectionCb on_conn) {
    impl_->on_xfer_update = std::move(on_xfer_update);
    impl_->on_chat = std::move(on_chat);
    impl_->on_conn = std::move(on_conn);
}

void Session::set_download_dir(const std::string& dir_utf8) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->download_dir_utf8 = dir_utf8;
}

std::string Session::download_dir() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->download_dir_utf8;
}

bool Session::generate_local_code(uint16_t preferred_port, bool enable_upnp, bool skip_external_discovery, std::string& out_my_code) {
    if (transport_.is_connected()) disconnect();
    return transport_.generate_code(preferred_port, enable_upnp, skip_external_discovery, out_my_code);
}

bool Session::connect_remote_code(const std::string& remote_code, bool enable_upnp, bool skip_external_discovery, std::string& out_my_code) {
    return transport_.connect_with_code(remote_code, enable_upnp, skip_external_discovery, out_my_code);
}

void Session::disconnect() {
    transport_.stop();
    impl_->pause_interrupted_transfers();
}

TransportStats Session::transport_stats() const {
    return transport_.stats();
}

uint32_t Session::enqueue_file(const std::string& file_path_utf8) {
    fs::path p = path_from_utf8(file_path_utf8);
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) {
        log_err("Not a regular file: " + file_path_utf8);
        return 0;
    }
    uint64_t fsize = fs::file_size(p, ec);
    if (ec) {
        log_err("Failed to get file size: " + file_path_utf8);
        return 0;
    }

    auto t = std::make_shared<Impl::InternalTransfer>();
    uint32_t assigned_id = 0;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        do {
            random_bytes(reinterpret_cast<uint8_t*>(&assigned_id), sizeof(assigned_id));
            assigned_id &= 0x7FFFFFFFu;
        } while (assigned_id == 0 || impl_->find_locked(assigned_id) != nullptr);
        t->info.id = assigned_id;
        t->info.direction = TransferDirection::Outgoing;
        t->info.filename = path_to_utf8(p.filename());
        t->info.local_path = file_path_utf8;
        t->info.total_bytes = fsize;
        t->info.status = TransferStatus::Queued;
        impl_->transfers.push_back(t);
    }
    log_xfer("Queued outgoing file: " + t->info.filename + " (" + std::to_string(fsize) + " bytes)");
    impl_->tx_cv.notify_all();
    impl_->notify_update();
    return assigned_id;
}

bool Session::pause_transfer(uint32_t id) {
    uint64_t rx_off = 0;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto t = impl_->find_locked(id);
        if (!t) return false;
        if (t->info.status == TransferStatus::Queued ||
            t->info.status == TransferStatus::WaitingPeer ||
            t->info.status == TransferStatus::Transferring) {
            t->pause_requested = true;
            t->peer_accepted = false;
            t->info.status = TransferStatus::Paused;
            t->info.speed_bps = 0.0;
            t->info.eta_seconds = -1.0;
            if (t->info.direction == TransferDirection::Incoming) {
                if (t->rx_file.is_open()) { impl_->flush_rx_buffer(*t); t->rx_file.flush(); }
                rx_off = t->rx_contiguous;
            }
            found = true;
            log_xfer("Paused: " + t->info.filename);
        }
    }
    if (!found) return false;
    transport_.cancel_pending_data(id);
    impl_->send_simple_ctrl(kMsgFilePause, id, rx_off);
    impl_->tx_cv.notify_all();
    impl_->notify_update();
    return true;
}

bool Session::resume_transfer(uint32_t id) {
    uint64_t rx_off = 0;
    bool is_rx = false;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto t = impl_->find_locked(id);
        if (!t || t->info.status != TransferStatus::Paused) return false;
        if (t->info.direction == TransferDirection::Incoming) {
            std::string space_msg;
            if (!impl_->disk_space_ok(*t, t->rx_contiguous, space_msg)) {
                t->info.error_msg = space_msg;
                log_warn("Cannot resume " + t->info.filename + ": " + space_msg);
                return false;
            }
            t->info.error_msg.clear();
        }
        t->pause_requested = false;
        if (t->info.direction == TransferDirection::Outgoing) {
            t->peer_accepted = false;
            t->info.status = t->ever_accepted ? TransferStatus::WaitingPeer : TransferStatus::Queued;
            t->last_speed_bytes = t->info.bytes_done;
            t->last_speed_tp = std::chrono::steady_clock::now();
        } else {
            t->info.status = TransferStatus::Transferring;
            t->last_speed_bytes = t->rx_contiguous;
            t->last_speed_tp = std::chrono::steady_clock::now();
            rx_off = t->rx_contiguous;
            is_rx = true;
        }
        found = true;
        log_xfer("Resumed: " + t->info.filename);
    }
    if (!found) return false;
    impl_->send_simple_ctrl(kMsgFileResume, id, is_rx ? rx_off : 0);
    impl_->tx_cv.notify_all();
    impl_->notify_update();
    return true;
}

bool Session::cancel_transfer(uint32_t id) {
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto t = impl_->find_locked(id);
        if (!t) return false;
        if (t->info.status != TransferStatus::Completed && t->info.status != TransferStatus::Cancelled) {
            t->cancel_requested = true;
            t->info.status = TransferStatus::Cancelled;
            t->info.speed_bps = 0.0;
            t->info.eta_seconds = -1.0;
            if (t->rx_file.is_open()) t->rx_file.close();
            if (!t->part_path_utf8.empty()) {
                std::error_code ec;
                fs::remove(path_from_utf8(t->part_path_utf8), ec);
            }
            found = true;
            log_xfer("Cancelled: " + t->info.filename);
        }
    }
    if (!found) return false;
    transport_.cancel_pending_data(id);
    impl_->send_simple_ctrl(kMsgFileCancel, id, 0);
    impl_->tx_cv.notify_all();
    impl_->notify_update();
    return true;
}

bool Session::move_transfer_up(uint32_t id) {
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        for (size_t i = 1; i < impl_->transfers.size(); ++i) {
            if (impl_->transfers[i]->info.id == id &&
                impl_->transfers[i]->info.status == TransferStatus::Queued &&
                impl_->transfers[i - 1]->info.status == TransferStatus::Queued) {
                std::swap(impl_->transfers[i], impl_->transfers[i - 1]);
                break;
            }
        }
    }
    impl_->notify_update();
    return true;
}

bool Session::move_transfer_down(uint32_t id) {
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        for (size_t i = 0; i + 1 < impl_->transfers.size(); ++i) {
            if (impl_->transfers[i]->info.id == id &&
                impl_->transfers[i]->info.status == TransferStatus::Queued &&
                impl_->transfers[i + 1]->info.status == TransferStatus::Queued) {
                std::swap(impl_->transfers[i], impl_->transfers[i + 1]);
                break;
            }
        }
    }
    impl_->notify_update();
    return true;
}

void Session::pause_all() {
    std::vector<uint32_t> ids;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        for (const auto& t : impl_->transfers) {
            if (t->info.status == TransferStatus::Queued ||
                t->info.status == TransferStatus::WaitingPeer ||
                t->info.status == TransferStatus::Transferring) {
                ids.push_back(t->info.id);
            }
        }
    }
    for (uint32_t id : ids) pause_transfer(id);
}

void Session::resume_all() {
    std::vector<uint32_t> ids;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        for (const auto& t : impl_->transfers) {
            if (t->info.status == TransferStatus::Paused) {
                ids.push_back(t->info.id);
            }
        }
    }
    for (uint32_t id : ids) resume_transfer(id);
}

std::vector<TransferInfo> Session::transfers_snapshot() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    std::vector<TransferInfo> out;
    out.reserve(impl_->transfers.size());
    for (const auto& t : impl_->transfers) {
        out.push_back(t->info);
    }
    return out;
}

bool Session::send_chat(const std::string& text_utf8) {
    if (text_utf8.empty() || !transport_.is_connected()) return false;
    std::string clipped = text_utf8.substr(0, 1200);
    std::vector<uint8_t> msg;
    msg.push_back(kMsgChat);
    append_u16(msg, static_cast<uint16_t>(clipped.size()));
    msg.insert(msg.end(), clipped.begin(), clipped.end());
    if (!transport_.send_control(msg)) return false;

    ChatMessage cm;
    cm.timestamp = current_hhmmss();
    cm.from_me = true;
    cm.text = std::move(clipped);
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        impl_->chat_history.push_back(cm);
    }
    if (impl_->on_chat) impl_->on_chat(cm);
    return true;
}

std::vector<ChatMessage> Session::chat_snapshot() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->chat_history;
}

} // namespace dft
