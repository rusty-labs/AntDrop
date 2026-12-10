#include "core/crypto.hpp"
#include "core/log.hpp"
#include "core/net_utils.hpp"
#include "core/session.hpp"
#include "core/token.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <thread>
#include <vector>

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::cerr << "CHECK FAILED at line " << __LINE__ << ": " << #cond << "\n";  \
            std::exit(1);                                                                \
        }                                                                                \
    } while (0)

namespace fs = std::filesystem;

namespace {

std::string path_to_utf8(const fs::path& p) {
    auto u = p.u8string();
    return std::string(reinterpret_cast<const char*>(u.data()), u.size());
}

void test_crypto_ecdh_and_aesgcm() {
    dft::EcdhKeyPair a, b;
    CHECK(a.generate());
    CHECK(b.generate());

    std::array<uint8_t, 16> sid{};
    CHECK(dft::random_bytes(sid.data(), sid.size()));

    dft::SessionKeys ka, kb;
    CHECK(a.derive_session_keys(b.public_key(), sid, true, ka));
    CHECK(b.derive_session_keys(a.public_key(), sid, false, kb));

    CHECK(ka.send_key == kb.recv_key);
    CHECK(ka.recv_key == kb.send_key);
    CHECK(ka.safety_code == kb.safety_code);
    CHECK(ka.safety_code.size() == 7);

    dft::AesGcmCipher enc, dec;
    CHECK(enc.set_key(ka.send_key));
    CHECK(dec.set_key(kb.recv_key));

    const uint8_t nonce[12] = {'A', 'D', 'F', 'T', 1, 0, 0, 0, 0, 0, 0, 0};
    const uint8_t aad[4] = {1, 2, 3, 4};
    const std::string msg = "Secret high-speed file chunk payload!";
    std::vector<uint8_t> ct(msg.size());
    uint8_t tag[16]{};

    CHECK(enc.encrypt(nonce, aad, sizeof(aad),
                       reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                       ct.data(), tag));

    std::vector<uint8_t> pt(msg.size());
    CHECK(dec.decrypt(nonce, aad, sizeof(aad), ct.data(), ct.size(), tag, pt.data()));
    CHECK(std::memcmp(pt.data(), msg.data(), msg.size()) == 0);

    // Tamper test: flipping 1 bit must fail GCM authentication
    ct[0] ^= 0x01;
    CHECK(!dec.decrypt(nonce, aad, sizeof(aad), ct.data(), ct.size(), tag, pt.data()));
    std::cout << "[PASS] test_crypto_ecdh_and_aesgcm\n";
}

void test_stun_rfc5389_codec() {
    const uint8_t tx_id[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    auto req = dft::build_stun_binding_request(tx_id);
    CHECK(req.size() == 20);
    CHECK(req[0] == 0x00 && req[1] == 0x01);

    // Construct RFC 5389 Binding Success response with XOR-MAPPED-ADDRESS 203.0.113.5:51420
    // Magic cookie = 0x2112A442
    // Port 51420 (0xC8DC) ^ 0x2112 = 0xE9CE
    // IP 203.0.113.5 (0xCB007105) ^ 0x2112A442 = 0xEA12D547
    std::vector<uint8_t> resp = {
        0x01, 0x01, // Binding Success
        0x00, 0x0C, // Length = 12
        0x21, 0x12, 0xA4, 0x42, // Magic cookie
        1,2,3,4,5,6,7,8,9,10,11,12, // Tx ID
        0x00, 0x20, // XOR-MAPPED-ADDRESS
        0x00, 0x08, // Attr len = 8
        0x00, 0x01, // IPv4
        0xE9, 0xCE, // XOR port
        0xEA, 0x12, 0xD5, 0x47 // XOR IP
    };
    dft::Endpoint mapped;
    CHECK(dft::parse_stun_binding_response(resp.data(), resp.size(), tx_id, mapped));
    CHECK(mapped.ip == "203.0.113.5");
    CHECK(mapped.port == 51420);

    // Wrong tx_id must fail
    const uint8_t wrong_tx[12] = {0};
    CHECK(!dft::parse_stun_binding_response(resp.data(), resp.size(), wrong_tx, mapped));
    std::cout << "[PASS] test_stun_rfc5389_codec\n";
}

void test_connection_code_roundtrip() {
    dft::ConnectionCode c;
    for (int i = 0; i < 64; ++i) c.pub_key[i] = static_cast<uint8_t>(i * 3);
    c.candidates.push_back({"192.168.1.50", 51234});
    c.candidates.push_back({"203.0.113.99", 40001});

    std::string encoded = dft::encode_connection_code(c);
    CHECK(encoded.rfind("DFT1-", 0) == 0);

    dft::ConnectionCode decoded;
    CHECK(dft::decode_connection_code("  " + encoded + "\n", decoded));
    CHECK(decoded.pub_key == c.pub_key);
    CHECK(decoded.candidates.size() == 2);
    CHECK(decoded.candidates[0].ip == "192.168.1.50" && decoded.candidates[0].port == 51234);
    CHECK(decoded.candidates[1].ip == "203.0.113.99" && decoded.candidates[1].port == 40001);

    // Keep candidates beyond the old 16-address limit, including late public endpoints.
    dft::ConnectionCode many;
    for (int i = 0; i < 254; ++i) {
        many.candidates.push_back({"192.0.2." + std::to_string(i + 1), 51234});
    }
    many.candidates.push_back({"203.0.113.99", 40001});
    many.candidates.push_back(many.candidates.front());
    std::string many_encoded = dft::encode_connection_code(many);
    CHECK(!many_encoded.empty());
    dft::ConnectionCode many_decoded;
    CHECK(dft::decode_connection_code(many_encoded, many_decoded));
    CHECK(many_decoded.candidates.size() == 255);
    CHECK(many_decoded.candidates.back() == many.candidates[254]);
    many.candidates.push_back({"198.51.100.1", 40002});
    CHECK(dft::encode_connection_code(many).empty());

    // Corrupted CRC / payload must fail
    std::string bad = encoded;
    bad[10] = (bad[10] == 'A') ? 'B' : 'A';
    CHECK(!dft::decode_connection_code(bad, decoded));

    // Also verify 1-step direct connect (only host generates code, remote connects)
    dft::Session host, joiner;
    std::string host_code, auto_joiner_code;
    CHECK(host.generate_local_code(0, false, true, host_code));
    CHECK(joiner.connect_remote_code(host_code, false, true, auto_joiner_code));
    auto end = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < end && !(host.is_connected() && joiner.is_connected())) {
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    CHECK(host.is_connected() && joiner.is_connected());
    CHECK(host.transport_stats().safety_code == joiner.transport_stats().safety_code);
    host.disconnect();
    joiner.disconnect();

    std::cout << "[PASS] test_connection_code_roundtrip\n";
}

void test_p2p_transfer_queue_pause_resume_loss_and_chat() {
    fs::path tmp = fs::temp_directory_path() / "dft_test_workspace";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp / "src");
    fs::create_directories(tmp / "dst");

    auto make_random_file = [](const fs::path& p, size_t size_bytes, uint32_t seed) {
        std::ofstream ofs(p, std::ios::binary);
        std::mt19937 rng(seed);
        std::vector<uint8_t> buf(64 * 1024);
        size_t rem = size_bytes;
        while (rem > 0) {
            size_t chunk = std::min(rem, buf.size());
            for (size_t i = 0; i < chunk; i += 4) {
                uint32_t v = rng();
                std::memcpy(&buf[i], &v, std::min<size_t>(4, chunk - i));
            }
            ofs.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(chunk));
            rem -= chunk;
        }
    };

    auto file_sha256 = [](const fs::path& p) {
        std::ifstream ifs(p, std::ios::binary);
        CHECK(ifs.is_open());
        dft::Sha256 h;
        CHECK(h.init());
        std::vector<uint8_t> buf(64 * 1024);
        while (ifs) {
            ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            std::streamsize got = ifs.gcount();
            if (got > 0) h.update(buf.data(), static_cast<size_t>(got));
        }
        std::array<uint8_t, 32> out{};
        CHECK(h.finish(out));
        return out;
    };

    fs::path f1 = tmp / "src" / "large_test_12mb.bin";
    fs::path f2 = tmp / "src" / "second_queued_3mb.bin";
    make_random_file(f1, 12 * 1024 * 1024 + 137, 1001);
    make_random_file(f2, 3 * 1024 * 1024 + 77, 2002);

    dft::Session localClient;
    dft::Session remoteClient;
    remoteClient.set_download_dir(path_to_utf8(tmp / "dst"));

    // Simulate 2% UDP packet loss on both sides to verify SACK + retransmission
    localClient.set_test_drop_rate(0.02);
    remoteClient.set_test_drop_rate(0.02);

    // Both clients generate their single code and paste the other's code (mutual NAT punch)
    std::string local_code, remote_code, unused_code;
    CHECK(localClient.generate_local_code(0, false, true, local_code));
    CHECK(remoteClient.generate_local_code(0, false, true, remote_code));
    CHECK(localClient.connect_remote_code(remote_code, false, true, unused_code));
    CHECK(remoteClient.connect_remote_code(local_code, false, true, unused_code));

    auto wait_until = [](auto pred, int timeout_ms) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < end) {
            if (pred()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return pred();
    };

    CHECK(wait_until([&]() { return localClient.is_connected() && remoteClient.is_connected(); }, 5000));
    CHECK(localClient.transport_stats().safety_code == remoteClient.transport_stats().safety_code);

    // Chat exchange
    CHECK(localClient.send_chat("Hello from Local!"));
    CHECK(remoteClient.send_chat("Hello from Remote Client!"));
    CHECK(wait_until([&]() {
        return localClient.chat_snapshot().size() >= 2 && remoteClient.chat_snapshot().size() >= 2;
    }, 3000));

    // Enqueue 2 files on localClient
    uint32_t id1 = localClient.enqueue_file(path_to_utf8(f1));
    uint32_t id2 = localClient.enqueue_file(path_to_utf8(f2));
    CHECK(id1 > 0 && id2 > 0);

    // Wait until f1 is actively transferring (> 1 MB), then Pause and Resume
    CHECK(wait_until([&]() {
        auto xs = localClient.transfers_snapshot();
        return !xs.empty() && xs[0].bytes_done > 1024 * 1024;
    }, 10000));

    CHECK(localClient.pause_transfer(id1));
    CHECK(wait_until([&]() {
        auto xs = localClient.transfers_snapshot();
        auto ys = remoteClient.transfers_snapshot();
        return !xs.empty() && xs[0].status == dft::TransferStatus::Paused &&
               !ys.empty() && ys[0].status == dft::TransferStatus::Paused;
    }, 4000));

    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    CHECK(localClient.resume_transfer(id1));

    // Wait for both files to complete & verify SHA-256
    CHECK(wait_until([&]() {
        auto xs = localClient.transfers_snapshot();
        return xs.size() == 2 &&
               xs[0].status == dft::TransferStatus::Completed &&
               xs[1].status == dft::TransferStatus::Completed;
    }, 30000));

    CHECK(wait_until([&]() {
        auto ys = remoteClient.transfers_snapshot();
        return ys.size() == 2 &&
               ys[0].status == dft::TransferStatus::Completed &&
               ys[1].status == dft::TransferStatus::Completed;
    }, 5000));

    CHECK(file_sha256(f1) == file_sha256(tmp / "dst" / "large_test_12mb.bin"));
    CHECK(file_sha256(f2) == file_sha256(tmp / "dst" / "second_queued_3mb.bin"));

    localClient.disconnect();
    remoteClient.disconnect();
    fs::remove_all(tmp, ec);
    std::cout << "[PASS] test_p2p_transfer_queue_pause_resume_loss_and_chat\n";
}

void test_reconnect_resends_existing_partial() {
    fs::path tmp = fs::temp_directory_path() / "dft_reconnect_test";
    fs::create_directories(tmp / "src");
    fs::create_directories(tmp / "dst");
    fs::path source = tmp / "src" / "resume.bin";
    {
        std::ofstream out(source, std::ios::binary);
        std::vector<char> data(65536);
        std::mt19937 rng(4711);
        for (auto& byte : data) byte = static_cast<char>(rng());
        for (int i = 0; i < 512; ++i) out.write(data.data(), data.size());
        CHECK(out.good());
    }

    auto wait_until = [](auto predicate, int timeout_ms) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            if (predicate()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return predicate();
    };
    auto connected = [&](dft::Session& sender, dft::Session& receiver) {
        std::string code, reply;
        CHECK(receiver.generate_local_code(0, false, true, code));
        CHECK(sender.connect_remote_code(code, false, true, reply));
        CHECK(wait_until([&] { return sender.is_connected() && receiver.is_connected(); }, 5000));
    };
    auto same_file = [](const fs::path& a, const fs::path& b) {
        if (fs::file_size(a) != fs::file_size(b)) return false;
        std::ifstream left(a, std::ios::binary), right(b, std::ios::binary);
        std::vector<char> x(65536), y(65536);
        while (left && right) {
            left.read(x.data(), x.size());
            right.read(y.data(), y.size());
            if (left.gcount() != right.gcount() ||
                !std::equal(x.begin(), x.begin() + left.gcount(), y.begin())) return false;
        }
        return left.eof() && right.eof();
    };

    dft::Session sender, receiver;
    receiver.set_download_dir(path_to_utf8(tmp / "dst"));
    sender.set_test_drop_rate(0.20);
    receiver.set_test_drop_rate(0.20);
    connected(sender, receiver);
    CHECK(sender.enqueue_file(path_to_utf8(source)) != 0);
    CHECK(wait_until([&] {
        auto transfers = receiver.transfers_snapshot();
        return !transfers.empty() && transfers[0].bytes_done >= 65536 &&
               transfers[0].bytes_done < transfers[0].total_bytes;
    }, 15000));
    sender.disconnect();
    receiver.disconnect();
    CHECK(sender.transfers_snapshot().size() == 1);
    CHECK(receiver.transfers_snapshot().size() == 1);
    CHECK(sender.transfers_snapshot()[0].status == dft::TransferStatus::Paused);
    CHECK(receiver.transfers_snapshot()[0].status == dft::TransferStatus::Paused);
    fs::path partial = tmp / "dst" / "resume.bin.dftpart";
    CHECK(fs::exists(partial));
    uint64_t partial_size = fs::file_size(partial);
    CHECK(partial_size > 0 && partial_size < fs::file_size(source));

    sender.set_test_drop_rate(0.0);
    receiver.set_test_drop_rate(0.0);
    dft::Logger::instance().clear();
    connected(sender, receiver);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(sender.transfers_snapshot().size() == 1);
    CHECK(receiver.transfers_snapshot().size() == 1);
    CHECK(sender.transfers_snapshot()[0].status == dft::TransferStatus::Paused);
    CHECK(sender.enqueue_file(path_to_utf8(source)) != 0);
    CHECK(wait_until([&] {
        auto transfers = receiver.transfers_snapshot();
        return transfers.size() == 2 && transfers[1].status == dft::TransferStatus::Completed;
    }, 60000));
    bool saw_resume = false;
    bool saw_mismatch = false;
    for (const auto& entry : dft::Logger::instance().snapshot()) {
        if (entry.message.find("attempting resume at " + std::to_string(partial_size)) != std::string::npos) {
            saw_resume = true;
        }
        if (entry.message.find("Partial file prefix mismatch") != std::string::npos) saw_mismatch = true;
    }
    CHECK(saw_resume);
    CHECK(!saw_mismatch);
    CHECK(same_file(source, tmp / "dst" / "resume.bin"));

    fs::path other = tmp / "src" / "mismatch.bin";
    {
        std::ifstream in(source, std::ios::binary);
        std::ofstream out(other, std::ios::binary);
        std::vector<char> bytes(1024 * 1024);
        in.read(bytes.data(), bytes.size());
        CHECK(in.gcount() == static_cast<std::streamsize>(bytes.size()));
        out.write(bytes.data(), bytes.size());
        CHECK(out.good());
    }
    {
        std::ofstream out(tmp / "dst" / "mismatch.bin.dftpart", std::ios::binary);
        std::vector<char> wrong(32768, '\0');
        out.write(wrong.data(), wrong.size());
        CHECK(out.good());
    }
    dft::Logger::instance().clear();
    CHECK(sender.enqueue_file(path_to_utf8(other)) != 0);
    CHECK(wait_until([&] {
        auto transfers = receiver.transfers_snapshot();
        return transfers.size() == 3 && transfers[2].status == dft::TransferStatus::Completed;
    }, 30000));
    saw_mismatch = false;
    for (const auto& entry : dft::Logger::instance().snapshot()) {
        if (entry.message.find("Partial file prefix mismatch for mismatch.bin") != std::string::npos) {
            saw_mismatch = true;
        }
    }
    CHECK(saw_mismatch);
    CHECK(same_file(other, tmp / "dst" / "mismatch.bin"));

    fs::path complete = tmp / "src" / "full-partial.bin";
    fs::copy_file(other, complete);
    fs::copy_file(other, tmp / "dst" / "full-partial.bin.dftpart");
    dft::Logger::instance().clear();
    CHECK(sender.enqueue_file(path_to_utf8(complete)) != 0);
    CHECK(wait_until([&] {
        auto transfers = receiver.transfers_snapshot();
        return transfers.size() == 4 && transfers[3].status == dft::TransferStatus::Completed;
    }, 30000));
    saw_resume = false;
    for (const auto& entry : dft::Logger::instance().snapshot()) {
        if (entry.message.find("attempting resume at " + std::to_string(fs::file_size(complete))) != std::string::npos) {
            saw_resume = true;
        }
    }
    CHECK(saw_resume);
    CHECK(same_file(complete, tmp / "dst" / "full-partial.bin"));
    sender.disconnect();
    receiver.disconnect();

    fs::path after_restart = tmp / "src" / "after-restart.bin";
    fs::copy_file(other, after_restart);
    {
        std::ifstream in(after_restart, std::ios::binary);
        std::ofstream out(tmp / "dst" / "after-restart.bin.dftpart", std::ios::binary);
        std::vector<char> prefix(32768);
        in.read(prefix.data(), prefix.size());
        CHECK(in.gcount() == static_cast<std::streamsize>(prefix.size()));
        out.write(prefix.data(), prefix.size());
        CHECK(out.good());
    }
    {
        dft::Session fresh_sender, fresh_receiver;
        fresh_receiver.set_download_dir(path_to_utf8(tmp / "dst"));
        connected(fresh_sender, fresh_receiver);
        CHECK(fresh_sender.transfers_snapshot().empty());
        CHECK(fresh_receiver.transfers_snapshot().empty());
        dft::Logger::instance().clear();
        CHECK(fresh_sender.enqueue_file(path_to_utf8(after_restart)) != 0);
        CHECK(wait_until([&] {
            auto transfers = fresh_receiver.transfers_snapshot();
            return transfers.size() == 1 && transfers[0].status == dft::TransferStatus::Completed;
        }, 30000));
        saw_resume = false;
        for (const auto& entry : dft::Logger::instance().snapshot()) {
            if (entry.message.find("attempting resume at 32768") != std::string::npos) saw_resume = true;
        }
        CHECK(saw_resume);
        CHECK(same_file(after_restart, tmp / "dst" / "after-restart.bin"));
        fresh_sender.disconnect();
        fresh_receiver.disconnect();
    }
    std::error_code ec;
    fs::remove_all(tmp, ec);
    CHECK(!ec);
    std::cout << "[PASS] test_reconnect_resends_existing_partial\n";
}

} // namespace

int main() {
    test_crypto_ecdh_and_aesgcm();
    test_stun_rfc5389_codec();
    test_connection_code_roundtrip();
    test_p2p_transfer_queue_pause_resume_loss_and_chat();
    test_reconnect_resends_existing_partial();
    std::cout << "All DirectFileTransfer tests passed!\n";
    return 0;
}
