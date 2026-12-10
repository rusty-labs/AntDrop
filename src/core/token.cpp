#include "core/token.hpp"
#include "core/log.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>

namespace dft {

namespace {

const char kB64Url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string base64url_encode(const std::vector<uint8_t>& in) {
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i < in.size()) {
        uint32_t a = in[i++];
        uint32_t b = (i < in.size()) ? in[i++] : 0;
        uint32_t c = (i < in.size()) ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;

        out.push_back(kB64Url[(triple >> 18) & 0x3F]);
        out.push_back(kB64Url[(triple >> 12) & 0x3F]);
        out.push_back(kB64Url[(triple >> 6) & 0x3F]);
        out.push_back(kB64Url[triple & 0x3F]);
    }
    size_t mod = in.size() % 3;
    if (mod == 1) {
        out.pop_back();
        out.pop_back();
    } else if (mod == 2) {
        out.pop_back();
    }
    return out;
}

int b64url_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

bool base64url_decode(const std::string& in, std::vector<uint8_t>& out) {
    out.clear();
    if (in.empty()) return false;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=') break;
        int v = b64url_val(c);
        if (v < 0) return false;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return true;
}

uint32_t crc32_compute(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int j = 0; j < 8; ++j) {
            crc = (crc >> 1) ^ (0xEDB88320u & (~(crc & 1u) + 1u));
        }
    }
    return ~crc;
}

} // namespace

std::string encode_connection_code(const ConnectionCode& code) {
    std::vector<uint8_t> raw;
    raw.reserve(1 + kPubKeyBytes + 1 + code.candidates.size() * 6 + 4);
    raw.push_back(code.version);
    raw.insert(raw.end(), code.pub_key.begin(), code.pub_key.end());

    std::vector<Endpoint> valid;
    for (const auto& ep : code.candidates) {
        in_addr a{};
        if (ep.port > 0 && inet_pton(AF_INET, ep.ip.c_str(), &a) == 1) {
            if (std::find(valid.begin(), valid.end(), ep) == valid.end()) {
                valid.push_back(ep);
                if (valid.size() > std::numeric_limits<uint8_t>::max()) {
                    log_err("Cannot encode connection code: more than 255 unique candidates");
                    return {};
                }
            }
        }
    }
    raw.push_back(static_cast<uint8_t>(valid.size()));
    for (const auto& ep : valid) {
        in_addr a{};
        inet_pton(AF_INET, ep.ip.c_str(), &a);
        const uint8_t* ip_bytes = reinterpret_cast<const uint8_t*>(&a.s_addr);
        raw.insert(raw.end(), ip_bytes, ip_bytes + 4);
        raw.push_back(static_cast<uint8_t>(ep.port >> 8));
        raw.push_back(static_cast<uint8_t>(ep.port & 0xFF));
    }

    uint32_t crc = crc32_compute(raw.data(), raw.size());
    raw.push_back(static_cast<uint8_t>((crc >> 24) & 0xFF));
    raw.push_back(static_cast<uint8_t>((crc >> 16) & 0xFF));
    raw.push_back(static_cast<uint8_t>((crc >> 8) & 0xFF));
    raw.push_back(static_cast<uint8_t>(crc & 0xFF));

    return "DFT1-" + base64url_encode(raw);
}

bool decode_connection_code(const std::string& text, ConnectionCode& out) {
    std::string trimmed;
    trimmed.reserve(text.size());
    for (char c : text) {
        if (!std::isspace(static_cast<unsigned char>(c))) {
            trimmed.push_back(c);
        }
    }

    if (trimmed.rfind("DFT1-", 0) != 0) return false;
    std::string payload_b64 = trimmed.substr(5);

    std::vector<uint8_t> raw;
    if (!base64url_decode(payload_b64, raw)) return false;

    constexpr size_t kMinSize = 1 + kPubKeyBytes + 1 + 4;
    if (raw.size() < kMinSize) return false;

    size_t data_len = raw.size() - 4;
    uint32_t expected_crc = (static_cast<uint32_t>(raw[data_len]) << 24) |
                            (static_cast<uint32_t>(raw[data_len + 1]) << 16) |
                            (static_cast<uint32_t>(raw[data_len + 2]) << 8) |
                            static_cast<uint32_t>(raw[data_len + 3]);
    if (crc32_compute(raw.data(), data_len) != expected_crc) return false;

    size_t pos = 0;
    out.version = raw[pos++];
    if (out.version != 2) return false;

    std::memcpy(out.pub_key.data(), &raw[pos], kPubKeyBytes);
    pos += kPubKeyBytes;

    uint8_t count = raw[pos++];
    if (pos + static_cast<size_t>(count) * 6 != data_len) return false;

    out.candidates.clear();
    out.candidates.reserve(count);
    for (uint8_t i = 0; i < count; ++i) {
        in_addr a{};
        std::memcpy(&a.s_addr, &raw[pos], 4);
        pos += 4;
        uint16_t port = static_cast<uint16_t>((raw[pos] << 8) | raw[pos + 1]);
        pos += 2;
        char ip[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &a, ip, sizeof(ip))) {
            out.candidates.push_back(Endpoint{ip, port});
        }
    }
    return true;
}

std::array<uint8_t, 16> compute_transcript_id(const std::array<uint8_t, kPubKeyBytes>& pub_a,
                                              const std::array<uint8_t, kPubKeyBytes>& pub_b) {
    std::vector<uint8_t> buf;
    buf.reserve(4 + kPubKeyBytes * 2);
    const char tag[] = "DFT1";
    buf.insert(buf.end(), tag, tag + 4);
    if (std::memcmp(pub_a.data(), pub_b.data(), kPubKeyBytes) <= 0) {
        buf.insert(buf.end(), pub_a.begin(), pub_a.end());
        buf.insert(buf.end(), pub_b.begin(), pub_b.end());
    } else {
        buf.insert(buf.end(), pub_b.begin(), pub_b.end());
        buf.insert(buf.end(), pub_a.begin(), pub_a.end());
    }
    std::array<uint8_t, kSha256Bytes> hash{};
    sha256_once(buf.data(), buf.size(), hash);
    std::array<uint8_t, 16> tid{};
    std::memcpy(tid.data(), hash.data(), 16);
    return tid;
}

} // namespace dft
