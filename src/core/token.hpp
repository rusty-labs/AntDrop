#pragma once

#include "core/crypto.hpp"
#include "core/net_utils.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace dft {

struct ConnectionCode {
    uint8_t version = 2;
    std::array<uint8_t, kPubKeyBytes> pub_key{};
    std::vector<Endpoint> candidates;
};

// Encodes connection code as DFT1-<base64url>, or returns empty if too many candidates.
std::string encode_connection_code(const ConnectionCode& code);

// Decodes connection code (ignores surrounding whitespace/newlines).
bool decode_connection_code(const std::string& text, ConnectionCode& out);

// Computes canonical 16-byte session transcript ID from two public keys.
std::array<uint8_t, 16> compute_transcript_id(const std::array<uint8_t, kPubKeyBytes>& pub_a,
                                              const std::array<uint8_t, kPubKeyBytes>& pub_b);

} // namespace dft
