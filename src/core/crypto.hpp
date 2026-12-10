#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace dft {

// Uncompressed P-256 point in BCRYPT_ECCPUBLIC_BLOB format: 64 bytes (X || Y)
constexpr size_t kPubKeyBytes = 64;
constexpr size_t kAesKeyBytes = 32;
constexpr size_t kGcmNonceBytes = 12;
constexpr size_t kGcmTagBytes = 16;
constexpr size_t kSha256Bytes = 32;

struct SessionKeys {
    std::array<uint8_t, kAesKeyBytes> send_key{};
    std::array<uint8_t, kAesKeyBytes> recv_key{};
    std::string safety_code; // 6-digit SAS code for visual MITM verification
};

class EcdhKeyPair {
public:
    EcdhKeyPair();
    ~EcdhKeyPair();

    EcdhKeyPair(const EcdhKeyPair&) = delete;
    EcdhKeyPair& operator=(const EcdhKeyPair&) = delete;
    EcdhKeyPair(EcdhKeyPair&&) noexcept;
    EcdhKeyPair& operator=(EcdhKeyPair&&) noexcept;

    bool generate();
    const std::array<uint8_t, kPubKeyBytes>& public_key() const { return pub_bytes_; }

    // Derive directional AES-256-GCM keys + safety code.
    // is_initiator determines which key is send vs recv so both peers match.
    bool derive_session_keys(const std::array<uint8_t, kPubKeyBytes>& peer_pub,
                             const std::array<uint8_t, 16>& session_id,
                             bool is_initiator,
                             SessionKeys& out) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::array<uint8_t, kPubKeyBytes> pub_bytes_{};
};

// Reusable AES-256-GCM cipher context (thread-confined or externally synchronized).
class AesGcmCipher {
public:
    AesGcmCipher();
    ~AesGcmCipher();

    AesGcmCipher(const AesGcmCipher&) = delete;
    AesGcmCipher& operator=(const AesGcmCipher&) = delete;
    AesGcmCipher(AesGcmCipher&&) noexcept;
    AesGcmCipher& operator=(AesGcmCipher&&) noexcept;

    bool set_key(const std::array<uint8_t, kAesKeyBytes>& key);

    // Encrypts plaintext -> ciphertext (same length as plaintext) + 16-byte tag.
    bool encrypt(const uint8_t nonce[kGcmNonceBytes],
                 const uint8_t* aad, size_t aad_len,
                 const uint8_t* plaintext, size_t pt_len,
                 uint8_t* ciphertext,
                 uint8_t tag[kGcmTagBytes]) const;

    // Decrypts and authenticates ciphertext + 16-byte tag -> plaintext.
    bool decrypt(const uint8_t nonce[kGcmNonceBytes],
                 const uint8_t* aad, size_t aad_len,
                 const uint8_t* ciphertext, size_t ct_len,
                 const uint8_t tag[kGcmTagBytes],
                 uint8_t* plaintext) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Incremental SHA-256 hasher for large files.
class Sha256 {
public:
    Sha256();
    ~Sha256();

    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    bool init();
    bool update(const uint8_t* data, size_t len);
    bool finish(std::array<uint8_t, kSha256Bytes>& out);

    static std::string to_hex(const std::array<uint8_t, kSha256Bytes>& digest);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

bool random_bytes(uint8_t* out, size_t len);
bool sha256_once(const uint8_t* data, size_t len, std::array<uint8_t, kSha256Bytes>& out);
bool hmac_sha256(const uint8_t* key, size_t key_len,
                 const uint8_t* data, size_t data_len,
                 std::array<uint8_t, kSha256Bytes>& out);

} // namespace dft
