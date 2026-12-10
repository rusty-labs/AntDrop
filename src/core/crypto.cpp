#include "core/crypto.hpp"
#include "core/log.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace dft {

namespace {

bool nt_ok(NTSTATUS s) {
    return s >= 0;
}

bool hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* salt, size_t salt_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* okm, size_t okm_len) {
    std::array<uint8_t, kSha256Bytes> prk{};
    if (!hmac_sha256(salt, salt_len, ikm, ikm_len, prk)) return false;

    std::array<uint8_t, kSha256Bytes> t{};
    size_t t_len = 0;
    size_t offset = 0;
    uint8_t counter = 1;

    std::vector<uint8_t> buf;
    buf.reserve(kSha256Bytes + info_len + 1);

    while (offset < okm_len) {
        buf.clear();
        if (t_len > 0) buf.insert(buf.end(), t.begin(), t.begin() + t_len);
        if (info && info_len > 0) buf.insert(buf.end(), info, info + info_len);
        buf.push_back(counter++);

        if (!hmac_sha256(prk.data(), prk.size(), buf.data(), buf.size(), t)) return false;
        t_len = kSha256Bytes;
        size_t take = std::min(okm_len - offset, kSha256Bytes);
        std::memcpy(okm + offset, t.data(), take);
        offset += take;
    }
    return true;
}

} // namespace

// ---------------- EcdhKeyPair ----------------

struct EcdhKeyPair::Impl {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;

    ~Impl() {
        if (key) BCryptDestroyKey(key);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
};

EcdhKeyPair::EcdhKeyPair() : impl_(std::make_unique<Impl>()) {}
EcdhKeyPair::~EcdhKeyPair() = default;
EcdhKeyPair::EcdhKeyPair(EcdhKeyPair&&) noexcept = default;
EcdhKeyPair& EcdhKeyPair::operator=(EcdhKeyPair&&) noexcept = default;

bool EcdhKeyPair::generate() {
    impl_ = std::make_unique<Impl>();
    if (!nt_ok(BCryptOpenAlgorithmProvider(&impl_->alg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0))) {
        log_err("BCryptOpenAlgorithmProvider(ECDH_P256) failed");
        return false;
    }
    if (!nt_ok(BCryptGenerateKeyPair(impl_->alg, &impl_->key, 256, 0))) {
        log_err("BCryptGenerateKeyPair failed");
        return false;
    }
    if (!nt_ok(BCryptFinalizeKeyPair(impl_->key, 0))) {
        log_err("BCryptFinalizeKeyPair failed");
        return false;
    }

    ULONG cb = 0;
    if (!nt_ok(BCryptExportKey(impl_->key, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb, 0))) {
        return false;
    }
    std::vector<uint8_t> blob(cb);
    if (!nt_ok(BCryptExportKey(impl_->key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), cb, &cb, 0))) {
        return false;
    }
    if (cb < sizeof(BCRYPT_ECCKEY_BLOB) + kPubKeyBytes) return false;
    auto* hdr = reinterpret_cast<const BCRYPT_ECCKEY_BLOB*>(blob.data());
    if (hdr->cbKey != 32) return false;
    std::memcpy(pub_bytes_.data(), blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), kPubKeyBytes);
    return true;
}

bool EcdhKeyPair::derive_session_keys(const std::array<uint8_t, kPubKeyBytes>& peer_pub,
                                      const std::array<uint8_t, 16>& session_id,
                                      bool is_initiator,
                                      SessionKeys& out) const {
    if (!impl_ || !impl_->alg || !impl_->key) return false;

    std::vector<uint8_t> peer_blob(sizeof(BCRYPT_ECCKEY_BLOB) + kPubKeyBytes);
    auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(peer_blob.data());
    hdr->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    std::memcpy(peer_blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), peer_pub.data(), kPubKeyBytes);

    BCRYPT_KEY_HANDLE peer_key = nullptr;
    if (!nt_ok(BCryptImportKeyPair(impl_->alg, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                                   &peer_key, peer_blob.data(),
                                   static_cast<ULONG>(peer_blob.size()), 0))) {
        log_err("BCryptImportKeyPair(peer) failed");
        return false;
    }

    BCRYPT_SECRET_HANDLE secret = nullptr;
    NTSTATUS st = BCryptSecretAgreement(impl_->key, peer_key, &secret, 0);
    BCryptDestroyKey(peer_key);
    if (!nt_ok(st)) {
        log_err("BCryptSecretAgreement failed");
        return false;
    }

    // Derive raw shared secret via SHA-256 KDF with empty params (or raw hash)
    std::array<uint8_t, 32> raw_secret{};
    ULONG cb = 0;
    BCryptBufferDesc desc{};
    BCryptBuffer buf{};
    buf.BufferType = KDF_HASH_ALGORITHM;
    wchar_t sha_alg[] = L"SHA256";
    buf.pvBuffer = sha_alg;
    buf.cbBuffer = sizeof(sha_alg);
    desc.ulVersion = BCRYPTBUFFER_VERSION;
    desc.cBuffers = 1;
    desc.pBuffers = &buf;

    st = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &desc,
                         raw_secret.data(), static_cast<ULONG>(raw_secret.size()), &cb, 0);
    BCryptDestroySecret(secret);
    if (!nt_ok(st) || cb != 32) {
        log_err("BCryptDeriveKey failed");
        return false;
    }

    // Transcript bind both public keys in canonical order + session_id
    std::vector<uint8_t> salt;
    salt.insert(salt.end(), session_id.begin(), session_id.end());
    if (std::memcmp(pub_bytes_.data(), peer_pub.data(), kPubKeyBytes) <= 0) {
        salt.insert(salt.end(), pub_bytes_.begin(), pub_bytes_.end());
        salt.insert(salt.end(), peer_pub.begin(), peer_pub.end());
    } else {
        salt.insert(salt.end(), peer_pub.begin(), peer_pub.end());
        salt.insert(salt.end(), pub_bytes_.begin(), pub_bytes_.end());
    }

    const char info[] = "DFT1-AES256-GCM-KEYS";
    std::array<uint8_t, 68> okm{}; // 32B keyA->B + 32B keyB->A + 4B SAS
    if (!hkdf_sha256(raw_secret.data(), raw_secret.size(),
                     salt.data(), salt.size(),
                     reinterpret_cast<const uint8_t*>(info), sizeof(info) - 1,
                     okm.data(), okm.size())) {
        return false;
    }

    if (is_initiator) {
        std::memcpy(out.send_key.data(), okm.data(), 32);
        std::memcpy(out.recv_key.data(), okm.data() + 32, 32);
    } else {
        std::memcpy(out.recv_key.data(), okm.data(), 32);
        std::memcpy(out.send_key.data(), okm.data() + 32, 32);
    }

    uint32_t sas_val = (static_cast<uint32_t>(okm[64]) << 24) |
                       (static_cast<uint32_t>(okm[65]) << 16) |
                       (static_cast<uint32_t>(okm[66]) << 8) |
                       static_cast<uint32_t>(okm[67]);
    sas_val %= 1000000;
    char sas_buf[16];
    std::snprintf(sas_buf, sizeof(sas_buf), "%03u-%03u", sas_val / 1000, sas_val % 1000);
    out.safety_code = sas_buf;

    SecureZeroMemory(raw_secret.data(), raw_secret.size());
    SecureZeroMemory(okm.data(), okm.size());
    return true;
}

// ---------------- AesGcmCipher ----------------

struct AesGcmCipher::Impl {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;

    ~Impl() {
        if (key) BCryptDestroyKey(key);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
};

AesGcmCipher::AesGcmCipher() : impl_(std::make_unique<Impl>()) {}
AesGcmCipher::~AesGcmCipher() = default;
AesGcmCipher::AesGcmCipher(AesGcmCipher&&) noexcept = default;
AesGcmCipher& AesGcmCipher::operator=(AesGcmCipher&&) noexcept = default;

bool AesGcmCipher::set_key(const std::array<uint8_t, kAesKeyBytes>& key) {
    impl_ = std::make_unique<Impl>();
    if (!nt_ok(BCryptOpenAlgorithmProvider(&impl_->alg, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
        return false;
    }
    if (!nt_ok(BCryptSetProperty(impl_->alg, BCRYPT_CHAINING_MODE,
                                 reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                 sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
        return false;
    }
    if (!nt_ok(BCryptGenerateSymmetricKey(impl_->alg, &impl_->key, nullptr, 0,
                                          const_cast<PUCHAR>(key.data()),
                                          static_cast<ULONG>(key.size()), 0))) {
        return false;
    }
    return true;
}

bool AesGcmCipher::encrypt(const uint8_t nonce[kGcmNonceBytes],
                           const uint8_t* aad, size_t aad_len,
                           const uint8_t* plaintext, size_t pt_len,
                           uint8_t* ciphertext,
                           uint8_t tag[kGcmTagBytes]) const {
    if (!impl_ || !impl_->key) return false;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
    BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
    auth_info.pbNonce = const_cast<PUCHAR>(nonce);
    auth_info.cbNonce = kGcmNonceBytes;
    auth_info.pbAuthData = const_cast<PUCHAR>(aad);
    auth_info.cbAuthData = static_cast<ULONG>(aad_len);
    auth_info.pbTag = tag;
    auth_info.cbTag = kGcmTagBytes;

    ULONG cb_out = 0;
    NTSTATUS st = BCryptEncrypt(impl_->key,
                                const_cast<PUCHAR>(plaintext), static_cast<ULONG>(pt_len),
                                &auth_info,
                                nullptr, 0,
                                ciphertext, static_cast<ULONG>(pt_len),
                                &cb_out, 0);
    return nt_ok(st) && cb_out == pt_len;
}

bool AesGcmCipher::decrypt(const uint8_t nonce[kGcmNonceBytes],
                           const uint8_t* aad, size_t aad_len,
                           const uint8_t* ciphertext, size_t ct_len,
                           const uint8_t tag[kGcmTagBytes],
                           uint8_t* plaintext) const {
    if (!impl_ || !impl_->key) return false;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
    BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
    auth_info.pbNonce = const_cast<PUCHAR>(nonce);
    auth_info.cbNonce = kGcmNonceBytes;
    auth_info.pbAuthData = const_cast<PUCHAR>(aad);
    auth_info.cbAuthData = static_cast<ULONG>(aad_len);
    auth_info.pbTag = const_cast<PUCHAR>(tag);
    auth_info.cbTag = kGcmTagBytes;

    ULONG cb_out = 0;
    NTSTATUS st = BCryptDecrypt(impl_->key,
                                const_cast<PUCHAR>(ciphertext), static_cast<ULONG>(ct_len),
                                &auth_info,
                                nullptr, 0,
                                plaintext, static_cast<ULONG>(ct_len),
                                &cb_out, 0);
    return nt_ok(st) && cb_out == ct_len;
}

// ---------------- Sha256 ----------------

struct Sha256::Impl {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;

    ~Impl() {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
};

Sha256::Sha256() : impl_(std::make_unique<Impl>()) {}
Sha256::~Sha256() = default;

bool Sha256::init() {
    impl_ = std::make_unique<Impl>();
    if (!nt_ok(BCryptOpenAlgorithmProvider(&impl_->alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        return false;
    }
    if (!nt_ok(BCryptCreateHash(impl_->alg, &impl_->hash, nullptr, 0, nullptr, 0, 0))) {
        return false;
    }
    return true;
}

bool Sha256::update(const uint8_t* data, size_t len) {
    if (!impl_ || !impl_->hash) return false;
    if (len == 0) return true;
    return nt_ok(BCryptHashData(impl_->hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0));
}

bool Sha256::finish(std::array<uint8_t, kSha256Bytes>& out) {
    if (!impl_ || !impl_->hash) return false;
    return nt_ok(BCryptFinishHash(impl_->hash, out.data(), static_cast<ULONG>(out.size()), 0));
}

std::string Sha256::to_hex(const std::array<uint8_t, kSha256Bytes>& digest) {
    static const char hex[] = "0123456789abcdef";
    std::string s;
    s.reserve(digest.size() * 2);
    for (uint8_t b : digest) {
        s.push_back(hex[b >> 4]);
        s.push_back(hex[b & 0x0F]);
    }
    return s;
}

bool random_bytes(uint8_t* out, size_t len) {
    return nt_ok(BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

bool sha256_once(const uint8_t* data, size_t len, std::array<uint8_t, kSha256Bytes>& out) {
    Sha256 h;
    return h.init() && h.update(data, len) && h.finish(out);
}

bool hmac_sha256(const uint8_t* key, size_t key_len,
                 const uint8_t* data, size_t data_len,
                 std::array<uint8_t, kSha256Bytes>& out) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (!nt_ok(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
        return false;
    }
    NTSTATUS st = BCryptCreateHash(alg, &hash, nullptr, 0,
                                   const_cast<PUCHAR>(key), static_cast<ULONG>(key_len), 0);
    if (nt_ok(st)) {
        st = BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(data_len), 0);
    }
    if (nt_ok(st)) {
        st = BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
    }
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return nt_ok(st);
}

} // namespace dft
