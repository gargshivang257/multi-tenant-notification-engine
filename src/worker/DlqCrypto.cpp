#include "worker/DlqCrypto.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <utility>

namespace {

struct EvpCipherDeleter {
    void operator()(EVP_CIPHER* cipher) const noexcept {
        if (cipher != nullptr) {
            EVP_CIPHER_free(cipher);
        }
    }
};

using EvpCipherPtr = std::unique_ptr<EVP_CIPHER, EvpCipherDeleter>;

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const noexcept {
        if (ctx != nullptr) {
            EVP_CIPHER_CTX_free(ctx);
        }
    }
};

using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

bool IsValidKidChar(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-';
}

bool IsValidKid(std::string_view kid) noexcept {
    if (kid.empty() || kid.size() > 64) {
        return false;
    }
    return std::all_of(kid.begin(), kid.end(), IsValidKidChar);
}

int HexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

bool HexDecodeExact(std::string_view hex, uint8_t* out, size_t expected_bytes) noexcept {
    if (hex.size() != expected_bytes * 2) {
        return false;
    }
    for (size_t i = 0; i < expected_bytes; ++i) {
        const int hi = HexNibble(hex[2 * i]);
        const int lo = HexNibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool HexDecode(std::string_view hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) {
        return false;
    }
    const size_t nbytes = hex.size() / 2;
    out.resize(nbytes);
    if (!HexDecodeExact(hex, out.data(), nbytes)) {
        out.clear();
        return false;
    }
    return true;
}

std::string HexEncode(const uint8_t* data, size_t len) {
    static constexpr char kHexDigits[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = data[i];
        out[2 * i] = kHexDigits[(b >> 4) & 0x0F];
        out[2 * i + 1] = kHexDigits[b & 0x0F];
    }
    return out;
}

struct KeyMaterial {
    std::string kid;
    std::array<uint8_t, DlqCrypto::kKeyBytes> bytes{};

    KeyMaterial() = default;
    KeyMaterial(const KeyMaterial&) = delete;
    KeyMaterial& operator=(const KeyMaterial&) = delete;

    KeyMaterial(KeyMaterial&& other) noexcept
        : kid(std::move(other.kid)), bytes(other.bytes) {
        OPENSSL_cleanse(other.bytes.data(), other.bytes.size());
    }

    KeyMaterial& operator=(KeyMaterial&& other) noexcept {
        if (this != &other) {
            OPENSSL_cleanse(bytes.data(), bytes.size());
            kid = std::move(other.kid);
            bytes = other.bytes;
            OPENSSL_cleanse(other.bytes.data(), other.bytes.size());
        }
        return *this;
    }

    ~KeyMaterial() {
        OPENSSL_cleanse(bytes.data(), bytes.size());
    }
};

struct KeyEntryHexCleaner {
    DlqKeyEntry& primary;
    std::vector<DlqKeyEntry>& previous;

    ~KeyEntryHexCleaner() {
        CleanseString(primary.key_hex);
        for (auto& entry : previous) {
            CleanseString(entry.key_hex);
        }
    }

    static void CleanseString(std::string& s) noexcept {
        if (!s.empty()) {
            OPENSSL_cleanse(s.data(), s.size());
            s.clear();
        }
    }
};

KeyMaterial ParseKeyEntry(const DlqKeyEntry& entry) {
    if (!IsValidKid(entry.kid)) {
        throw std::invalid_argument(
            "DLQ key id (kid) must match [A-Za-z0-9._-]{1,64}");
    }
    if (entry.key_hex.size() != DlqCrypto::kKeyHexLen) {
        throw std::invalid_argument(
            "DLQ AES-256 key must be exactly 64 hex characters (32 bytes)");
    }
    KeyMaterial material;
    material.kid = entry.kid;
    if (!HexDecodeExact(entry.key_hex, material.bytes.data(), material.bytes.size())) {
        throw std::invalid_argument("DLQ AES-256 key contains non-hex characters");
    }
    const bool all_zero = std::all_of(
        material.bytes.begin(),
        material.bytes.end(),
        [](uint8_t b) { return b == 0; });
    if (all_zero) {
        throw std::invalid_argument("DLQ AES-256 key must not be all zeros");
    }
    return material;
}

DlqEncryptedEnvelope EncryptWithIv(const KeyMaterial& key,
                                   const EVP_CIPHER* cipher,
                                   std::string_view plaintext,
                                   std::string_view aad,
                                   const std::array<uint8_t, DlqCrypto::kIvBytes>& iv) {
    constexpr size_t kMaxInt = static_cast<size_t>(std::numeric_limits<int>::max());
    if (plaintext.size() > kMaxInt || aad.size() > kMaxInt) {
        throw std::length_error("Plaintext or AAD exceeds OpenSSL EVP length limit");
    }
    if (cipher == nullptr) {
        throw std::logic_error("DlqCrypto cipher is not initialized");
    }

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        ERR_clear_error();
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.bytes.data(), iv.data()) != 1) {
        ERR_clear_error();
        throw std::runtime_error("EVP_EncryptInit_ex failed for AES-256-GCM");
    }

    if (!aad.empty()) {
        int aad_len = 0;
        if (EVP_EncryptUpdate(ctx.get(),
                              nullptr,
                              &aad_len,
                              reinterpret_cast<const unsigned char*>(aad.data()),
                              static_cast<int>(aad.size())) != 1) {
            ERR_clear_error();
            throw std::runtime_error("EVP_EncryptUpdate failed while processing AAD");
        }
    }

    std::vector<uint8_t> out(plaintext.size() + DlqCrypto::kTagBytes);
    int total_len = 0;
    if (!plaintext.empty()) {
        int out_len = 0;
        if (EVP_EncryptUpdate(ctx.get(),
                              out.data(),
                              &out_len,
                              reinterpret_cast<const unsigned char*>(plaintext.data()),
                              static_cast<int>(plaintext.size())) != 1) {
            ERR_clear_error();
            throw std::runtime_error("EVP_EncryptUpdate failed");
        }
        total_len += out_len;
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + total_len, &final_len) != 1) {
        ERR_clear_error();
        throw std::runtime_error("EVP_EncryptFinal_ex failed");
    }
    total_len += final_len;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(DlqCrypto::kTagBytes),
                            out.data() + total_len) != 1) {
        ERR_clear_error();
        throw std::runtime_error("EVP_CTRL_GCM_GET_TAG failed");
    }

    out.resize(static_cast<size_t>(total_len) + DlqCrypto::kTagBytes);

    DlqEncryptedEnvelope env;
    env.kid = key.kid;
    env.iv_hex = HexEncode(iv.data(), iv.size());
    env.ciphertext_hex = HexEncode(out.data(), out.size());
    return env;
}

} // namespace

struct DlqCrypto::KeyRing {
    std::vector<KeyMaterial> keys; // keys[0] is always the primary key
    EvpCipherPtr cipher;
};

DlqCrypto::DlqCrypto(DlqKeyEntry primary_key, std::vector<DlqKeyEntry> previous_keys)
    : ring_(std::make_unique<KeyRing>()) {
    KeyEntryHexCleaner cleaner{primary_key, previous_keys};

    ring_->keys.reserve(1 + previous_keys.size());
    ring_->keys.push_back(ParseKeyEntry(primary_key));

    for (const auto& prev : previous_keys) {
        KeyMaterial mat = ParseKeyEntry(prev);
        for (const auto& existing : ring_->keys) {
            if (existing.kid == mat.kid) {
                throw std::invalid_argument("Duplicate DLQ key id: " + mat.kid);
            }
        }
        ring_->keys.push_back(std::move(mat));
    }

    // Pre-fetch AES-256-GCM and warm up OpenSSL's global DRBG/provider state on the
    // constructing thread so concurrent Encrypt/Decrypt calls avoid lazy init races.
    ring_->cipher.reset(EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr));
    if (!ring_->cipher) {
        ERR_clear_error();
        throw std::runtime_error("EVP_CIPHER_fetch failed for AES-256-GCM");
    }

    uint8_t warmup_byte = 0;
    if (RAND_bytes(&warmup_byte, 1) != 1) {
        ERR_clear_error();
        OPENSSL_cleanse(&warmup_byte, sizeof(warmup_byte));
        throw std::runtime_error("RAND_bytes warmup failed in DlqCrypto constructor");
    }
    OPENSSL_cleanse(&warmup_byte, sizeof(warmup_byte));
}

DlqCrypto::~DlqCrypto() = default;
DlqCrypto::DlqCrypto(DlqCrypto&&) noexcept = default;
DlqCrypto& DlqCrypto::operator=(DlqCrypto&&) noexcept = default;

const std::string& DlqCrypto::PrimaryKid() const noexcept {
    static const std::string kEmpty;
    if (!ring_ || ring_->keys.empty()) {
        return kEmpty;
    }
    return ring_->keys.front().kid;
}

DlqEncryptedEnvelope DlqCrypto::Encrypt(std::string_view plaintext,
                                        std::string_view aad) const {
    if (!ring_ || ring_->keys.empty() || !ring_->cipher) {
        throw std::logic_error("DlqCrypto instance has no active key ring");
    }

    std::array<uint8_t, kIvBytes> iv{};
    if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
        ERR_clear_error();
        throw std::runtime_error("RAND_bytes failed to generate 96-bit AES-GCM IV");
    }
    return EncryptWithIv(ring_->keys.front(), ring_->cipher.get(), plaintext, aad, iv);
}

DlqEncryptedEnvelope DlqCrypto::EncryptWithFixedIvForTesting(
    std::string_view plaintext,
    std::string_view aad,
    std::string_view iv_hex) const {
    if (!ring_ || ring_->keys.empty() || !ring_->cipher) {
        throw std::logic_error("DlqCrypto instance has no active key ring");
    }

    std::array<uint8_t, kIvBytes> iv{};
    if (!HexDecodeExact(iv_hex, iv.data(), iv.size())) {
        throw std::invalid_argument("Test IV must be exactly 24 hex characters (12 bytes)");
    }
    return EncryptWithIv(ring_->keys.front(), ring_->cipher.get(), plaintext, aad, iv);
}

DlqDecryptResult DlqCrypto::Decrypt(const DlqEncryptedEnvelope& envelope,
                                    std::string_view aad) const {
    if (!ring_ || ring_->keys.empty() || !ring_->cipher || !IsValidKid(envelope.kid)) {
        return {DlqDecryptStatus::INVALID_ENVELOPE, {}};
    }

    const KeyMaterial* key = nullptr;
    for (const auto& candidate : ring_->keys) {
        if (candidate.kid == envelope.kid) {
            key = &candidate;
            break;
        }
    }
    if (key == nullptr) {
        return {DlqDecryptStatus::UNKNOWN_KID, {}};
    }

    std::array<uint8_t, kIvBytes> iv{};
    if (!HexDecodeExact(envelope.iv_hex, iv.data(), iv.size())) {
        return {DlqDecryptStatus::INVALID_ENVELOPE, {}};
    }

    std::vector<uint8_t> ct_and_tag;
    if (!HexDecode(envelope.ciphertext_hex, ct_and_tag) || ct_and_tag.size() < kTagBytes) {
        return {DlqDecryptStatus::INVALID_ENVELOPE, {}};
    }

    const size_t ct_len = ct_and_tag.size() - kTagBytes;
    constexpr size_t kMaxInt = static_cast<size_t>(std::numeric_limits<int>::max());
    if (ct_len > kMaxInt || aad.size() > kMaxInt) {
        return {DlqDecryptStatus::INVALID_ENVELOPE, {}};
    }

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        ERR_clear_error();
        return {DlqDecryptStatus::INTERNAL_ERROR, {}};
    }

    if (EVP_DecryptInit_ex(ctx.get(), ring_->cipher.get(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key->bytes.data(), iv.data()) != 1) {
        ERR_clear_error();
        return {DlqDecryptStatus::INTERNAL_ERROR, {}};
    }

    if (!aad.empty()) {
        int aad_len = 0;
        if (EVP_DecryptUpdate(ctx.get(),
                              nullptr,
                              &aad_len,
                              reinterpret_cast<const unsigned char*>(aad.data()),
                              static_cast<int>(aad.size())) != 1) {
            ERR_clear_error();
            return {DlqDecryptStatus::INTERNAL_ERROR, {}};
        }
    }

    std::string plaintext_buf(ct_len, '\0');
    int total_len = 0;
    if (ct_len > 0) {
        int out_len = 0;
        if (EVP_DecryptUpdate(ctx.get(),
                              reinterpret_cast<unsigned char*>(plaintext_buf.data()),
                              &out_len,
                              ct_and_tag.data(),
                              static_cast<int>(ct_len)) != 1) {
            ERR_clear_error();
            OPENSSL_cleanse(plaintext_buf.data(), plaintext_buf.size());
            return {DlqDecryptStatus::INTERNAL_ERROR, {}};
        }
        total_len += out_len;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(kTagBytes),
                            ct_and_tag.data() + ct_len) != 1) {
        ERR_clear_error();
        OPENSSL_cleanse(plaintext_buf.data(), plaintext_buf.size());
        return {DlqDecryptStatus::INTERNAL_ERROR, {}};
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(
            ctx.get(),
            reinterpret_cast<unsigned char*>(plaintext_buf.data()) + total_len,
            &final_len) <= 0) {
        ERR_clear_error();
        OPENSSL_cleanse(plaintext_buf.data(), plaintext_buf.size());
        return {DlqDecryptStatus::AUTH_FAILED, {}};
    }

    plaintext_buf.resize(static_cast<size_t>(total_len + final_len));
    return {DlqDecryptStatus::OK, std::move(plaintext_buf)};
}
