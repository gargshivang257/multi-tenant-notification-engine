#ifndef DLQ_CRYPTO_HPP
#define DLQ_CRYPTO_HPP

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

struct DlqKeyEntry {
    std::string kid;
    std::string key_hex;
};

struct DlqEncryptedEnvelope {
    std::string kid;
    std::string iv_hex;         // 24 hex chars (96-bit / 12-byte IV)
    std::string ciphertext_hex; // hex-encoded ciphertext || 16-byte GCM tag
};

enum class DlqDecryptStatus {
    OK,
    UNKNOWN_KID,
    INVALID_ENVELOPE,
    AUTH_FAILED,
    INTERNAL_ERROR
};

struct DlqDecryptResult {
    DlqDecryptStatus status{DlqDecryptStatus::INVALID_ENVELOPE};
    std::string plaintext;

    explicit operator bool() const noexcept {
        return status == DlqDecryptStatus::OK;
    }
};

class DlqCrypto {
public:
    static constexpr size_t kKeyBytes = 32;
    static constexpr size_t kKeyHexLen = kKeyBytes * 2;
    static constexpr size_t kIvBytes = 12;
    static constexpr size_t kIvHexLen = kIvBytes * 2;
    static constexpr size_t kTagBytes = 16;

    // Pre-fetches the AES-256-GCM EVP_CIPHER and warms up OpenSSL DRBG state
    // at construction so concurrent Encrypt/Decrypt calls need no lazy provider init.
    explicit DlqCrypto(DlqKeyEntry primary_key,
                       std::vector<DlqKeyEntry> previous_keys = {});
    ~DlqCrypto();

    DlqCrypto(const DlqCrypto&) = delete;
    DlqCrypto& operator=(const DlqCrypto&) = delete;
    DlqCrypto(DlqCrypto&&) noexcept;
    DlqCrypto& operator=(DlqCrypto&&) noexcept;

    const std::string& PrimaryKid() const noexcept;

    DlqEncryptedEnvelope Encrypt(std::string_view plaintext,
                                 std::string_view aad = {}) const;

    DlqDecryptResult Decrypt(const DlqEncryptedEnvelope& envelope,
                             std::string_view aad = {}) const;

    // WARNING: STRICTLY TEST-ONLY HOOK FOR DETERMINISTIC KNOWN-ANSWER TESTS (KAT).
    // NEVER CALL IN PRODUCTION CODE. Reusing an IV under the same AES-GCM key
    // catastrophically breaks both confidentiality (keystream reuse) and authenticity
    // (GHASH authentication key recovery). Enforced by CI grep gate.
    DlqEncryptedEnvelope EncryptWithFixedIvForTesting(std::string_view plaintext,
                                                      std::string_view aad,
                                                      std::string_view iv_hex) const;

private:
    struct KeyRing;
    std::unique_ptr<KeyRing> ring_;
};

#endif
