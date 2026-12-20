#include <gtest/gtest.h>
#include "worker/DlqCrypto.hpp"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

constexpr std::string_view kKeyA =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
constexpr std::string_view kKeyB =
    "f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff";

std::string HexToBytes(std::string_view hex) {
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
        return 0;
    };
    std::string out;
    out.resize(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<char>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
    }
    return out;
}

std::string FlipBitInHex(std::string hex, size_t byte_index, int bit_index) {
    static constexpr char kHexDigits[] = "0123456789abcdef";
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        return static_cast<uint8_t>(10 + (c - 'A'));
    };
    uint8_t b = static_cast<uint8_t>((nibble(hex[2 * byte_index]) << 4) |
                                     nibble(hex[2 * byte_index + 1]));
    b ^= static_cast<uint8_t>(1u << bit_index);
    hex[2 * byte_index] = kHexDigits[(b >> 4) & 0x0F];
    hex[2 * byte_index + 1] = kHexDigits[b & 0x0F];
    return hex;
}

} // namespace

TEST(DlqCryptoTest, RoundTripWithAad) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    EXPECT_EQ(crypto.PrimaryKid(), "k1");

    const std::string plaintext =
        R"({"recipient":"+15551234567","body":"Your OTP is 482910"})";
    const std::string aad = "tenant-alpha|msg-1|1734400000123";

    const DlqEncryptedEnvelope env = crypto.Encrypt(plaintext, aad);
    EXPECT_EQ(env.kid, "k1");
    EXPECT_EQ(env.iv_hex.size(), DlqCrypto::kIvHexLen);
    EXPECT_EQ(env.ciphertext_hex.size(), (plaintext.size() + DlqCrypto::kTagBytes) * 2);
    EXPECT_EQ(env.ciphertext_hex.find("482910"), std::string::npos);

    const DlqDecryptResult res = crypto.Decrypt(env, aad);
    EXPECT_TRUE(res);
    EXPECT_EQ(res.status, DlqDecryptStatus::OK);
    EXPECT_EQ(res.plaintext, plaintext);

    // Empty plaintext must also round-trip and authenticate cleanly
    const DlqEncryptedEnvelope empty_env = crypto.Encrypt("", aad);
    EXPECT_EQ(empty_env.ciphertext_hex.size(), DlqCrypto::kTagBytes * 2);
    const DlqDecryptResult empty_res = crypto.Decrypt(empty_env, aad);
    EXPECT_TRUE(empty_res);
    EXPECT_EQ(empty_res.status, DlqDecryptStatus::OK);
    EXPECT_TRUE(empty_res.plaintext.empty());
}

TEST(DlqCryptoTest, NistKnownAnswerTest_Aes256Gcm) {
    // Source: Original GCM specification (McGrew & Viega, "The Galois/Counter Mode
    // of Operation (GCM)"), Test Case 16 (256-bit key, 96-bit IV, 60-byte PT, 20-byte AAD).
    const std::string key_hex =
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
    const std::string iv_hex = "cafebabefacedbaddecaf888";
    const std::string pt_hex =
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
    const std::string aad_hex = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
    const std::string expected_ct_hex =
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662";
    const std::string expected_tag_hex = "76fc6ece0f4e1768cddf8853bb2d551b";

    const std::string pt = HexToBytes(pt_hex);
    const std::string aad = HexToBytes(aad_hex);

    DlqCrypto crypto(DlqKeyEntry{"nist-tc16", key_hex});
    const DlqEncryptedEnvelope env = crypto.EncryptWithFixedIvForTesting(pt, aad, iv_hex);

    EXPECT_EQ(env.kid, "nist-tc16");
    EXPECT_EQ(env.iv_hex, iv_hex);
    EXPECT_EQ(env.ciphertext_hex, expected_ct_hex + expected_tag_hex);

    const DlqDecryptResult res = crypto.Decrypt(env, aad);
    EXPECT_EQ(res.status, DlqDecryptStatus::OK);
    EXPECT_EQ(res.plaintext, pt);
}

TEST(DlqCryptoTest, WrongKeyFailsDecrypt) {
    DlqCrypto writer(DlqKeyEntry{"shared-kid", std::string(kKeyA)});
    DlqCrypto wrong_reader(DlqKeyEntry{"shared-kid", std::string(kKeyB)});

    const DlqEncryptedEnvelope env = writer.Encrypt("sensitive payload", "tenant-1");
    const DlqDecryptResult res = wrong_reader.Decrypt(env, "tenant-1");

    EXPECT_FALSE(res);
    EXPECT_EQ(res.status, DlqDecryptStatus::AUTH_FAILED);
    EXPECT_TRUE(res.plaintext.empty());
}

TEST(DlqCryptoTest, FlippingAnyBitInIvCiphertextOrTagFailsDecrypt) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    const std::string plaintext = "Secret OTP 991122";
    const std::string aad = "tenant-sec|msg-42";
    const DlqEncryptedEnvelope env = crypto.Encrypt(plaintext, aad);

    const size_t iv_bytes = env.iv_hex.size() / 2;
    for (size_t byte_idx = 0; byte_idx < iv_bytes; ++byte_idx) {
        for (int bit = 0; bit < 8; ++bit) {
            DlqEncryptedEnvelope tampered = env;
            tampered.iv_hex = FlipBitInHex(env.iv_hex, byte_idx, bit);
            const DlqDecryptResult res = crypto.Decrypt(tampered, aad);
            EXPECT_EQ(res.status, DlqDecryptStatus::AUTH_FAILED)
                << "IV flip undetected at byte=" << byte_idx << " bit=" << bit;
            EXPECT_TRUE(res.plaintext.empty());
        }
    }

    const size_t ct_and_tag_bytes = env.ciphertext_hex.size() / 2;
    for (size_t byte_idx = 0; byte_idx < ct_and_tag_bytes; ++byte_idx) {
        for (int bit = 0; bit < 8; ++bit) {
            DlqEncryptedEnvelope tampered = env;
            tampered.ciphertext_hex = FlipBitInHex(env.ciphertext_hex, byte_idx, bit);
            const DlqDecryptResult res = crypto.Decrypt(tampered, aad);
            EXPECT_EQ(res.status, DlqDecryptStatus::AUTH_FAILED)
                << "ct||tag flip undetected at byte=" << byte_idx << " bit=" << bit;
            EXPECT_TRUE(res.plaintext.empty());
        }
    }
}

TEST(DlqCryptoTest, TamperingWithAadFailsDecrypt) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    const DlqEncryptedEnvelope env = crypto.Encrypt("body-secret", "tenant-a|msg-1");

    for (std::string_view bad_aad :
         {"tenant-b|msg-1", "tenant-a|msg-2", "tenant-a|msg-1 ", ""}) {
        const DlqDecryptResult res = crypto.Decrypt(env, bad_aad);
        EXPECT_EQ(res.status, DlqDecryptStatus::AUTH_FAILED);
        EXPECT_TRUE(res.plaintext.empty());
    }
}

TEST(DlqCryptoTest, KeyRotationSupportsPreviousKeyAndRejectsDroppedKey) {
    DlqCrypto old_writer(DlqKeyEntry{"key-v1", std::string(kKeyA)});
    const DlqEncryptedEnvelope old_env = old_writer.Encrypt("rotate-me", "aad-v1");
    EXPECT_EQ(old_env.kid, "key-v1");

    // Rotate primary to key-v2 while keeping key-v1 in previous keys
    DlqCrypto rotated(
        DlqKeyEntry{"key-v2", std::string(kKeyB)},
        {DlqKeyEntry{"key-v1", std::string(kKeyA)}});
    EXPECT_EQ(rotated.PrimaryKid(), "key-v2");

    const DlqDecryptResult old_res = rotated.Decrypt(old_env, "aad-v1");
    EXPECT_EQ(old_res.status, DlqDecryptStatus::OK);
    EXPECT_EQ(old_res.plaintext, "rotate-me");

    const DlqEncryptedEnvelope new_env = rotated.Encrypt("new-secret", "aad-v2");
    EXPECT_EQ(new_env.kid, "key-v2");
    const DlqDecryptResult new_res = rotated.Decrypt(new_env, "aad-v2");
    EXPECT_EQ(new_res.status, DlqDecryptStatus::OK);
    EXPECT_EQ(new_res.plaintext, "new-secret");

    // Drop key-v1 -> decrypting old_env must fail with UNKNOWN_KID
    DlqCrypto retired(DlqKeyEntry{"key-v2", std::string(kKeyB)});
    const DlqDecryptResult dropped_res = retired.Decrypt(old_env, "aad-v1");
    EXPECT_FALSE(dropped_res);
    EXPECT_EQ(dropped_res.status, DlqDecryptStatus::UNKNOWN_KID);
    EXPECT_TRUE(dropped_res.plaintext.empty());
}

TEST(DlqCryptoTest, InvalidKeysThrowAtConstruction) {
    // Empty primary kid
    EXPECT_THROW(DlqCrypto(DlqKeyEntry{"", std::string(kKeyA)}), std::invalid_argument);
    // Empty key
    EXPECT_THROW(DlqCrypto(DlqKeyEntry{"k1", ""}), std::invalid_argument);
    // Too short (62 hex chars)
    EXPECT_THROW(
        DlqCrypto(DlqKeyEntry{"k1", std::string(kKeyA.substr(0, 62))}),
        std::invalid_argument);
    // Odd length (63 hex chars)
    EXPECT_THROW(
        DlqCrypto(DlqKeyEntry{"k1", std::string(kKeyA.substr(0, 63))}),
        std::invalid_argument);
    // Too long (66 hex chars)
    EXPECT_THROW(
        DlqCrypto(DlqKeyEntry{"k1", std::string(kKeyA) + "00"}),
        std::invalid_argument);
    // Non-hex characters
    std::string bad_hex(kKeyA);
    bad_hex[10] = 'g';
    EXPECT_THROW(DlqCrypto(DlqKeyEntry{"k1", bad_hex}), std::invalid_argument);
    // Whitespace / 0x prefix
    std::string prefixed = "0x" + std::string(kKeyA.substr(2));
    EXPECT_THROW(DlqCrypto(DlqKeyEntry{"k1", prefixed}), std::invalid_argument);
    // Invalid previous key
    EXPECT_THROW(
        DlqCrypto(DlqKeyEntry{"k1", std::string(kKeyA)}, {DlqKeyEntry{"k2", "not-hex"}}),
        std::invalid_argument);
    // Duplicate kid in previous keys
    EXPECT_THROW(
        DlqCrypto(
            DlqKeyEntry{"k1", std::string(kKeyA)},
            {DlqKeyEntry{"k1", std::string(kKeyB)}}),
        std::invalid_argument);
    // All-zero 32-byte key (primary and previous)
    const std::string all_zero_key(64, '0');
    EXPECT_THROW(DlqCrypto(DlqKeyEntry{"k-zero", all_zero_key}), std::invalid_argument);
    EXPECT_THROW(
        DlqCrypto(
            DlqKeyEntry{"k1", std::string(kKeyA)},
            {DlqKeyEntry{"k-zero", all_zero_key}}),
        std::invalid_argument);
    // Invalid kid characters or length (>64, quotes, newlines, spaces, slashes)
    EXPECT_THROW(
        DlqCrypto(DlqKeyEntry{std::string(65, 'a'), std::string(kKeyA)}),
        std::invalid_argument);
    for (std::string_view bad_kid : {"k\"1", "k\n1", "k\r1", "k 1", "k/1", "k:1"}) {
        EXPECT_THROW(
            DlqCrypto(DlqKeyEntry{std::string(bad_kid), std::string(kKeyA)}),
            std::invalid_argument)
            << "Expected throw for bad_kid=" << bad_kid;
        EXPECT_THROW(
            DlqCrypto(
                DlqKeyEntry{"valid-primary", std::string(kKeyA)},
                {DlqKeyEntry{std::string(bad_kid), std::string(kKeyB)}}),
            std::invalid_argument)
            << "Expected throw for bad previous kid=" << bad_kid;
    }
    // Valid kid containing all allowed character classes [A-Za-z0-9._-]{1,64}
    const std::string max_valid_kid =
        "Key_2026-12.prod-Alpha_0123456789.ABCDEFGHIJKLMNOPQRSTUVWXYZ_xyz";
    ASSERT_EQ(max_valid_kid.size(), 64u);
    DlqCrypto valid_crypto(DlqKeyEntry{max_valid_kid, std::string(kKeyA)});
    EXPECT_EQ(valid_crypto.PrimaryKid(), max_valid_kid);
}

TEST(DlqCryptoTest, DecryptRejectsMalformedAndTamperedEnvelopesWithExactStatus) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    const std::string plaintext = "OTP 739104 for +15551234567";
    const std::string aad = "tenant-neg|msg-99";
    const DlqEncryptedEnvelope env = crypto.Encrypt(plaintext, aad);

    // Tampered kid -> UNKNOWN_KID
    {
        DlqEncryptedEnvelope tampered = env;
        tampered.kid = "k-unknown";
        const DlqDecryptResult res = crypto.Decrypt(tampered, aad);
        EXPECT_EQ(res.status, DlqDecryptStatus::UNKNOWN_KID);
        EXPECT_TRUE(res.plaintext.empty());
    }

    // Odd-length hex and non-hex characters in IV -> INVALID_ENVELOPE
    for (std::string_view bad_iv : {
             std::string_view(env.iv_hex).substr(0, env.iv_hex.size() - 1),
             std::string_view("zzzzzzzzzzzzzzzzzzzzzzzz")}) {
        DlqEncryptedEnvelope tampered = env;
        tampered.iv_hex = std::string(bad_iv);
        const DlqDecryptResult res = crypto.Decrypt(tampered, aad);
        EXPECT_EQ(res.status, DlqDecryptStatus::INVALID_ENVELOPE);
        EXPECT_TRUE(res.plaintext.empty());
    }

    // Odd-length hex and non-hex characters in ciphertext -> INVALID_ENVELOPE
    {
        DlqEncryptedEnvelope odd_ct = env;
        odd_ct.ciphertext_hex.pop_back();
        const DlqDecryptResult res = crypto.Decrypt(odd_ct, aad);
        EXPECT_EQ(res.status, DlqDecryptStatus::INVALID_ENVELOPE);
        EXPECT_TRUE(res.plaintext.empty());

        DlqEncryptedEnvelope non_hex_ct = env;
        non_hex_ct.ciphertext_hex[0] = 'g';
        const DlqDecryptResult res2 = crypto.Decrypt(non_hex_ct, aad);
        EXPECT_EQ(res2.status, DlqDecryptStatus::INVALID_ENVELOPE);
        EXPECT_TRUE(res2.plaintext.empty());
    }

    // Wrong-length IV (empty, 11 bytes, 13 bytes) -> INVALID_ENVELOPE
    for (std::string_view bad_len_iv : {
             std::string_view(""),
             std::string_view("00112233445566778899aa"),
             std::string_view("00112233445566778899aabbcc")}) {
        DlqEncryptedEnvelope tampered = env;
        tampered.iv_hex = std::string(bad_len_iv);
        const DlqDecryptResult res = crypto.Decrypt(tampered, aad);
        EXPECT_EQ(res.status, DlqDecryptStatus::INVALID_ENVELOPE);
        EXPECT_TRUE(res.plaintext.empty());
    }

    // Ciphertext shorter than 16-byte tag -> INVALID_ENVELOPE
    for (size_t short_bytes : {size_t{0}, size_t{1}, size_t{15}}) {
        DlqEncryptedEnvelope tampered = env;
        tampered.ciphertext_hex = env.ciphertext_hex.substr(0, short_bytes * 2);
        const DlqDecryptResult res = crypto.Decrypt(tampered, aad);
        EXPECT_EQ(res.status, DlqDecryptStatus::INVALID_ENVELOPE);
        EXPECT_TRUE(res.plaintext.empty());
    }

    // Truncation loop across every byte length 0..N
    const size_t total_bytes = env.ciphertext_hex.size() / 2;
    for (size_t len = 0; len <= total_bytes; ++len) {
        DlqEncryptedEnvelope truncated = env;
        truncated.ciphertext_hex = env.ciphertext_hex.substr(0, len * 2);
        const DlqDecryptResult res = crypto.Decrypt(truncated, aad);
        if (len < DlqCrypto::kTagBytes) {
            EXPECT_EQ(res.status, DlqDecryptStatus::INVALID_ENVELOPE) << "len=" << len;
            EXPECT_TRUE(res.plaintext.empty());
        } else if (len < total_bytes) {
            EXPECT_EQ(res.status, DlqDecryptStatus::AUTH_FAILED) << "len=" << len;
            EXPECT_TRUE(res.plaintext.empty());
        } else {
            EXPECT_EQ(res.status, DlqDecryptStatus::OK) << "len=" << len;
            EXPECT_EQ(res.plaintext, plaintext);
        }
    }

    // Appended extra byte to ciphertext -> AUTH_FAILED
    {
        DlqEncryptedEnvelope extended = env;
        extended.ciphertext_hex += "00";
        const DlqDecryptResult res = crypto.Decrypt(extended, aad);
        EXPECT_EQ(res.status, DlqDecryptStatus::AUTH_FAILED);
        EXPECT_TRUE(res.plaintext.empty());
    }
}

TEST(DlqCryptoTest, IvUniqueness_100kEncryptsProduceDistinctIvs) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    constexpr size_t kIterations = 100000;

    std::unordered_set<std::string> seen_ivs;
    seen_ivs.reserve(kIterations);

    for (size_t i = 0; i < kIterations; ++i) {
        const DlqEncryptedEnvelope env = crypto.Encrypt("iv-uniqueness-check", "aad");
        seen_ivs.insert(env.iv_hex);
    }

    EXPECT_EQ(seen_ivs.size(), kIterations);
}

TEST(DlqCryptoTest, ConcurrentEncryptDecryptOnSharedInstance) {
    const DlqCrypto crypto(
        DlqKeyEntry{"k-cur", std::string(kKeyB)},
        {DlqKeyEntry{"k-prev", std::string(kKeyA)}});

    constexpr int kThreads = 8;
    constexpr int kIterationsPerThread = 1000;

    std::vector<std::thread> threads;
    threads.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&crypto, t]() {
            for (int i = 0; i < kIterationsPerThread; ++i) {
                const std::string pt =
                    "thread-" + std::to_string(t) + "-msg-" + std::to_string(i);
                const std::string aad =
                    "tenant-" + std::to_string(t) + "|" + std::to_string(i);
                const DlqEncryptedEnvelope env = crypto.Encrypt(pt, aad);
                const DlqDecryptResult res = crypto.Decrypt(env, aad);
                ASSERT_EQ(res.status, DlqDecryptStatus::OK);
                ASSERT_EQ(res.plaintext, pt);
            }
        });
    }

    for (auto& th : threads) {
        th.join();
    }
}
