#include <gtest/gtest.h>
#include "worker/DlqRecord.hpp"
#include "worker/DlqSanitizer.hpp"

#include <chrono>
#include <cstdint>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view kKeyA =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

void ExpectEmptyDecodedFields(const dlq_record::DlqDecodeResult& res) {
    EXPECT_FALSE(res);
    EXPECT_TRUE(res.tenant_id.empty());
    EXPECT_TRUE(res.message_id.empty());
    EXPECT_TRUE(res.channel.empty());
    EXPECT_TRUE(res.template_id.empty());
    EXPECT_TRUE(res.idempotency_key.empty());
    EXPECT_TRUE(res.recipient.empty());
    EXPECT_TRUE(res.body.empty());
    EXPECT_TRUE(res.kid.empty());
    EXPECT_EQ(res.exp, 0);
}

dlq_record::DlqRecordInput MakeSampleInput() {
    dlq_record::DlqRecordInput input;
    input.tenant_id = "tenant-alpha";
    input.message_id = "msg-1001";
    input.channel = "SMS";
    input.template_id = "otp_tpl";
    input.idempotency_key = "idem-1001";
    input.recipient = "+15551234567";
    input.body = "Your OTP is 482910";
    input.error_detail = "503 upstream timeout";
    input.category = "TRANSIENT_HTTP_5XX";
    input.attempt_count = 3;
    input.timestamp_ms = 1734400000123LL;
    return input;
}

std::string ReplaceJsonField(const std::string& json,
                             std::string_view field_name,
                             std::string_view new_raw_value_token) {
    const std::string needle = "\"" + std::string(field_name) + "\": ";
    const size_t pos = json.find(needle);
    if (pos == std::string::npos) {
        return {};
    }
    const size_t val_start = pos + needle.size();
    size_t val_end = val_start;
    if (val_start < json.size() && json[val_start] == '\"') {
        ++val_end;
        while (val_end < json.size()) {
            if (json[val_end] == '\\') {
                val_end += 2;
                continue;
            }
            if (json[val_end] == '\"') {
                ++val_end;
                break;
            }
            ++val_end;
        }
    } else {
        while (val_end < json.size() && json[val_end] != ',' && json[val_end] != '}') {
            ++val_end;
        }
    }
    std::string out = json.substr(0, val_start);
    out.append(new_raw_value_token);
    out.append(json.substr(val_end));
    return out;
}

std::string GenerateRandomString(std::mt19937_64& rng,
                                 size_t max_len,
                                 bool allow_binary_and_nul) {
    static constexpr std::string_view kSpecials[] = {
        "\"", "\\", "\n", "\r", "\t", "\b", "\f", "\xC3\xA9", "\xF0\x9F\x9A\x80"
    };
    const size_t len = static_cast<size_t>(rng() % (max_len + 1));
    std::string s;
    s.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        const uint64_t r = rng();
        if (allow_binary_and_nul && (r % 10) == 0) {
            s.push_back('\0');
        } else if ((r % 12) == 1) {
            const auto& sp = kSpecials[rng() % (sizeof(kSpecials) / sizeof(kSpecials[0]))];
            s.append(sp);
        } else if (allow_binary_and_nul) {
            s.push_back(static_cast<char>(rng() & 0xFFu));
        } else {
            s.push_back(static_cast<char>(0x20 + (rng() % 95)));
        }
    }
    return s;
}

} // namespace

TEST(DlqRecordTest, RandomizedRoundTripAndBodySizeLimits) {
    DlqCrypto crypto(DlqKeyEntry{"k-rand", std::string(kKeyA)});
    constexpr uint64_t kSeed = 0x5EED20261219ULL;
    SCOPED_TRACE(::testing::Message() << "seed=" << kSeed);
    std::mt19937_64 rng(kSeed);

    constexpr int64_t kNow = 1734400000;
    constexpr int64_t kRetention = 86400;

    for (int i = 0; i < 1000; ++i) {
        dlq_record::DlqRecordInput input;
        input.tenant_id = GenerateRandomString(rng, 48, true);
        input.message_id = GenerateRandomString(rng, 48, true);
        input.channel = GenerateRandomString(rng, 24, true);
        input.template_id = GenerateRandomString(rng, 32, true);
        input.idempotency_key = GenerateRandomString(rng, 48, true);
        input.recipient = GenerateRandomString(rng, 64, true);
        input.body = (i % 50 == 0) ? std::string{} : GenerateRandomString(rng, 256, true);
        if (input.body == "[REDACTED]") {
            input.body.push_back('!');
        }
        input.error_detail = GenerateRandomString(rng, 64, true);
        input.category = GenerateRandomString(rng, 24, false);
        input.attempt_count = static_cast<int32_t>(rng() % 10);
        input.timestamp_ms = static_cast<int64_t>(rng() & 0x7FFFFFFFFFFFFFFFULL);

        const std::string encoded =
            dlq_record::EncodeEncrypted(input, crypto, kNow, kRetention);
        const auto decoded =
            dlq_record::DecodeForReplay(encoded, &crypto, kNow + 10);

        ASSERT_EQ(decoded.status, dlq_record::DlqDecodeStatus::OK) << "iter=" << i;
        EXPECT_TRUE(decoded);
        EXPECT_EQ(decoded.tenant_id, input.tenant_id);
        EXPECT_EQ(decoded.message_id, input.message_id);
        EXPECT_EQ(decoded.channel, input.channel);
        EXPECT_EQ(decoded.template_id, input.template_id);
        EXPECT_EQ(decoded.idempotency_key, input.idempotency_key);
        EXPECT_EQ(decoded.recipient, input.recipient);
        EXPECT_EQ(decoded.body, input.body);
        EXPECT_EQ(decoded.kid, "k-rand");
        EXPECT_EQ(decoded.exp, kNow + kRetention);
    }

    // Exact 1 MiB body succeeds; 1 MiB + 1 byte throws; invalid retention_s throws.
    dlq_record::DlqRecordInput max_input = MakeSampleInput();
    max_input.body.assign(dlq_record::kMaxBodyBytes, 'B');
    const std::string max_encoded =
        dlq_record::EncodeEncrypted(max_input, crypto, kNow, kRetention);
    const auto max_decoded = dlq_record::DecodeForReplay(max_encoded, &crypto, kNow);
    ASSERT_EQ(max_decoded.status, dlq_record::DlqDecodeStatus::OK);
    EXPECT_EQ(max_decoded.body.size(), dlq_record::kMaxBodyBytes);
    EXPECT_EQ(max_decoded.body, max_input.body);

    dlq_record::DlqRecordInput over_input = MakeSampleInput();
    over_input.body.assign(dlq_record::kMaxBodyBytes + 1, 'B');
    EXPECT_THROW(
        dlq_record::EncodeEncrypted(over_input, crypto, kNow, kRetention),
        std::invalid_argument);
    EXPECT_THROW(
        dlq_record::EncodeEncrypted(MakeSampleInput(), crypto, kNow, 0),
        std::invalid_argument);
    EXPECT_THROW(
        dlq_record::EncodeEncrypted(MakeSampleInput(), crypto, kNow, -60),
        std::invalid_argument);
}

TEST(DlqRecordTest, LeakTest_UniqueMarkersAbsentInEncryptedAndRedacted) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    dlq_record::DlqRecordInput input = MakeSampleInput();
    input.recipient = "SECRET_RECIPIENT_MARKER_9981@private.example";
    input.body = "SECRET_BODY_OTP_MARKER_482910";

    const std::string enc = dlq_record::EncodeEncrypted(input, crypto, 1000, 3600);
    EXPECT_EQ(enc.find("SECRET_RECIPIENT_MARKER_9981"), std::string::npos);
    EXPECT_EQ(enc.find("SECRET_BODY_OTP_MARKER_482910"), std::string::npos);
    EXPECT_EQ(enc.find("482910"), std::string::npos);

    const std::string red = dlq_record::EncodeRedacted(input);
    EXPECT_EQ(red.find("SECRET_RECIPIENT_MARKER_9981"), std::string::npos);
    EXPECT_EQ(red.find("SECRET_BODY_OTP_MARKER_482910"), std::string::npos);
    EXPECT_EQ(red.find("482910"), std::string::npos);
}

TEST(DlqRecordTest, TamperTable_EveryAadFieldProducesExactStatus) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    const dlq_record::DlqRecordInput input = MakeSampleInput();
    constexpr int64_t kNow = 1734400000;
    constexpr int64_t kRetention = 3600;
    const std::string encoded =
        dlq_record::EncodeEncrypted(input, crypto, kNow, kRetention);

    // kid -> UNKNOWN_KID
    {
        const std::string tampered = ReplaceJsonField(encoded, "kid", "\"k-unknown\"");
        ASSERT_FALSE(tampered.empty());
        const auto res = dlq_record::DecodeForReplay(tampered, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::UNKNOWN_KID);
        ExpectEmptyDecodedFields(res);
    }

    // v -> UNSUPPORTED_VERSION
    for (std::string_view bad_v : {"0", "2", "99"}) {
        const std::string tampered = ReplaceJsonField(encoded, "v", bad_v);
        ASSERT_FALSE(tampered.empty());
        const auto res = dlq_record::DecodeForReplay(tampered, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::UNSUPPORTED_VERSION);
        ExpectEmptyDecodedFields(res);
    }

    // exp moved backward (past now_s) -> EXPIRED
    {
        const std::string tampered =
            ReplaceJsonField(encoded, "exp", std::to_string(kNow - 1));
        ASSERT_FALSE(tampered.empty());
        const auto res = dlq_record::DecodeForReplay(tampered, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::EXPIRED);
        ExpectEmptyDecodedFields(res);
    }

    // exp moved forward -> AUTH_FAILED (proves exp is authenticated)
    {
        const std::string tampered =
            ReplaceJsonField(encoded, "exp", std::to_string(kNow + kRetention + 100));
        ASSERT_FALSE(tampered.empty());
        const auto res = dlq_record::DecodeForReplay(tampered, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::AUTH_FAILED);
        ExpectEmptyDecodedFields(res);
    }

    // All remaining AAD string fields -> AUTH_FAILED
    for (std::string_view field :
         {"tenant_id", "message_id", "channel", "template_id", "idempotency_key"}) {
        const std::string tampered = ReplaceJsonField(encoded, field, "\"tampered\"");
        ASSERT_FALSE(tampered.empty()) << "field=" << field;
        const auto res = dlq_record::DecodeForReplay(tampered, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::AUTH_FAILED) << "field=" << field;
        ExpectEmptyDecodedFields(res);
    }
}

TEST(DlqRecordTest, AadAmbiguity_LengthPrefixPreventsBoundaryCollisions) {
    EXPECT_NE(
        dlq_record::BuildAad(1, "k1", "ab", "c", 100, "SMS", "tpl", "idem"),
        dlq_record::BuildAad(1, "k1", "a", "bc", 100, "SMS", "tpl", "idem"));
    EXPECT_NE(
        dlq_record::BuildAad(1, "k1", "t", "m", 100, "ab", "c", "idem"),
        dlq_record::BuildAad(1, "k1", "t", "m", 100, "a", "bc", "idem"));
    EXPECT_NE(
        dlq_record::BuildAad(1, "k1", "t", "m", 100, "SMS", "ab", "c"),
        dlq_record::BuildAad(1, "k1", "t", "m", 100, "SMS", "a", "bc"));
    EXPECT_NE(
        dlq_record::BuildAad(1, "ab", "c", "m", 100, "SMS", "tpl", "idem"),
        dlq_record::BuildAad(1, "a", "bc", "m", 100, "SMS", "tpl", "idem"));
}

TEST(DlqRecordTest, InnerParser_TruncationLyingLengthAndTrailingBytes) {
    const std::string packed =
        dlq_record::detail::EncodeInnerPayload("+15551234567", "OTP 482910");
    dlq_record::detail::InnerPayload out;
    ASSERT_TRUE(dlq_record::detail::DecodeInnerPayload(packed, out));
    EXPECT_EQ(out.recipient, "+15551234567");
    EXPECT_EQ(out.body, "OTP 482910");

    // Truncation at every byte length 0..N-1
    for (size_t len = 0; len < packed.size(); ++len) {
        dlq_record::detail::InnerPayload truncated_out;
        EXPECT_FALSE(dlq_record::detail::DecodeInnerPayload(
            std::string_view(packed).substr(0, len), truncated_out))
            << "len=" << len;
        EXPECT_TRUE(truncated_out.recipient.empty());
        EXPECT_TRUE(truncated_out.body.empty());
    }

    // Lying length prefix 0xFFFFFFFF (recipient length and body length)
    {
        const std::string lying_recipient("\xFF\xFF\xFF\xFF" "abc", 7);
        dlq_record::detail::InnerPayload lying_out;
        EXPECT_FALSE(dlq_record::detail::DecodeInnerPayload(lying_recipient, lying_out));
        EXPECT_TRUE(lying_out.recipient.empty());
        EXPECT_TRUE(lying_out.body.empty());
    }
    {
        const std::string lying_body("\x01\x00\x00\x00" "a" "\xFF\xFF\xFF\xFF" "bc", 11);
        dlq_record::detail::InnerPayload lying_out;
        EXPECT_FALSE(dlq_record::detail::DecodeInnerPayload(lying_body, lying_out));
        EXPECT_TRUE(lying_out.recipient.empty());
        EXPECT_TRUE(lying_out.body.empty());
    }

    // Trailing bytes
    {
        std::string with_trailing = packed;
        with_trailing.push_back('\0');
        dlq_record::detail::InnerPayload trail_out;
        EXPECT_FALSE(dlq_record::detail::DecodeInnerPayload(with_trailing, trail_out));
        EXPECT_TRUE(trail_out.recipient.empty());
        EXPECT_TRUE(trail_out.body.empty());
    }
}

TEST(DlqRecordTest, WholeRecordRobustness_TruncationRandomByteFlipsAndDuplicateKeys) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    const dlq_record::DlqRecordInput input = MakeSampleInput();
    constexpr int64_t kNow = 1734400000;
    const std::string encoded = dlq_record::EncodeEncrypted(input, crypto, kNow, 3600);

    // Truncate at every byte length 0..N-1 -> never OK
    for (size_t len = 0; len < encoded.size(); ++len) {
        const auto res = dlq_record::DecodeForReplay(
            std::string_view(encoded).substr(0, len), &crypto, kNow);
        EXPECT_NE(res.status, dlq_record::DlqDecodeStatus::OK) << "len=" << len;
        ExpectEmptyDecodedFields(res);
    }

    // Flip 1,000 random bytes -> either non-OK or OK with identical replay fields
    constexpr uint64_t kFlipSeed = 0xF11F2026ULL;
    SCOPED_TRACE(::testing::Message() << "flip_seed=" << kFlipSeed);
    std::mt19937_64 rng(kFlipSeed);
    for (int i = 0; i < 1000; ++i) {
        std::string mutated = encoded;
        const size_t idx = static_cast<size_t>(rng() % mutated.size());
        const uint8_t mask = static_cast<uint8_t>(1u << (rng() % 8));
        mutated[idx] = static_cast<char>(static_cast<uint8_t>(mutated[idx]) ^ mask);

        const auto res = dlq_record::DecodeForReplay(mutated, &crypto, kNow);
        if (res.status == dlq_record::DlqDecodeStatus::OK) {
            EXPECT_EQ(res.tenant_id, input.tenant_id);
            EXPECT_EQ(res.message_id, input.message_id);
            EXPECT_EQ(res.channel, input.channel);
            EXPECT_EQ(res.template_id, input.template_id);
            EXPECT_EQ(res.idempotency_key, input.idempotency_key);
            EXPECT_EQ(res.recipient, input.recipient);
            EXPECT_EQ(res.body, input.body);
            EXPECT_EQ(res.kid, "k1");
            EXPECT_EQ(res.exp, kNow + 3600);
        } else {
            ExpectEmptyDecodedFields(res);
        }
    }

    // Duplicate JSON keys -> MALFORMED
    {
        std::string dup_v = encoded;
        dup_v.insert(1, "\"v\": 1, ");
        const auto res = dlq_record::DecodeForReplay(dup_v, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }
    {
        std::string dup_escaped_v = encoded;
        dup_escaped_v.insert(1, "\"\\u0076\": 1, ");
        const auto res = dlq_record::DecodeForReplay(dup_escaped_v, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }
    {
        std::string dup_tenant = encoded;
        dup_tenant.insert(1, "\"tenant_id\": \"evil\", ");
        const auto res = dlq_record::DecodeForReplay(dup_tenant, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }
}

TEST(DlqRecordTest, LegacyAndRedactedRecordsReturnLegacyOrRedacted) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    constexpr int64_t kNow = 1734400000;

    // Pre-v1 record matching DlqSanitizer::SerializeSanitized
    NotificationPayload legacy_payload{
        "legacy-msg-1",
        "tenant-legacy",
        "+15551234567",
        "SMS",
        "OTP 123456",
        2,
        std::chrono::steady_clock::now(),
        "idem-legacy-1",
        "otp_tpl"
    };
    const std::string legacy_json = DlqSanitizer::SerializeSanitized(
        legacy_payload, "TRANSIENT_HTTP_5XX", "503 timeout", 1734400000123LL);
    {
        const auto res = dlq_record::DecodeForReplay(legacy_json, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::LEGACY_OR_REDACTED);
        ExpectEmptyDecodedFields(res);
    }

    // v:1, mode:"redacted" record
    const std::string redacted_json = dlq_record::EncodeRedacted(MakeSampleInput());
    {
        const auto res = dlq_record::DecodeForReplay(redacted_json, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::LEGACY_OR_REDACTED);
        ExpectEmptyDecodedFields(res);
    }

    // Encrypted record whose decrypted body is literally "[REDACTED]"
    dlq_record::DlqRecordInput redacted_inner = MakeSampleInput();
    redacted_inner.body = "[REDACTED]";
    const std::string enc_redacted_body =
        dlq_record::EncodeEncrypted(redacted_inner, crypto, kNow, 3600);
    {
        const auto res = dlq_record::DecodeForReplay(enc_redacted_body, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::LEGACY_OR_REDACTED);
        ExpectEmptyDecodedFields(res);
    }
}

TEST(DlqRecordTest, ExpiryBoundary_NowEqualsExpIsExpired) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    const dlq_record::DlqRecordInput input = MakeSampleInput();
    constexpr int64_t kEncodeNow = 1734400000;
    constexpr int64_t kRetention = 600;
    constexpr int64_t kExp = kEncodeNow + kRetention;

    const std::string encoded =
        dlq_record::EncodeEncrypted(input, crypto, kEncodeNow, kRetention);

    const auto just_before = dlq_record::DecodeForReplay(encoded, &crypto, kExp - 1);
    EXPECT_EQ(just_before.status, dlq_record::DlqDecodeStatus::OK);
    EXPECT_EQ(just_before.body, input.body);

    const auto exact_exp = dlq_record::DecodeForReplay(encoded, &crypto, kExp);
    EXPECT_EQ(exact_exp.status, dlq_record::DlqDecodeStatus::EXPIRED);
    ExpectEmptyDecodedFields(exact_exp);

    const auto past_exp = dlq_record::DecodeForReplay(encoded, &crypto, kExp + 1);
    EXPECT_EQ(past_exp.status, dlq_record::DlqDecodeStatus::EXPIRED);
    ExpectEmptyDecodedFields(past_exp);
}

TEST(DlqRecordTest, RefusalCoverage_AllStatusesAndNullCrypto) {
    DlqCrypto crypto(DlqKeyEntry{"k1", std::string(kKeyA)});
    const dlq_record::DlqRecordInput input = MakeSampleInput();
    constexpr int64_t kNow = 1734400000;
    const std::string encoded = dlq_record::EncodeEncrypted(input, crypto, kNow, 3600);

    // OK
    {
        const auto res = dlq_record::DecodeForReplay(encoded, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::OK);
    }

    // UNKNOWN_KID when crypto == nullptr
    {
        const auto res = dlq_record::DecodeForReplay(encoded, nullptr, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::UNKNOWN_KID);
        ExpectEmptyDecodedFields(res);
    }

    // MALFORMED: > kMaxRecordBytes, trailing garbage, wrong types, bad iv/ct hex
    {
        const std::string oversized(dlq_record::kMaxRecordBytes + 1, ' ');
        const auto res = dlq_record::DecodeForReplay(oversized, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }
    {
        const auto res = dlq_record::DecodeForReplay(encoded + " extra", &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }
    {
        const std::string wrong_v_type = ReplaceJsonField(encoded, "v", "\"1\"");
        const auto res = dlq_record::DecodeForReplay(wrong_v_type, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }
    {
        const std::string bad_iv = ReplaceJsonField(encoded, "iv", "\"not-hex\"");
        const auto res = dlq_record::DecodeForReplay(bad_iv, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }
    {
        const std::string bad_mode = ReplaceJsonField(encoded, "mode", "\"unknown\"");
        const auto res = dlq_record::DecodeForReplay(bad_mode, &crypto, kNow);
        EXPECT_EQ(res.status, dlq_record::DlqDecodeStatus::MALFORMED);
        ExpectEmptyDecodedFields(res);
    }

    // Verify INTERNAL_ERROR enumerator is distinct from all other DlqDecodeStatus values
    EXPECT_NE(dlq_record::DlqDecodeStatus::INTERNAL_ERROR, dlq_record::DlqDecodeStatus::OK);
    EXPECT_NE(dlq_record::DlqDecodeStatus::INTERNAL_ERROR, dlq_record::DlqDecodeStatus::AUTH_FAILED);
    EXPECT_NE(dlq_record::DlqDecodeStatus::INTERNAL_ERROR, dlq_record::DlqDecodeStatus::MALFORMED);
}
