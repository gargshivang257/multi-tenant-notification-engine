#include "worker/DlqRecord.hpp"
#include "worker/DlqSanitizer.hpp"

#include <openssl/crypto.h>

#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace dlq_record {
namespace {

void AppendU32Le(std::string& dst, uint32_t val) {
    dst.push_back(static_cast<char>(val & 0xFFu));
    dst.push_back(static_cast<char>((val >> 8) & 0xFFu));
    dst.push_back(static_cast<char>((val >> 16) & 0xFFu));
    dst.push_back(static_cast<char>((val >> 24) & 0xFFu));
}

void AppendU64Le(std::string& dst, uint64_t val) {
    for (int shift = 0; shift < 64; shift += 8) {
        dst.push_back(static_cast<char>((val >> shift) & 0xFFu));
    }
}

void AppendLengthPrefixed(std::string& dst, std::string_view field) {
    if (field.size() > static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
        throw std::invalid_argument("Field exceeds 32-bit length prefix limit");
    }
    AppendU32Le(dst, static_cast<uint32_t>(field.size()));
    dst.append(field);
}

bool ReadU32Le(std::string_view bytes, size_t& offset, uint32_t& out) noexcept {
    if (offset > bytes.size() || bytes.size() - offset < 4) {
        return false;
    }
    const auto b0 = static_cast<uint8_t>(bytes[offset]);
    const auto b1 = static_cast<uint8_t>(bytes[offset + 1]);
    const auto b2 = static_cast<uint8_t>(bytes[offset + 2]);
    const auto b3 = static_cast<uint8_t>(bytes[offset + 3]);
    out = static_cast<uint32_t>(b0) |
          (static_cast<uint32_t>(b1) << 8) |
          (static_cast<uint32_t>(b2) << 16) |
          (static_cast<uint32_t>(b3) << 24);
    offset += 4;
    return true;
}

bool ReadLengthPrefixed(std::string_view bytes,
                        size_t& offset,
                        size_t max_len,
                        std::string& out) noexcept {
    uint32_t len = 0;
    if (!ReadU32Le(bytes, offset, len)) {
        return false;
    }
    const size_t len_sz = static_cast<size_t>(len);
    const size_t remaining = bytes.size() - offset;
    if (len_sz > max_len || len_sz > remaining) {
        return false;
    }
    out.assign(bytes.data() + offset, len_sz);
    offset += len_sz;
    return true;
}

std::string SerializeRecordJson(const DlqRecordInput& input,
                                std::string_view mode,
                                std::string_view kid,
                                int64_t exp,
                                const DlqEncryptedEnvelope* envelope) {
    const std::string masked_recipient = DlqSanitizer::MaskRecipient(input.recipient);
    std::ostringstream json;
    json << "{"
         << "\"v\": " << kRecordVersion << ", "
         << "\"mode\": \"" << DlqSanitizer::EscapeJson(mode) << "\", ";
    if (!kid.empty() || envelope != nullptr) {
        json << "\"kid\": \"" << DlqSanitizer::EscapeJson(kid) << "\", "
             << "\"exp\": " << exp << ", ";
    }
    json << "\"tenant_id\": \"" << DlqSanitizer::EscapeJson(input.tenant_id) << "\", "
         << "\"message_id\": \"" << DlqSanitizer::EscapeJson(input.message_id) << "\", "
         << "\"channel\": \"" << DlqSanitizer::EscapeJson(input.channel) << "\", "
         << "\"template_id\": \"" << DlqSanitizer::EscapeJson(input.template_id) << "\", "
         << "\"idempotency_key\": \"" << DlqSanitizer::EscapeJson(input.idempotency_key) << "\", "
         << "\"recipient\": \"" << DlqSanitizer::EscapeJson(masked_recipient) << "\", "
         << "\"error\": \"" << DlqSanitizer::EscapeJson(input.error_detail) << "\", "
         << "\"category\": \"" << DlqSanitizer::EscapeJson(input.category) << "\", "
         << "\"attempt_count\": " << input.attempt_count << ", "
         << "\"timestamp\": " << input.timestamp_ms;
    if (envelope != nullptr) {
        json << ", \"iv\": \"" << DlqSanitizer::EscapeJson(envelope->iv_hex) << "\", "
             << "\"ct\": \"" << DlqSanitizer::EscapeJson(envelope->ciphertext_hex) << "\"";
    } else {
        json << ", \"body\": \"[REDACTED]\"";
    }
    json << "}";
    return json.str();
}

} // namespace

std::string BuildAad(int32_t version,
                     std::string_view kid,
                     std::string_view tenant_id,
                     std::string_view message_id,
                     int64_t exp,
                     std::string_view channel,
                     std::string_view template_id,
                     std::string_view idempotency_key) {
    constexpr std::string_view kDomainTag = "dlq/v1";
    const size_t total_size =
        kDomainTag.size() + 4 + 8 +
        (4 + kid.size()) +
        (4 + tenant_id.size()) +
        (4 + message_id.size()) +
        (4 + channel.size()) +
        (4 + template_id.size()) +
        (4 + idempotency_key.size());

    std::string aad;
    aad.reserve(total_size);
    aad.append(kDomainTag);
    AppendU32Le(aad, static_cast<uint32_t>(version));
    AppendLengthPrefixed(aad, kid);
    AppendLengthPrefixed(aad, tenant_id);
    AppendLengthPrefixed(aad, message_id);
    AppendU64Le(aad, static_cast<uint64_t>(exp));
    AppendLengthPrefixed(aad, channel);
    AppendLengthPrefixed(aad, template_id);
    AppendLengthPrefixed(aad, idempotency_key);
    return aad;
}

std::string EncodeEncrypted(const DlqRecordInput& input,
                            const DlqCrypto& crypto,
                            int64_t now_s,
                            int64_t retention_s) {
    if (retention_s <= 0) {
        throw std::invalid_argument("DLQ retention_s must be positive");
    }
    if (now_s > 0 && retention_s > std::numeric_limits<int64_t>::max() - now_s) {
        throw std::invalid_argument("DLQ expiration timestamp overflows int64_t");
    }
    if (input.body.size() > kMaxBodyBytes) {
        throw std::invalid_argument("DLQ payload body exceeds kMaxBodyBytes");
    }

    const int64_t exp = now_s + retention_s;
    std::string inner_pt = detail::EncodeInnerPayload(input.recipient, input.body);
    struct PlaintextCleaner {
        std::string& buf;
        ~PlaintextCleaner() {
            if (!buf.empty()) {
                OPENSSL_cleanse(buf.data(), buf.size());
                buf.clear();
            }
        }
    } cleaner{inner_pt};

    const std::string& kid = crypto.PrimaryKid();
    const std::string aad = BuildAad(
        kRecordVersion,
        kid,
        input.tenant_id,
        input.message_id,
        exp,
        input.channel,
        input.template_id,
        input.idempotency_key);

    const DlqEncryptedEnvelope env = crypto.Encrypt(inner_pt, aad);
    std::string json = SerializeRecordJson(input, "encrypted", env.kid, exp, &env);
    if (json.size() > kMaxRecordBytes) {
        throw std::invalid_argument("Encoded encrypted DLQ record exceeds kMaxRecordBytes");
    }
    return json;
}

std::string EncodeRedacted(const DlqRecordInput& input) {
    std::string json = SerializeRecordJson(input, "redacted", "", 0, nullptr);
    if (json.size() > kMaxRecordBytes) {
        throw std::invalid_argument("Encoded redacted DLQ record exceeds kMaxRecordBytes");
    }
    return json;
}

namespace detail {

std::string EncodeInnerPayload(std::string_view recipient, std::string_view body) {
    constexpr size_t kMaxU32 = static_cast<size_t>(std::numeric_limits<uint32_t>::max());
    if (recipient.size() > kMaxU32 || body.size() > kMaxU32) {
        throw std::invalid_argument("Inner payload field exceeds 32-bit length limit");
    }
    std::string encoded;
    encoded.reserve(8 + recipient.size() + body.size());
    AppendLengthPrefixed(encoded, recipient);
    AppendLengthPrefixed(encoded, body);
    return encoded;
}

bool DecodeInnerPayload(std::string_view bytes, InnerPayload& out) {
    out.recipient.clear();
    out.body.clear();

    size_t offset = 0;
    if (!ReadLengthPrefixed(bytes, offset, kMaxRecordBytes, out.recipient) ||
        !ReadLengthPrefixed(bytes, offset, kMaxBodyBytes, out.body) ||
        offset != bytes.size()) {
        out.recipient.clear();
        out.body.clear();
        return false;
    }
    return true;
}

} // namespace detail
} // namespace dlq_record
