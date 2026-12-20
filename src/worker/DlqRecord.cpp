#include "worker/DlqRecord.hpp"
#include "worker/DlqSanitizer.hpp"

#include <openssl/crypto.h>

#include <charconv>
#include <limits>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <unordered_set>
#include <utility>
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

std::string_view TruncateToCap(std::string_view s,
                               size_t max_bytes,
                               bool& truncated) noexcept {
    if (s.size() <= max_bytes) {
        return s;
    }
    truncated = true;
    return s.substr(0, max_bytes);
}

std::string SerializeRecordJson(std::string_view mode,
                                std::string_view kid,
                                int64_t exp,
                                std::string_view tenant_id,
                                std::string_view message_id,
                                std::string_view channel,
                                std::string_view template_id,
                                std::string_view idempotency_key,
                                std::string_view masked_recipient,
                                std::string_view error_detail,
                                std::string_view category,
                                int32_t attempt_count,
                                int64_t timestamp_ms,
                                bool truncated,
                                const DlqEncryptedEnvelope* envelope) {
    std::ostringstream json;
    json.imbue(std::locale::classic());
    json << "{"
         << "\"v\": " << kRecordVersion << ", "
         << "\"mode\": \"" << DlqSanitizer::EscapeJson(mode) << "\", ";
    if (!kid.empty() || envelope != nullptr) {
        json << "\"kid\": \"" << DlqSanitizer::EscapeJson(kid) << "\", "
             << "\"exp\": " << exp << ", ";
    }
    json << "\"tenant_id\": \"" << DlqSanitizer::EscapeJson(tenant_id) << "\", "
         << "\"message_id\": \"" << DlqSanitizer::EscapeJson(message_id) << "\", "
         << "\"channel\": \"" << DlqSanitizer::EscapeJson(channel) << "\", "
         << "\"template_id\": \"" << DlqSanitizer::EscapeJson(template_id) << "\", "
         << "\"idempotency_key\": \"" << DlqSanitizer::EscapeJson(idempotency_key) << "\", "
         << "\"recipient\": \"" << DlqSanitizer::EscapeJson(masked_recipient) << "\", "
         << "\"error\": \"" << DlqSanitizer::EscapeJson(error_detail) << "\", "
         << "\"category\": \"" << DlqSanitizer::EscapeJson(category) << "\", "
         << "\"attempt_count\": " << attempt_count << ", "
         << "\"timestamp\": " << timestamp_ms;
    if (truncated) {
        json << ", \"truncated\": true";
    }
    if (envelope != nullptr) {
        json << ", \"iv\": \"" << DlqSanitizer::EscapeJson(envelope->iv_hex) << "\", "
             << "\"ct\": \"" << DlqSanitizer::EscapeJson(envelope->ciphertext_hex) << "\"";
    } else {
        json << ", \"body\": \"[REDACTED]\"";
    }
    json << "}";
    return json.str();
}

int JsonHexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool ParseHex4(std::string_view input, size_t& pos, uint32_t& code_unit) noexcept {
    if (pos > input.size() || input.size() - pos < 4) {
        return false;
    }
    uint32_t val = 0;
    for (size_t i = 0; i < 4; ++i) {
        const int nib = JsonHexNibble(input[pos + i]);
        if (nib < 0) {
            return false;
        }
        val = (val << 4) | static_cast<uint32_t>(nib);
    }
    pos += 4;
    code_unit = val;
    return true;
}

void AppendUtf8CodePoint(std::string& dst, uint32_t cp) {
    if (cp <= 0x7Fu) {
        dst.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        dst.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        dst.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        dst.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        dst.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class StrictJsonParser {
public:
    explicit StrictJsonParser(std::string_view input) noexcept : input_(input) {}

    struct ParsedRecord {
        bool has_v{false};
        int64_t v{0};
        bool has_mode{false};
        std::string mode;
        bool has_kid{false};
        std::string kid;
        bool has_exp{false};
        int64_t exp{0};
        bool has_tenant_id{false};
        std::string tenant_id;
        bool has_message_id{false};
        std::string message_id;
        bool has_channel{false};
        std::string channel;
        bool has_template_id{false};
        std::string template_id;
        bool has_idempotency_key{false};
        std::string idempotency_key;
        bool has_iv{false};
        std::string iv;
        bool has_ct{false};
        std::string ct;
        bool has_body{false};
        std::string body;
    };

    bool ParseTopLevel(ParsedRecord& out) {
        SkipWs();
        if (!Consume('{')) {
            return false;
        }
        SkipWs();
        if (Consume('}')) {
            SkipWs();
            return pos_ == input_.size();
        }

        std::unordered_set<std::string> seen_keys;
        while (true) {
            SkipWs();
            std::string key;
            if (!ParseString(key)) {
                return false;
            }
            if (!seen_keys.insert(key).second) {
                return false; // Duplicate key
            }

            SkipWs();
            if (!Consume(':')) {
                return false;
            }
            SkipWs();

            if (!ParseFieldValue(key, out)) {
                return false;
            }

            SkipWs();
            if (Consume('}')) {
                break;
            }
            if (!Consume(',')) {
                return false;
            }
        }

        SkipWs();
        return pos_ == input_.size();
    }

private:
    static constexpr int kMaxNestingDepth = 16;

    void SkipWs() noexcept {
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool Consume(char expected) noexcept {
        if (pos_ < input_.size() && input_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool ParseString(std::string& out) {
        if (!Consume('\"')) {
            return false;
        }
        out.clear();
        while (pos_ < input_.size()) {
            const char ch = input_[pos_++];
            const auto uch = static_cast<unsigned char>(ch);
            if (ch == '\"') {
                return true;
            }
            if (uch < 0x20u) {
                return false; // Unescaped control character
            }
            if (ch != '\\') {
                out.push_back(ch);
                continue;
            }
            if (pos_ >= input_.size()) {
                return false;
            }
            const char esc = input_[pos_++];
            switch (esc) {
                case '\"': out.push_back('\"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!ParseHex4(input_, pos_, cp)) {
                        return false;
                    }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (input_.size() - pos_ < 2 ||
                            input_[pos_] != '\\' || input_[pos_ + 1] != 'u') {
                            return false;
                        }
                        pos_ += 2;
                        uint32_t low = 0;
                        if (!ParseHex4(input_, pos_, low) || low < 0xDC00u || low > 0xDFFFu) {
                            return false;
                        }
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        return false;
                    }
                    AppendUtf8CodePoint(out, cp);
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool ParseInt64(int64_t& out) noexcept {
        const size_t start = pos_;
        if (pos_ < input_.size() && input_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= input_.size()) {
            return false;
        }
        if (input_[pos_] == '0') {
            ++pos_;
            if (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                return false; // Leading zero not allowed in JSON
            }
        } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            return false;
        }

        if (pos_ < input_.size() &&
            (input_[pos_] == '.' || input_[pos_] == 'e' || input_[pos_] == 'E')) {
            return false; // Must be integer, not float/exponent
        }

        int64_t parsed = 0;
        const auto [ptr, ec] =
            std::from_chars(input_.data() + start, input_.data() + pos_, parsed);
        if (ec != std::errc{} || ptr != input_.data() + pos_) {
            return false;
        }
        out = parsed;
        return true;
    }

    bool SkipNumber() noexcept {
        if (pos_ < input_.size() && input_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= input_.size()) {
            return false;
        }
        if (input_[pos_] == '0') {
            ++pos_;
            if (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                return false;
            }
        } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            return false;
        }
        if (pos_ < input_.size() && input_[pos_] == '.') {
            ++pos_;
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                return false;
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                return false;
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        }
        return true;
    }

    bool SkipLiteral(std::string_view lit) noexcept {
        if (input_.size() - pos_ < lit.size()) {
            return false;
        }
        if (input_.substr(pos_, lit.size()) != lit) {
            return false;
        }
        pos_ += lit.size();
        return true;
    }

    bool SkipValue(int depth) {
        if (depth > kMaxNestingDepth || pos_ >= input_.size()) {
            return false;
        }
        const char c = input_[pos_];
        if (c == '\"') {
            std::string dummy;
            return ParseString(dummy);
        }
        if (c == '{') {
            ++pos_;
            SkipWs();
            if (Consume('}')) {
                return true;
            }
            std::unordered_set<std::string> nested_keys;
            while (true) {
                SkipWs();
                std::string k;
                if (!ParseString(k) || !nested_keys.insert(k).second) {
                    return false;
                }
                SkipWs();
                if (!Consume(':')) {
                    return false;
                }
                SkipWs();
                if (!SkipValue(depth + 1)) {
                    return false;
                }
                SkipWs();
                if (Consume('}')) {
                    return true;
                }
                if (!Consume(',')) {
                    return false;
                }
            }
        }
        if (c == '[') {
            ++pos_;
            SkipWs();
            if (Consume(']')) {
                return true;
            }
            while (true) {
                SkipWs();
                if (!SkipValue(depth + 1)) {
                    return false;
                }
                SkipWs();
                if (Consume(']')) {
                    return true;
                }
                if (!Consume(',')) {
                    return false;
                }
            }
        }
        if (c == 't') return SkipLiteral("true");
        if (c == 'f') return SkipLiteral("false");
        if (c == 'n') return SkipLiteral("null");
        if (c == '-' || (c >= '0' && c <= '9')) return SkipNumber();
        return false;
    }

    bool ParseFieldValue(std::string_view key, ParsedRecord& out) {
        if (key == "v") {
            out.has_v = true;
            return ParseInt64(out.v);
        }
        if (key == "exp") {
            out.has_exp = true;
            return ParseInt64(out.exp);
        }
        if (key == "mode") {
            out.has_mode = true;
            return ParseString(out.mode);
        }
        if (key == "kid") {
            out.has_kid = true;
            return ParseString(out.kid);
        }
        if (key == "tenant_id") {
            out.has_tenant_id = true;
            return ParseString(out.tenant_id);
        }
        if (key == "message_id") {
            out.has_message_id = true;
            return ParseString(out.message_id);
        }
        if (key == "channel") {
            out.has_channel = true;
            return ParseString(out.channel);
        }
        if (key == "template_id") {
            out.has_template_id = true;
            return ParseString(out.template_id);
        }
        if (key == "idempotency_key") {
            out.has_idempotency_key = true;
            return ParseString(out.idempotency_key);
        }
        if (key == "iv") {
            out.has_iv = true;
            return ParseString(out.iv);
        }
        if (key == "ct") {
            out.has_ct = true;
            return ParseString(out.ct);
        }
        if (key == "body") {
            out.has_body = true;
            return ParseString(out.body);
        }
        return SkipValue(1);
    }

    std::string_view input_;
    size_t pos_{0};
};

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
                            int64_t retention_s,
                            bool* was_truncated) {
    if (was_truncated != nullptr) {
        *was_truncated = false;
    }
    if (retention_s <= 0) {
        throw std::invalid_argument("DLQ retention_s must be positive");
    }
    if (now_s > 0 && retention_s > std::numeric_limits<int64_t>::max() - now_s) {
        throw std::invalid_argument("DLQ expiration timestamp overflows int64_t");
    }
    if (input.recipient.empty() || input.recipient.size() > kMaxRecipientBytes) {
        throw std::invalid_argument(
            "DLQ recipient must be 1..kMaxRecipientBytes bytes");
    }
    if (input.tenant_id.empty() || input.tenant_id.size() > kMaxIdFieldBytes ||
        input.message_id.empty() || input.message_id.size() > kMaxIdFieldBytes ||
        input.channel.empty() || input.channel.size() > kMaxIdFieldBytes) {
        throw std::invalid_argument(
            "DLQ tenant_id, message_id, and channel must be 1..kMaxIdFieldBytes bytes");
    }
    if (input.template_id.size() > kMaxIdFieldBytes ||
        input.idempotency_key.size() > kMaxIdFieldBytes) {
        throw std::invalid_argument(
            "DLQ template_id and idempotency_key must not exceed kMaxIdFieldBytes");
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

    bool truncated = false;
    const std::string masked_recipient = DlqSanitizer::MaskRecipient(input.recipient);
    const std::string_view capped_masked =
        TruncateToCap(masked_recipient, kMaxRecipientBytes, truncated);
    const std::string_view capped_error =
        TruncateToCap(input.error_detail, kMaxErrorDetailBytes, truncated);
    const std::string_view capped_category =
        TruncateToCap(input.category, kMaxIdFieldBytes, truncated);

    std::string json = SerializeRecordJson(
        "encrypted",
        env.kid,
        exp,
        input.tenant_id,
        input.message_id,
        input.channel,
        input.template_id,
        input.idempotency_key,
        capped_masked,
        capped_error,
        capped_category,
        input.attempt_count,
        input.timestamp_ms,
        truncated,
        &env);
    if (json.size() > kMaxRecordBytes) {
        throw std::invalid_argument("Encoded encrypted DLQ record exceeds kMaxRecordBytes");
    }
    if (was_truncated != nullptr) {
        *was_truncated = truncated;
    }
    return json;
}

std::string EncodeRedacted(const DlqRecordInput& input, bool* was_truncated) {
    bool truncated = false;
    const std::string masked_recipient = DlqSanitizer::MaskRecipient(input.recipient);
    const std::string_view capped_tenant =
        TruncateToCap(input.tenant_id, kMaxIdFieldBytes, truncated);
    const std::string_view capped_msg =
        TruncateToCap(input.message_id, kMaxIdFieldBytes, truncated);
    const std::string_view capped_channel =
        TruncateToCap(input.channel, kMaxIdFieldBytes, truncated);
    const std::string_view capped_tpl =
        TruncateToCap(input.template_id, kMaxIdFieldBytes, truncated);
    const std::string_view capped_idem =
        TruncateToCap(input.idempotency_key, kMaxIdFieldBytes, truncated);
    const std::string_view capped_masked =
        TruncateToCap(masked_recipient, kMaxRecipientBytes, truncated);
    const std::string_view capped_error =
        TruncateToCap(input.error_detail, kMaxErrorDetailBytes, truncated);
    const std::string_view capped_category =
        TruncateToCap(input.category, kMaxIdFieldBytes, truncated);

    if (was_truncated != nullptr) {
        *was_truncated = truncated;
    }
    return SerializeRecordJson(
        "redacted",
        "",
        0,
        capped_tenant,
        capped_msg,
        capped_channel,
        capped_tpl,
        capped_idem,
        capped_masked,
        capped_error,
        capped_category,
        input.attempt_count,
        input.timestamp_ms,
        truncated,
        nullptr);
}

DlqDecodeResult DecodeForReplay(std::string_view record_json,
                                const DlqCrypto* crypto,
                                int64_t now_s) {
    if (record_json.size() > kMaxRecordBytes) {
        return {DlqDecodeStatus::MALFORMED};
    }

    StrictJsonParser::ParsedRecord parsed;
    StrictJsonParser parser(record_json);
    if (!parser.ParseTopLevel(parsed)) {
        return {DlqDecodeStatus::MALFORMED};
    }

    if (!parsed.has_v) {
        return {DlqDecodeStatus::LEGACY_OR_REDACTED};
    }
    if (parsed.v != kRecordVersion) {
        return {DlqDecodeStatus::UNSUPPORTED_VERSION};
    }
    if (!parsed.has_mode) {
        return {DlqDecodeStatus::MALFORMED};
    }
    if (parsed.mode == "redacted") {
        return {DlqDecodeStatus::LEGACY_OR_REDACTED};
    }
    if (parsed.mode != "encrypted") {
        return {DlqDecodeStatus::MALFORMED};
    }
    if (parsed.has_body && parsed.body == "[REDACTED]") {
        return {DlqDecodeStatus::LEGACY_OR_REDACTED};
    }

    if (!parsed.has_kid || !parsed.has_exp || !parsed.has_tenant_id ||
        !parsed.has_message_id || !parsed.has_channel || !parsed.has_template_id ||
        !parsed.has_idempotency_key || !parsed.has_iv || !parsed.has_ct ||
        parsed.kid.empty() || parsed.iv.empty() || parsed.ct.empty() ||
        parsed.tenant_id.empty() || parsed.message_id.empty() ||
        parsed.channel.empty() ||
        parsed.tenant_id.size() > kMaxIdFieldBytes ||
        parsed.message_id.size() > kMaxIdFieldBytes ||
        parsed.channel.size() > kMaxIdFieldBytes ||
        parsed.template_id.size() > kMaxIdFieldBytes ||
        parsed.idempotency_key.size() > kMaxIdFieldBytes) {
        return {DlqDecodeStatus::MALFORMED};
    }

    if (crypto == nullptr) {
        return {DlqDecodeStatus::UNKNOWN_KID};
    }
    if (now_s >= parsed.exp) {
        return {DlqDecodeStatus::EXPIRED};
    }

    const std::string aad = BuildAad(
        static_cast<int32_t>(parsed.v),
        parsed.kid,
        parsed.tenant_id,
        parsed.message_id,
        parsed.exp,
        parsed.channel,
        parsed.template_id,
        parsed.idempotency_key);

    DlqEncryptedEnvelope env;
    env.kid = parsed.kid;
    env.iv_hex = parsed.iv;
    env.ciphertext_hex = parsed.ct;

    DlqDecryptResult dec = crypto->Decrypt(env, aad);
    struct DecryptCleaner {
        std::string& pt;
        ~DecryptCleaner() {
            if (!pt.empty()) {
                OPENSSL_cleanse(pt.data(), pt.size());
                pt.clear();
            }
        }
    } dec_cleaner{dec.plaintext};

    switch (dec.status) {
        case DlqDecryptStatus::OK:
            break;
        case DlqDecryptStatus::UNKNOWN_KID:
            return {DlqDecodeStatus::UNKNOWN_KID};
        case DlqDecryptStatus::INVALID_ENVELOPE:
            return {DlqDecodeStatus::MALFORMED};
        case DlqDecryptStatus::AUTH_FAILED:
            return {DlqDecodeStatus::AUTH_FAILED};
        case DlqDecryptStatus::INTERNAL_ERROR:
            return {DlqDecodeStatus::INTERNAL_ERROR};
    }

    if (now_s >= parsed.exp) {
        return {DlqDecodeStatus::EXPIRED};
    }

    detail::InnerPayload inner;
    if (!detail::DecodeInnerPayload(dec.plaintext, inner)) {
        return {DlqDecodeStatus::MALFORMED};
    }

    if (inner.recipient.empty()) {
        if (!inner.body.empty()) {
            OPENSSL_cleanse(inner.body.data(), inner.body.size());
            inner.body.clear();
        }
        return {DlqDecodeStatus::MALFORMED};
    }

    if (inner.body == "[REDACTED]") {
        if (!inner.recipient.empty()) {
            OPENSSL_cleanse(inner.recipient.data(), inner.recipient.size());
            inner.recipient.clear();
        }
        OPENSSL_cleanse(inner.body.data(), inner.body.size());
        inner.body.clear();
        return {DlqDecodeStatus::LEGACY_OR_REDACTED};
    }

    DlqDecodeResult result;
    result.status = DlqDecodeStatus::OK;
    result.tenant_id = std::move(parsed.tenant_id);
    result.message_id = std::move(parsed.message_id);
    result.channel = std::move(parsed.channel);
    result.template_id = std::move(parsed.template_id);
    result.idempotency_key = std::move(parsed.idempotency_key);
    result.recipient = std::move(inner.recipient);
    result.body = std::move(inner.body);
    result.kid = std::move(parsed.kid);
    result.exp = parsed.exp;
    return result;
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
    if (!ReadLengthPrefixed(bytes, offset, kMaxRecipientBytes, out.recipient) ||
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
