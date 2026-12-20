#ifndef DLQ_RECORD_HPP
#define DLQ_RECORD_HPP

#include "worker/DlqCrypto.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace dlq_record {

inline constexpr int32_t kRecordVersion = 1;
inline constexpr size_t kMaxBodyBytes = 1024 * 1024;
inline constexpr size_t kMaxRecordBytes = 4 * 1024 * 1024;
inline constexpr size_t kMaxRecipientBytes = 512;
inline constexpr size_t kMaxIdFieldBytes = 256;
inline constexpr size_t kMaxErrorDetailBytes = 1024;

enum class DlqBodyMode {
    ENCRYPTED,
    REDACTED
};

enum class DlqDecodeStatus {
    OK,
    LEGACY_OR_REDACTED,
    MALFORMED,
    UNSUPPORTED_VERSION,
    EXPIRED,
    UNKNOWN_KID,
    AUTH_FAILED,
    INTERNAL_ERROR
};

struct DlqRecordInput {
    std::string tenant_id{};
    std::string message_id{};
    std::string channel{};
    std::string template_id{};
    std::string idempotency_key{};
    std::string recipient{};
    std::string body{};
    std::string error_detail;
    std::string category;
    int32_t attempt_count{0};
    int64_t timestamp_ms{0};
};

struct DlqDecodeResult {
    DlqDecodeStatus status{DlqDecodeStatus::MALFORMED};
    std::string tenant_id{};
    std::string message_id{};
    std::string channel{};
    std::string template_id{};
    std::string idempotency_key{};
    std::string recipient{};
    std::string body{};
    std::string kid{};
    int64_t exp{0};

    explicit operator bool() const noexcept {
        return status == DlqDecodeStatus::OK;
    }
};

std::string BuildAad(int32_t version,
                     std::string_view kid,
                     std::string_view tenant_id,
                     std::string_view message_id,
                     int64_t exp,
                     std::string_view channel,
                     std::string_view template_id,
                     std::string_view idempotency_key);

std::string EncodeEncrypted(const DlqRecordInput& input,
                            const DlqCrypto& crypto,
                            int64_t now_s,
                            int64_t retention_s,
                            bool* was_truncated = nullptr);

std::string EncodeRedacted(const DlqRecordInput& input,
                           bool* was_truncated = nullptr);

DlqDecodeResult DecodeForReplay(std::string_view record_json,
                                const DlqCrypto* crypto,
                                int64_t now_s);

namespace detail {

struct InnerPayload {
    std::string recipient{};
    std::string body{};
};

std::string EncodeInnerPayload(std::string_view recipient, std::string_view body);
bool DecodeInnerPayload(std::string_view bytes, InnerPayload& out);

} // namespace detail

} // namespace dlq_record

#endif
