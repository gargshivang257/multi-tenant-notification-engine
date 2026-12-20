#ifndef DLQ_MANAGER_HPP
#define DLQ_MANAGER_HPP

#include "gateway/IdempotencyEngine.hpp"
#include "gateway/NotificationPayload.hpp"
#include "worker/DlqCrypto.hpp"
#include "worker/DlqRecord.hpp"
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

inline int64_t DefaultDlqNowSeconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct DlqConfig {
    std::string redis_host{};
    int redis_port{0};
    std::string stream_key{"dlq:notifications"};
    std::string fallback_file_path{};
    dlq_record::DlqBodyMode body_mode{dlq_record::DlqBodyMode::REDACTED};
    int64_t retention_seconds{86400};
    std::shared_ptr<const DlqCrypto> crypto{nullptr};
    std::function<int64_t()> now_s{DefaultDlqNowSeconds};
};

struct DlqConfigStartupReport {
    std::string status_line;
    std::optional<std::string> warning_line;
};

void ValidateDlqConfig(const DlqConfig& cfg);
DlqConfigStartupReport BuildDlqConfigStartupReport(const DlqConfig& cfg);

struct DlqRecord {
    NotificationPayload payload;
    ErrorCategory category{ErrorCategory::NONE};
    std::string error_detail;
    std::string sanitized_json;
    int32_t attempt_count{0};
    int64_t timestamp_ms{0};
    std::string stream_entry_id{};
};

enum class DlqPersistResult {
    REDIS_STREAM,
    JSONL_FILE,
    MEMORY_ONLY
};

class DlqManager {
public:
    explicit DlqManager(DlqConfig config);
    explicit DlqManager(std::string fallback_file_path = "",
                        std::string stream_key = "dlq:notifications");

    static std::string ErrorCategoryToString(ErrorCategory category);
    static ErrorCategory StringToErrorCategory(const std::string& category_str);

    DlqPersistResult RouteToDeadLetterDetailed(const NotificationPayload& payload,
                                               ErrorCategory category,
                                               const std::string& error_detail);

    bool RouteToDeadLetter(const NotificationPayload& payload,
                           ErrorCategory category,
                           const std::string& error_detail);

    // Reads persisted DLQ entries from Redis Stream (XRANGE), JSONL fallback file,
    // or in-memory fallback. max_batch == 0 reads all available entries.
    std::vector<DlqRecord> ReadPersistedEntries(size_t max_batch = 0) const;

    // Removes replayed entries from the underlying store (XDEL on Redis Stream).
    void AcknowledgeReplayed(const std::vector<DlqRecord>& replayed);

    std::vector<DlqRecord> DrainDlq(size_t max_batch);

    size_t GetPersistedCount() const;
    size_t GetPendingFallbackCount() const;
    uint64_t GetTotalRoutedCount() const;
    bool HasRedisConnection() const noexcept {
        return redis_pool_ && redis_pool_->HasAnyConnection();
    }

    void ClearForTesting();

private:
    struct LocalFallbackEntry {
        std::string record_json;
        ErrorCategory category{ErrorCategory::NONE};
        std::string error_detail;
        std::string message_id;
        std::string tenant_id;
        std::string idempotency_key;
        std::string channel;
        std::string template_id;
        int32_t attempt_count{0};
        int64_t timestamp_ms{0};
    };

    std::string BuildDlqRecordJson(const NotificationPayload& payload,
                                   const std::string& category_str,
                                   const std::string& error_detail,
                                   int64_t timestamp_ms) const;
    bool PersistToRedisStream(const NotificationPayload& payload,
                              const std::string& category_str,
                              const std::string& error_detail,
                              const std::string& sanitized_json,
                              int64_t timestamp_ms);
    bool AppendJsonlWithFsync(const std::string& jsonl_line);
    std::vector<DlqRecord> ReadJsonlFile(size_t max_batch) const;

    DlqConfig config_;
    std::unique_ptr<RedisConnectionPool> redis_pool_;

    mutable std::mutex mutex_;
    std::deque<LocalFallbackEntry> local_fallback_;
    std::atomic<uint64_t> total_routed_{0};
};

#endif
