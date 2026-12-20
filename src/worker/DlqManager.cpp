#include "worker/DlqManager.hpp"
#include "worker/DlqSanitizer.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <utility>

#ifdef _WIN32
#include <io.h>
#include <sys/stat.h>
#else
#include <unistd.h>
#endif

namespace {

// Minimal JSON field extractor for flat JSON objects written by DlqSanitizer / JSONL.
std::string ExtractJsonStringField(const std::string& json, const std::string& field) {
    const std::string pattern = "\"" + field + "\":";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos) {
        return "";
    }
    pos += pattern.size();
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) {
        ++pos;
    }
    if (pos >= json.size() || json[pos] != '\"') {
        return "";
    }
    ++pos;
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\"') {
            break;
        }
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            switch (esc) {
                case '\"': out.push_back('\"'); break;
                case '\\': out.push_back('\\'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return out;
}

int64_t ExtractJsonIntField(const std::string& json, const std::string& field) {
    const std::string pattern = "\"" + field + "\":";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos) {
        return 0;
    }
    pos += pattern.size();
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) {
        ++pos;
    }
    size_t end = pos;
    if (end < json.size() && json[end] == '-') {
        ++end;
    }
    while (end < json.size() && std::isdigit(static_cast<unsigned char>(json[end]))) {
        ++end;
    }
    if (end == pos) {
        return 0;
    }
    return std::stoll(json.substr(pos, end - pos));
}

DlqRecord ParseJsonlRecord(const std::string& line) {
    DlqRecord rec;
    rec.sanitized_json = line;
    rec.payload.message_id = ExtractJsonStringField(line, "message_id");
    if (rec.payload.message_id.empty()) {
        rec.payload.message_id = ExtractJsonStringField(line, "failed_message_id");
    }
    rec.payload.tenant_id = ExtractJsonStringField(line, "tenant_id");
    rec.payload.idempotency_key = ExtractJsonStringField(line, "idempotency_key");
    rec.payload.channel = ExtractJsonStringField(line, "channel");
    rec.payload.template_id = ExtractJsonStringField(line, "template_id");
    rec.payload.recipient = ExtractJsonStringField(line, "recipient");
    rec.payload.body = ExtractJsonStringField(line, "body");
    std::string cat_str = ExtractJsonStringField(line, "category");
    if (cat_str.empty()) {
        cat_str = ExtractJsonStringField(line, "error_category");
    }
    rec.category = DlqManager::StringToErrorCategory(cat_str);
    rec.error_detail = ExtractJsonStringField(line, "error");
    rec.attempt_count = static_cast<int32_t>(ExtractJsonIntField(line, "attempt_count"));
    rec.payload.retry_count = rec.attempt_count;
    rec.timestamp_ms = ExtractJsonIntField(line, "timestamp");
    return rec;
}

std::string CapString(std::string_view s, size_t max_bytes) {
    if (s.size() <= max_bytes) {
        return std::string(s);
    }
    return std::string(s.substr(0, max_bytes));
}

template <typename EntryT>
DlqRecord LocalFallbackToDlqRecord(EntryT&& entry) {
    DlqRecord rec;
    rec.sanitized_json = std::forward<EntryT>(entry).record_json;
    rec.category = entry.category;
    rec.error_detail = std::forward<EntryT>(entry).error_detail;
    rec.attempt_count = entry.attempt_count;
    rec.timestamp_ms = entry.timestamp_ms;
    rec.payload.message_id = std::forward<EntryT>(entry).message_id;
    rec.payload.tenant_id = std::forward<EntryT>(entry).tenant_id;
    rec.payload.idempotency_key = std::forward<EntryT>(entry).idempotency_key;
    rec.payload.channel = std::forward<EntryT>(entry).channel;
    rec.payload.template_id = std::forward<EntryT>(entry).template_id;
    rec.payload.retry_count = entry.attempt_count;
    return rec;
}

} // namespace

void ValidateDlqConfig(const DlqConfig& cfg) {
    constexpr int64_t kMinRetentionSeconds = 3600;
    constexpr int64_t kMaxRetentionSeconds = 90LL * 86400LL;

    if (cfg.body_mode == dlq_record::DlqBodyMode::ENCRYPTED && !cfg.crypto) {
        throw std::invalid_argument(
            "DLQ body_mode=encrypted requires a configured DlqCrypto instance");
    }
    if (cfg.retention_seconds < kMinRetentionSeconds ||
        cfg.retention_seconds > kMaxRetentionSeconds) {
        throw std::invalid_argument(
            "DLQ retention_seconds must be within [3600, 7776000] (1h to 90d)");
    }
}

DlqConfigStartupReport BuildDlqConfigStartupReport(const DlqConfig& cfg) {
    const bool has_key = (cfg.crypto != nullptr);
    const bool is_encrypted = (cfg.body_mode == dlq_record::DlqBodyMode::ENCRYPTED);
    DlqConfigStartupReport report;
    report.status_line =
        std::string("[DLQ CONFIG] mode=") + (is_encrypted ? "encrypted" : "redacted") +
        " key_loaded=" + (has_key ? "true" : "false") +
        " kid=" + (has_key ? cfg.crypto->PrimaryKid() : std::string("none")) +
        " retention_hours=" + std::to_string(cfg.retention_seconds / 3600);
    if (!is_encrypted && has_key) {
        report.warning_line =
            "[DLQ CONFIG] WARNING: key configured but mode=redacted: new records will NOT be encrypted";
    }
    return report;
}

DlqManager::DlqManager(DlqConfig config)
    : config_(std::move(config)) {
    ValidateDlqConfig(config_);
    if (!config_.now_s) {
        config_.now_s = DefaultDlqNowSeconds;
    }
    if (config_.stream_key.empty()) {
        config_.stream_key = "dlq:notifications";
    }
    if (!config_.redis_host.empty() && config_.redis_port > 0) {
        redis_pool_ = std::make_unique<RedisConnectionPool>(config_.redis_host, config_.redis_port);
    }
}

DlqManager::DlqManager(std::string fallback_file_path, std::string stream_key)
    : DlqManager(DlqConfig{"", 0, std::move(stream_key), std::move(fallback_file_path)}) {}

std::string DlqManager::ErrorCategoryToString(ErrorCategory category) {
    switch (category) {
        case ErrorCategory::NONE: return "NONE";
        case ErrorCategory::TRANSIENT_HTTP_5XX: return "TRANSIENT_HTTP_5XX";
        case ErrorCategory::RATE_LIMITED: return "RATE_LIMITED";
        case ErrorCategory::INVALID_PAYLOAD: return "INVALID_PAYLOAD";
        case ErrorCategory::PROVIDER_DOWN: return "PROVIDER_DOWN";
    }
    return "UNKNOWN";
}

ErrorCategory DlqManager::StringToErrorCategory(const std::string& category_str) {
    if (category_str == "TRANSIENT_HTTP_5XX") return ErrorCategory::TRANSIENT_HTTP_5XX;
    if (category_str == "RATE_LIMITED") return ErrorCategory::RATE_LIMITED;
    if (category_str == "INVALID_PAYLOAD") return ErrorCategory::INVALID_PAYLOAD;
    if (category_str == "PROVIDER_DOWN") return ErrorCategory::PROVIDER_DOWN;
    return ErrorCategory::NONE;
}

bool DlqManager::PersistToRedisStream(const NotificationPayload& payload,
                                      const std::string& category_str,
                                      const std::string& error_detail,
                                      const std::string& record_json,
                                      int64_t timestamp_ms) {
    if (!HasRedisConnection()) {
        return false;
    }

    ScopedRedisSlot slot(*redis_pool_);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return false;
    }

    const std::string attempt_str = std::to_string(payload.retry_count);
    const std::string ts_str = std::to_string(timestamp_ms);
    const std::string tenant_capped = CapString(payload.tenant_id, dlq_record::kMaxIdFieldBytes);
    const std::string idem_capped = CapString(payload.idempotency_key, dlq_record::kMaxIdFieldBytes);
    const std::string error_capped = CapString(error_detail, dlq_record::kMaxErrorDetailBytes);
    const std::string msg_id_capped = CapString(payload.message_id, dlq_record::kMaxIdFieldBytes);
    const std::string channel_capped = CapString(payload.channel, dlq_record::kMaxIdFieldBytes);
    const std::string tpl_capped = CapString(payload.template_id, dlq_record::kMaxIdFieldBytes);

    std::array<std::string_view, 23> fields = {
        "XADD",
        config_.stream_key,
        "*",
        "payload", record_json,
        "tenant_id", tenant_capped,
        "idempotency_key", idem_capped,
        "error", error_capped,
        "error_category", category_str,
        "attempt_count", attempt_str,
        "timestamp", ts_str,
        "message_id", msg_id_capped,
        "channel", channel_capped,
        "template_id", tpl_capped
    };

    std::array<const char*, 23> argv{};
    std::array<size_t, 23> argvlen{};
    for (size_t i = 0; i < fields.size(); ++i) {
        argv[i] = fields[i].data();
        argvlen[i] = fields[i].size();
    }

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));

    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        return false;
    }

    const bool ok = (reply->type == REDIS_REPLY_STRING);
    freeReplyObject(reply);
    return ok;
}

bool DlqManager::AppendJsonlWithFsync(const std::string& jsonl_line) {
    if (config_.fallback_file_path.empty()) {
        return false;
    }

    const std::string line_with_nl = jsonl_line + "\n";
#ifdef _WIN32
    int fd = _open(config_.fallback_file_path.c_str(),
                   _O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY,
                   _S_IREAD | _S_IWRITE);
    if (fd < 0) {
        return false;
    }
    const char* ptr = line_with_nl.data();
    size_t remaining = line_with_nl.size();
    bool write_ok = true;
    while (remaining > 0) {
        int written = _write(fd, ptr, static_cast<unsigned int>(remaining));
        if (written <= 0) {
            write_ok = false;
            break;
        }
        ptr += written;
        remaining -= static_cast<size_t>(written);
    }
    if (write_ok) {
        _commit(fd);
    }
    _close(fd);
    return write_ok;
#else
    int fd = ::open(config_.fallback_file_path.c_str(),
                    O_WRONLY | O_CREAT | O_APPEND,
                    0644);
    if (fd < 0) {
        return false;
    }
    const char* ptr = line_with_nl.data();
    size_t remaining = line_with_nl.size();
    bool write_ok = true;
    while (remaining > 0) {
        ssize_t written = ::write(fd, ptr, remaining);
        if (written <= 0) {
            write_ok = false;
            break;
        }
        ptr += written;
        remaining -= static_cast<size_t>(written);
    }
    if (write_ok) {
        ::fsync(fd);
    }
    ::close(fd);
    return write_ok;
#endif
}

std::string DlqManager::BuildDlqRecordJson(const NotificationPayload& payload,
                                         const std::string& category_str,
                                         const std::string& error_detail,
                                         int64_t timestamp_ms) const {
    dlq_record::DlqRecordInput input;
    input.tenant_id = payload.tenant_id;
    input.message_id = payload.message_id;
    input.channel = payload.channel;
    input.template_id = payload.template_id;
    input.idempotency_key = payload.idempotency_key;
    input.recipient = payload.recipient;
    input.body = payload.body;
    input.error_detail = error_detail;
    input.category = category_str;
    input.attempt_count = payload.retry_count;
    input.timestamp_ms = timestamp_ms;

    bool truncated = false;
    std::string record_json;
    // Mode, not key presence, selects encryption.
    if (config_.body_mode == dlq_record::DlqBodyMode::ENCRYPTED) {
        try {
            const int64_t now_s = config_.now_s ? config_.now_s() : DefaultDlqNowSeconds();
            record_json = dlq_record::EncodeEncrypted(
                input, *config_.crypto, now_s, config_.retention_seconds, &truncated);
        } catch (const std::exception&) {
            MetricsEngine::Instance().IncrementDlqEncryptFailures();
            truncated = false;
            record_json = dlq_record::EncodeRedacted(input, &truncated);
        }
    } else {
        record_json = dlq_record::EncodeRedacted(input, &truncated);
    }

    if (truncated) {
        MetricsEngine::Instance().IncrementDlqRecordTruncated();
    }
    return record_json;
}

DlqPersistResult DlqManager::RouteToDeadLetterDetailed(const NotificationPayload& payload,
                                                       ErrorCategory category,
                                                       const std::string& error_detail) {
    const int64_t timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count();
    const std::string category_str = ErrorCategoryToString(category);
    const std::string record_json =
        BuildDlqRecordJson(payload, category_str, error_detail, timestamp_ms);

    MetricsEngine::Instance().IncrementDlqCount(payload.tenant_id, category_str);
    total_routed_.fetch_add(1, std::memory_order_relaxed);

    if (PersistToRedisStream(payload, category_str, error_detail, record_json, timestamp_ms)) {
        SafeLogger::Instance().LogLine(
            "[DLQ MANAGER] Persisted message " +
            CapString(payload.message_id, dlq_record::kMaxIdFieldBytes) +
            " (" + category_str + ") to Redis Stream " + config_.stream_key + ": " +
            CapString(error_detail, dlq_record::kMaxErrorDetailBytes));
        return DlqPersistResult::REDIS_STREAM;
    }

    // Fallback to fsync'd append-only JSONL file + in-memory queue when Redis is not configured/available
    bool file_ok = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        local_fallback_.push_back(LocalFallbackEntry{
            record_json,
            category,
            CapString(error_detail, dlq_record::kMaxErrorDetailBytes),
            CapString(payload.message_id, dlq_record::kMaxIdFieldBytes),
            CapString(payload.tenant_id, dlq_record::kMaxIdFieldBytes),
            CapString(payload.idempotency_key, dlq_record::kMaxIdFieldBytes),
            CapString(payload.channel, dlq_record::kMaxIdFieldBytes),
            CapString(payload.template_id, dlq_record::kMaxIdFieldBytes),
            payload.retry_count,
            timestamp_ms
        });
        file_ok = AppendJsonlWithFsync(record_json);
    }

    SafeLogger::Instance().LogLine(
        "[DLQ MANAGER] Persisted message " +
        CapString(payload.message_id, dlq_record::kMaxIdFieldBytes) +
        " (" + category_str + ") to local DLQ fallback: " +
        CapString(error_detail, dlq_record::kMaxErrorDetailBytes));
    return file_ok ? DlqPersistResult::JSONL_FILE : DlqPersistResult::MEMORY_ONLY;
}

bool DlqManager::RouteToDeadLetter(const NotificationPayload& payload,
                                   ErrorCategory category,
                                   const std::string& error_detail) {
    return RouteToDeadLetterDetailed(payload, category, error_detail) == DlqPersistResult::REDIS_STREAM;
}

std::vector<DlqRecord> DlqManager::ReadJsonlFile(size_t max_batch) const {
    std::vector<DlqRecord> records;
    std::ifstream in(config_.fallback_file_path);
    if (!in.is_open()) {
        return records;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        records.push_back(ParseJsonlRecord(line));
        if (max_batch > 0 && records.size() >= max_batch) {
            break;
        }
    }
    return records;
}

std::vector<DlqRecord> DlqManager::ReadPersistedEntries(size_t max_batch) const {
    if (HasRedisConnection()) {
        ScopedRedisSlot slot(*redis_pool_);
        redisContext* ctx = slot.Context();
        if (ctx != nullptr) {
            redisReply* reply = nullptr;
            if (max_batch > 0) {
                reply = static_cast<redisReply*>(redisCommand(
                    ctx, "XRANGE %s - + COUNT %zu", config_.stream_key.c_str(), max_batch));
            } else {
                reply = static_cast<redisReply*>(redisCommand(
                    ctx, "XRANGE %s - +", config_.stream_key.c_str()));
            }

            if (reply != nullptr && reply->type == REDIS_REPLY_ARRAY) {
                std::vector<DlqRecord> records;
                records.reserve(reply->elements);
                for (size_t i = 0; i < reply->elements; ++i) {
                    redisReply* entry = reply->element[i];
                    if (entry == nullptr || entry->type != REDIS_REPLY_ARRAY || entry->elements < 2) {
                        continue;
                    }
                    DlqRecord rec;
                    if (entry->element[0]->type == REDIS_REPLY_STRING) {
                        rec.stream_entry_id.assign(entry->element[0]->str, entry->element[0]->len);
                    }
                    redisReply* fields = entry->element[1];
                    if (fields != nullptr && fields->type == REDIS_REPLY_ARRAY) {
                        for (size_t f = 0; f + 1 < fields->elements; f += 2) {
                            if (fields->element[f]->type != REDIS_REPLY_STRING ||
                                fields->element[f + 1]->type != REDIS_REPLY_STRING) {
                                continue;
                            }
                            const std::string k(fields->element[f]->str, fields->element[f]->len);
                            const std::string v(fields->element[f + 1]->str, fields->element[f + 1]->len);
                            if (k == "payload") rec.sanitized_json = v;
                            else if (k == "tenant_id") rec.payload.tenant_id = v;
                            else if (k == "idempotency_key") rec.payload.idempotency_key = v;
                            else if (k == "error") rec.error_detail = v;
                            else if (k == "error_category" || k == "category") {
                                rec.category = StringToErrorCategory(v);
                            } else if (k == "attempt_count") {
                                rec.attempt_count = std::stoi(v);
                                rec.payload.retry_count = rec.attempt_count;
                            } else if (k == "timestamp") {
                                rec.timestamp_ms = std::stoll(v);
                            } else if (k == "message_id" || k == "failed_message_id") {
                                rec.payload.message_id = v;
                            } else if (k == "channel") {
                                rec.payload.channel = v;
                            } else if (k == "template_id") {
                                rec.payload.template_id = v;
                            }
                        }
                    }
                    if (rec.payload.message_id.empty() && !rec.sanitized_json.empty()) {
                        rec.payload.message_id = ExtractJsonStringField(rec.sanitized_json, "message_id");
                        if (rec.payload.message_id.empty()) {
                            rec.payload.message_id =
                                ExtractJsonStringField(rec.sanitized_json, "failed_message_id");
                        }
                    }
                    if (rec.category == ErrorCategory::NONE && !rec.sanitized_json.empty()) {
                        std::string cat_str = ExtractJsonStringField(rec.sanitized_json, "category");
                        if (cat_str.empty()) {
                            cat_str = ExtractJsonStringField(rec.sanitized_json, "error_category");
                        }
                        rec.category = StringToErrorCategory(cat_str);
                    }
                    if (rec.payload.recipient.empty() && !rec.sanitized_json.empty()) {
                        rec.payload.recipient = ExtractJsonStringField(rec.sanitized_json, "recipient");
                    }
                    if (rec.payload.body.empty() && !rec.sanitized_json.empty()) {
                        rec.payload.body = ExtractJsonStringField(rec.sanitized_json, "body");
                    }
                    records.push_back(std::move(rec));
                }
                freeReplyObject(reply);
                return records;
            }
            if (reply != nullptr) {
                freeReplyObject(reply);
            }
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!config_.fallback_file_path.empty()) {
        auto file_records = ReadJsonlFile(max_batch);
        if (!file_records.empty() || local_fallback_.empty()) {
            return file_records;
        }
    }

    std::vector<DlqRecord> records;
    const size_t count = (max_batch == 0)
                             ? local_fallback_.size()
                             : std::min(max_batch, local_fallback_.size());
    records.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        records.push_back(LocalFallbackToDlqRecord(local_fallback_[i]));
    }
    return records;
}

void DlqManager::AcknowledgeReplayed(const std::vector<DlqRecord>& replayed) {
    if (replayed.empty()) {
        return;
    }

    if (HasRedisConnection()) {
        ScopedRedisSlot slot(*redis_pool_);
        redisContext* ctx = slot.Context();
        if (ctx != nullptr) {
            std::vector<const char*> argv;
            std::vector<size_t> argvlen;
            argv.push_back("XDEL");
            argvlen.push_back(4);
            argv.push_back(config_.stream_key.c_str());
            argvlen.push_back(config_.stream_key.size());
            for (const auto& rec : replayed) {
                if (!rec.stream_entry_id.empty()) {
                    argv.push_back(rec.stream_entry_id.c_str());
                    argvlen.push_back(rec.stream_entry_id.size());
                }
            }
            if (argv.size() > 2) {
                redisReply* reply = static_cast<redisReply*>(
                    redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
                if (reply != nullptr) {
                    freeReplyObject(reply);
                }
            }
            return;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const size_t remove_count = std::min(replayed.size(), local_fallback_.size());
    for (size_t i = 0; i < remove_count; ++i) {
        local_fallback_.pop_front();
    }
}

std::vector<DlqRecord> DlqManager::DrainDlq(size_t max_batch) {
    std::vector<DlqRecord> drained;
    if (max_batch == 0) {
        return drained;
    }

    if (HasRedisConnection()) {
        drained = ReadPersistedEntries(max_batch);
        AcknowledgeReplayed(drained);
        return drained;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    size_t count = std::min(max_batch, local_fallback_.size());
    drained.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        drained.push_back(LocalFallbackToDlqRecord(std::move(local_fallback_.front())));
        local_fallback_.pop_front();
    }
    return drained;
}

size_t DlqManager::GetPersistedCount() const {
    if (HasRedisConnection()) {
        ScopedRedisSlot slot(*redis_pool_);
        redisContext* ctx = slot.Context();
        if (ctx != nullptr) {
            redisReply* reply = static_cast<redisReply*>(
                redisCommand(ctx, "XLEN %s", config_.stream_key.c_str()));
            if (reply != nullptr) {
                size_t count = 0;
                if (reply->type == REDIS_REPLY_INTEGER && reply->integer >= 0) {
                    count = static_cast<size_t>(reply->integer);
                }
                freeReplyObject(reply);
                return count;
            }
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!config_.fallback_file_path.empty()) {
        return ReadJsonlFile(0).size();
    }
    return local_fallback_.size();
}

size_t DlqManager::GetPendingFallbackCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return local_fallback_.size();
}

uint64_t DlqManager::GetTotalRoutedCount() const {
    return total_routed_.load(std::memory_order_relaxed);
}

void DlqManager::ClearForTesting() {
    if (HasRedisConnection()) {
        ScopedRedisSlot slot(*redis_pool_);
        redisContext* ctx = slot.Context();
        if (ctx != nullptr) {
            redisReply* reply = static_cast<redisReply*>(
                redisCommand(ctx, "DEL %s", config_.stream_key.c_str()));
            if (reply != nullptr) {
                freeReplyObject(reply);
            }
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    local_fallback_.clear();
    if (!config_.fallback_file_path.empty()) {
        std::ofstream out(config_.fallback_file_path, std::ios::trunc);
    }
}
