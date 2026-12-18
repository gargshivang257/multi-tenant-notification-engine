#include "gateway/RedisStreamConsumer.hpp"
#include "gateway/Logger.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <deque>
#include <string_view>
#include <utility>

namespace {

bool IsErrorWithPrefix(const redisReply* reply, std::string_view prefix) noexcept {
    if (reply == nullptr || reply->type != REDIS_REPLY_ERROR || reply->str == nullptr) {
        return false;
    }
    const std::string_view msg(reply->str, reply->len);
    return msg.rfind(prefix, 0) == 0;
}

bool ParseInt32(std::string_view sv, int32_t& out) noexcept {
    int32_t parsed = 0;
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), parsed);
    if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
        return false;
    }
    out = parsed;
    return true;
}

bool ParseUint64(std::string_view sv, uint64_t& out) noexcept {
    uint64_t parsed = 0;
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), parsed);
    if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
        return false;
    }
    out = parsed;
    return true;
}

RedisReconnectConfig MakeStreamReconnectConfig(const RedisStreamConsumerConfig& cfg) {
    RedisReconnectConfig rcfg = cfg.reconnect_cfg;
    const auto min_cmd_timeout =
        std::max<std::chrono::milliseconds>(std::chrono::milliseconds{1}, cfg.block_ms) +
        std::chrono::milliseconds{500};
    if (rcfg.command_timeout < min_cmd_timeout) {
        rcfg.command_timeout = std::max(rcfg.connect_timeout, min_cmd_timeout);
    }
    return rcfg;
}

} // namespace

RedisStreamConsumer::AckContext::AckContext(const std::string& host,
                                            int port,
                                            RedisReconnectConfig rcfg,
                                            std::string stream,
                                            std::string group)
    : redis_pool(host, port, rcfg, /*report_fallback_metric=*/false),
      stream_key(std::move(stream)),
      group_name(std::move(group)) {}

bool RedisStreamConsumer::AckContext::Acknowledge(const std::string& entry_id) {
    if (entry_id.empty() || !redis_pool.IsHealthy()) {
        return false;
    }

    ScopedRedisSlot slot(redis_pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return false;
    }

    std::array<const char*, 4> argv = {
        "XACK", stream_key.c_str(), group_name.c_str(), entry_id.c_str()
    };
    const std::array<size_t, 4> argvlen = {
        4, stream_key.size(), group_name.size(), entry_id.size()
    };

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        slot.InvalidateAndRelease();
        return false;
    }

    bool ok = false;
    if (reply->type == REDIS_REPLY_INTEGER && reply->integer >= 0) {
        ok = true;
        if (reply->integer > 0) {
            acked_count.fetch_add(static_cast<uint64_t>(reply->integer), std::memory_order_relaxed);
        }
    }
    freeReplyObject(reply);
    return ok;
}

bool RedisStreamConsumer::AckContext::IsActive(const std::string& entry_id) const {
    std::lock_guard<std::mutex> lock(active_mutex);
    return active_entries.contains(entry_id);
}

RedisStreamConsumer::ActiveEntryToken::ActiveEntryToken(std::shared_ptr<AckContext> ctx,
                                                        std::string id)
    : ack_ctx(std::move(ctx)),
      entry_id(std::move(id)) {
    if (ack_ctx) {
        std::lock_guard<std::mutex> lock(ack_ctx->active_mutex);
        if (ack_ctx->active_entries.insert(entry_id).second) {
            ack_ctx->active_count.fetch_add(1, std::memory_order_release);
        }
    }
}

RedisStreamConsumer::ActiveEntryToken::~ActiveEntryToken() {
    if (ack_ctx) {
        std::lock_guard<std::mutex> lock(ack_ctx->active_mutex);
        if (ack_ctx->active_entries.erase(entry_id) > 0) {
            ack_ctx->active_count.fetch_sub(1, std::memory_order_release);
        }
    }
}

RedisStreamConsumer::RedisStreamConsumer(RedisStreamConsumerConfig config,
                                         NotificationGateway& gateway,
                                         IdempotencyEngine& idempotency,
                                         WorkerPool& worker_pool)
    : config_(std::move(config)),
      gateway_(gateway),
      idempotency_(idempotency),
      worker_pool_(worker_pool) {
    if (config_.start_id.empty()) {
        config_.start_id = "$";
    }
    if (config_.read_count == 0) {
        config_.read_count = 1;
    }
    if (config_.reclaim_count == 0) {
        config_.reclaim_count = 1;
    }
    if (config_.block_ms <= std::chrono::milliseconds{0}) {
        config_.block_ms = std::chrono::milliseconds{1};
    }

    ack_ctx_ = std::make_shared<AckContext>(
        config_.redis_host,
        config_.redis_port,
        MakeStreamReconnectConfig(config_),
        config_.stream_key,
        config_.group_name);
}

RedisStreamConsumer::~RedisStreamConsumer() {
    Stop();
}

bool RedisStreamConsumer::HasRedisConnection() const noexcept {
    return ack_ctx_ && ack_ctx_->redis_pool.HasAnyConnection();
}

RedisStreamConsumerStats RedisStreamConsumer::GetStats() const noexcept {
    RedisStreamConsumerStats stats;
    stats.read_count = read_count_.load(std::memory_order_relaxed);
    stats.reclaimed_count = reclaimed_count_.load(std::memory_order_relaxed);
    stats.submitted_accepted_count = submitted_accepted_count_.load(std::memory_order_relaxed);
    stats.duplicate_suppressed_count = duplicate_suppressed_count_.load(std::memory_order_relaxed);
    stats.acked_count = ack_ctx_ ? ack_ctx_->acked_count.load(std::memory_order_relaxed) : 0;
    return stats;
}

bool RedisStreamConsumer::EnsureConsumerGroup() {
    if (!ack_ctx_ || !ack_ctx_->redis_pool.IsHealthy()) {
        return false;
    }

    ScopedRedisSlot slot(ack_ctx_->redis_pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return false;
    }

    std::array<const char*, 6> argv = {
        "XGROUP",
        "CREATE",
        config_.stream_key.c_str(),
        config_.group_name.c_str(),
        config_.start_id.c_str(),
        "MKSTREAM"
    };
    const std::array<size_t, 6> argvlen = {
        6,
        6,
        config_.stream_key.size(),
        config_.group_name.size(),
        config_.start_id.size(),
        8
    };

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        slot.InvalidateAndRelease();
        return false;
    }

    bool ok = false;
    if (reply->type == REDIS_REPLY_STATUS) {
        ok = true;
    } else if (IsErrorWithPrefix(reply, "BUSYGROUP")) {
        ok = true;
    } else if (reply->type == REDIS_REPLY_ERROR && reply->str != nullptr) {
        SafeLogger::Instance().LogLine(
            std::string("[STREAM CONSUMER] XGROUP CREATE error: ") +
            std::string(reply->str, reply->len));
    }

    freeReplyObject(reply);
    if (ok) {
        group_initialized_.store(true, std::memory_order_release);
    }
    return ok;
}

bool RedisStreamConsumer::Start() {
    if (running_.load(std::memory_order_acquire) || reader_thread_.joinable()) {
        return true;
    }

    if (!EnsureConsumerGroup()) {
        return false;
    }

    stop_requested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    reader_thread_ = std::jthread([this](std::stop_token st) {
        ReaderLoop(st);
    });
    return true;
}

void RedisStreamConsumer::StopReader() {
    stop_requested_.store(true, std::memory_order_release);
    if (reader_thread_.joinable()) {
        reader_thread_.request_stop();
        reader_thread_.join();
    }
    running_.store(false, std::memory_order_release);
}

void RedisStreamConsumer::GracefulShutdown(std::chrono::seconds drain_timeout) {
    StopReader();
    worker_pool_.GracefulShutdown(drain_timeout);
}

void RedisStreamConsumer::Stop() {
    StopReader();
    worker_pool_.Stop();
}

void RedisStreamConsumer::ParseEntriesArray(redisReply* entries_array,
                                            bool is_reclaimed,
                                            std::vector<StreamEntry>& out_entries) const {
    if (entries_array == nullptr || entries_array->type != REDIS_REPLY_ARRAY) {
        return;
    }

    for (size_t i = 0; i < entries_array->elements; ++i) {
        redisReply* entry_reply = entries_array->element[i];
        if (entry_reply == nullptr || entry_reply->type != REDIS_REPLY_ARRAY ||
            entry_reply->elements < 2) {
            continue;
        }
        redisReply* id_reply = entry_reply->element[0];
        redisReply* fields_reply = entry_reply->element[1];
        if (id_reply == nullptr || id_reply->type != REDIS_REPLY_STRING || id_reply->str == nullptr) {
            continue;
        }
        if (fields_reply == nullptr || fields_reply->type != REDIS_REPLY_ARRAY) {
            // Deleted entry in Redis 7 XAUTOCLAIM may return nil fields.
            continue;
        }

        StreamEntry entry;
        entry.entry_id.assign(id_reply->str, id_reply->len);
        entry.is_critical = config_.default_is_critical;
        entry.is_reclaimed = is_reclaimed;
        entry.allow_release_reserved = is_reclaimed;

        for (size_t f = 0; f + 1 < fields_reply->elements; f += 2) {
            redisReply* key_reply = fields_reply->element[f];
            redisReply* val_reply = fields_reply->element[f + 1];
            if (key_reply == nullptr || key_reply->type != REDIS_REPLY_STRING || key_reply->str == nullptr ||
                val_reply == nullptr || val_reply->type != REDIS_REPLY_STRING || val_reply->str == nullptr) {
                continue;
            }
            const std::string_view key(key_reply->str, key_reply->len);
            const std::string_view val(val_reply->str, val_reply->len);

            if (key == "message_id") {
                entry.payload.message_id.assign(val);
            } else if (key == "tenant_id") {
                entry.payload.tenant_id.assign(val);
            } else if (key == "recipient") {
                entry.payload.recipient.assign(val);
            } else if (key == "channel") {
                entry.payload.channel.assign(val);
            } else if (key == "body") {
                entry.payload.body.assign(val);
            } else if (key == "idempotency_key") {
                entry.payload.idempotency_key.assign(val);
            } else if (key == "template_id") {
                entry.payload.template_id.assign(val);
            } else if (key == "provider_name") {
                entry.payload.provider_name.assign(val);
            } else if (key == "retry_count") {
                int32_t parsed = 0;
                if (ParseInt32(val, parsed)) {
                    entry.payload.retry_count = parsed;
                }
            } else if (key == "is_critical") {
                entry.is_critical = (val == "1" || val == "true");
            }
        }

        if (entry.payload.message_id.empty()) {
            entry.payload.message_id = entry.entry_id;
        }
        if (entry.payload.tenant_id.empty()) {
            entry.payload.tenant_id = "default";
        }
        if (entry.payload.channel.empty()) {
            entry.payload.channel = "SMS";
        }

        out_entries.push_back(std::move(entry));
    }
}

bool RedisStreamConsumer::ReadNewEntries(std::vector<StreamEntry>& out_entries) {
    if (!ack_ctx_ || !ack_ctx_->redis_pool.IsHealthy()) {
        return false;
    }

    ScopedRedisSlot slot(ack_ctx_->redis_pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return false;
    }

    const std::string count_str = std::to_string(config_.read_count);
    const std::string block_str = std::to_string(config_.block_ms.count());
    std::array<const char*, 11> argv = {
        "XREADGROUP",
        "GROUP",
        config_.group_name.c_str(),
        config_.consumer_name.c_str(),
        "COUNT",
        count_str.c_str(),
        "BLOCK",
        block_str.c_str(),
        "STREAMS",
        config_.stream_key.c_str(),
        ">"
    };
    const std::array<size_t, 11> argvlen = {
        10,
        5,
        config_.group_name.size(),
        config_.consumer_name.size(),
        5,
        count_str.size(),
        5,
        block_str.size(),
        7,
        config_.stream_key.size(),
        1
    };

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        slot.InvalidateAndRelease();
        return false;
    }

    if (reply->type == REDIS_REPLY_NIL) {
        freeReplyObject(reply);
        return true;
    }

    if (reply->type == REDIS_REPLY_ERROR) {
        const bool nogroup = IsErrorWithPrefix(reply, "NOGROUP");
        freeReplyObject(reply);
        if (nogroup) {
            group_initialized_.store(false, std::memory_order_release);
        } else {
            slot.InvalidateAndRelease();
        }
        return false;
    }

    if (reply->type == REDIS_REPLY_ARRAY) {
        for (size_t s = 0; s < reply->elements; ++s) {
            redisReply* stream_reply = reply->element[s];
            if (stream_reply != nullptr && stream_reply->type == REDIS_REPLY_ARRAY &&
                stream_reply->elements >= 2) {
                ParseEntriesArray(stream_reply->element[1], /*is_reclaimed=*/false, out_entries);
            }
        }
    }

    freeReplyObject(reply);
    return true;
}

bool RedisStreamConsumer::ReclaimIdleEntries(std::vector<StreamEntry>& out_entries,
                                               bool& more_available) {
    more_available = false;
    if (!ack_ctx_ || !ack_ctx_->redis_pool.IsHealthy()) {
        return false;
    }

    ScopedRedisSlot slot(ack_ctx_->redis_pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return false;
    }

    const long long min_idle_val = std::max<long long>(0, config_.min_idle_ms.count());
    const std::string min_idle_str = std::to_string(min_idle_val);
    const std::string count_str = std::to_string(config_.reclaim_count);

    std::array<const char*, 8> argv = {
        "XAUTOCLAIM",
        config_.stream_key.c_str(),
        config_.group_name.c_str(),
        config_.consumer_name.c_str(),
        min_idle_str.c_str(),
        reclaim_cursor_.c_str(),
        "COUNT",
        count_str.c_str()
    };
    const std::array<size_t, 8> argvlen = {
        10,
        config_.stream_key.size(),
        config_.group_name.size(),
        config_.consumer_name.size(),
        min_idle_str.size(),
        reclaim_cursor_.size(),
        5,
        count_str.size()
    };

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        slot.InvalidateAndRelease();
        return false;
    }

    if (reply->type == REDIS_REPLY_ERROR) {
        const bool nogroup = IsErrorWithPrefix(reply, "NOGROUP");
        freeReplyObject(reply);
        if (nogroup) {
            group_initialized_.store(false, std::memory_order_release);
        } else {
            slot.InvalidateAndRelease();
        }
        return false;
    }

    if (reply->type == REDIS_REPLY_ARRAY && reply->elements >= 2) {
        redisReply* cursor_reply = reply->element[0];
        if (cursor_reply != nullptr && cursor_reply->type == REDIS_REPLY_STRING &&
            cursor_reply->str != nullptr && cursor_reply->len > 0) {
            reclaim_cursor_.assign(cursor_reply->str, cursor_reply->len);
        } else {
            reclaim_cursor_ = "0-0";
        }
        more_available = (reclaim_cursor_ != "0-0");
        ParseEntriesArray(reply->element[1], /*is_reclaimed=*/true, out_entries);
    }

    freeReplyObject(reply);
    return true;
}

RedisStreamConsumer::EntryOutcome RedisStreamConsumer::ProcessEntry(StreamEntry& entry) {
    if (ack_ctx_->IsActive(entry.entry_id)) {
        // Already actively queued/processing in this same consumer instance; do not re-enqueue.
        return EntryOutcome::HANDLED;
    }

    const std::string dedup_key = idempotency_.BuildDedupKey(entry.payload);

    for (int attempt = 0; attempt < 2; ++attempt) {
        auto token = std::make_shared<ActiveEntryToken>(ack_ctx_, entry.entry_id);

        NotificationPayload submit_payload = entry.payload;
        submit_payload.dedup_key = dedup_key;
        submit_payload.enqueued_at = std::chrono::steady_clock::now();
        submit_payload.leave_pending_on_shutdown = true;

        auto ack_ctx = ack_ctx_;
        const std::string entry_id = entry.entry_id;
        auto acked_once = std::make_shared<std::atomic<bool>>(false);
        submit_payload.on_terminal = [ack_ctx, entry_id, acked_once, token](bool terminal_reached) {
            if (!terminal_reached) {
                return;
            }
            if (!acked_once->exchange(true, std::memory_order_acq_rel)) {
                ack_ctx->Acknowledge(entry_id);
            }
        };

        const SubmitStatus status = gateway_.Submit(std::move(submit_payload), entry.is_critical);

        switch (status) {
            case SubmitStatus::ACCEPTED:
                submitted_accepted_count_.fetch_add(1, std::memory_order_relaxed);
                return EntryOutcome::HANDLED;

            case SubmitStatus::DUPLICATE_VALUE: {
                token.reset();
                const auto state = idempotency_.GetDedupState(dedup_key);
                if (state == IdempotencyEngine::DedupState::DONE) {
                    duplicate_suppressed_count_.fetch_add(1, std::memory_order_relaxed);
                    ack_ctx_->Acknowledge(entry.entry_id);
                    return EntryOutcome::HANDLED;
                }
                if (state == IdempotencyEngine::DedupState::RESERVED &&
                    entry.allow_release_reserved) {
                    entry.allow_release_reserved = false;
                    // TODO(item 2): replace with lease-based reclaim
                    idempotency_.ReleaseIfReserved(dedup_key);
                    continue;
                }
                return EntryOutcome::RETRY_LATER;
            }

            case SubmitStatus::RATE_LIMITED:
            case SubmitStatus::BACKPRESSURE_DROPPED:
            case SubmitStatus::IDEMPOTENCY_UNAVAILABLE:
                return EntryOutcome::RETRY_LATER;
        }
    }

    return EntryOutcome::RETRY_LATER;
}

void RedisStreamConsumer::ReaderLoop(std::stop_token stop_token) {
    std::deque<StreamEntry> deferred;
    auto last_reclaim_at = std::chrono::steady_clock::now();
    bool reclaim_more = false;
    const auto max_defer_age =
        std::max(config_.min_idle_ms, std::chrono::milliseconds{50});

    while (!stop_token.stop_requested() &&
           !stop_requested_.load(std::memory_order_acquire)) {

        if (!group_initialized_.load(std::memory_order_acquire)) {
            if (!EnsureConsumerGroup()) {
                std::this_thread::sleep_for(config_.retry_backoff_ms);
                continue;
            }
        }

        if (!deferred.empty()) {
            const size_t pending_count = deferred.size();
            for (size_t i = 0; i < pending_count; ++i) {
                if (stop_token.stop_requested() ||
                    stop_requested_.load(std::memory_order_acquire)) {
                    running_.store(false, std::memory_order_release);
                    return;
                }
                StreamEntry entry = std::move(deferred.front());
                deferred.pop_front();
                if (ProcessEntry(entry) != EntryOutcome::HANDLED) {
                    const auto now = std::chrono::steady_clock::now();
                    if (entry.first_deferred_at == std::chrono::steady_clock::time_point{}) {
                        entry.first_deferred_at = now;
                    }
                    if ((now - entry.first_deferred_at) < max_defer_age) {
                        deferred.push_back(std::move(entry));
                    }
                }
            }
            if (!deferred.empty()) {
                std::this_thread::sleep_for(config_.retry_backoff_ms);
                continue;
            }
        }

        const bool at_inflight_cap =
            (config_.max_in_flight > 0 && ack_ctx_->ActiveCount() >= config_.max_in_flight);
        if (worker_pool_.IsBackpressured() || at_inflight_cap) {
            std::this_thread::sleep_for(config_.retry_backoff_ms);
            continue;
        }

        const auto now = std::chrono::steady_clock::now();
        if (reclaim_more || (now - last_reclaim_at) >= config_.reclaim_interval) {
            last_reclaim_at = now;
            std::vector<StreamEntry> reclaimed;
            if (ReclaimIdleEntries(reclaimed, reclaim_more) && !reclaimed.empty()) {
                for (auto& entry : reclaimed) {
                    if (stop_token.stop_requested() ||
                        stop_requested_.load(std::memory_order_acquire)) {
                        running_.store(false, std::memory_order_release);
                        return;
                    }
                    if (ack_ctx_->IsActive(entry.entry_id)) {
                        continue;
                    }
                    reclaimed_count_.fetch_add(1, std::memory_order_relaxed);
                    if (ProcessEntry(entry) == EntryOutcome::RETRY_LATER) {
                        entry.first_deferred_at = std::chrono::steady_clock::now();
                        deferred.push_back(std::move(entry));
                    }
                }
                continue;
            }
        }

        std::vector<StreamEntry> fresh;
        if (!ReadNewEntries(fresh)) {
            std::this_thread::sleep_for(config_.retry_backoff_ms);
            continue;
        }
        if (!fresh.empty()) {
            read_count_.fetch_add(fresh.size(), std::memory_order_relaxed);
            for (auto& entry : fresh) {
                if (stop_token.stop_requested() ||
                    stop_requested_.load(std::memory_order_acquire)) {
                    running_.store(false, std::memory_order_release);
                    return;
                }
                if (ProcessEntry(entry) == EntryOutcome::RETRY_LATER) {
                    entry.first_deferred_at = std::chrono::steady_clock::now();
                    deferred.push_back(std::move(entry));
                }
            }
        }
    }

    running_.store(false, std::memory_order_release);
}

std::optional<std::string> RedisStreamConsumer::PublishPayload(RedisConnectionPool& pool,
                                                               const std::string& stream_key,
                                                               const NotificationPayload& payload,
                                                               bool is_critical) {
    if (!pool.IsHealthy()) {
        return std::nullopt;
    }

    ScopedRedisSlot slot(pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return std::nullopt;
    }

    const std::string retry_str = std::to_string(payload.retry_count);
    const std::string critical_str = is_critical ? "1" : "0";

    std::array<const char*, 23> argv = {
        "XADD",
        stream_key.c_str(),
        "*",
        "message_id", payload.message_id.c_str(),
        "tenant_id", payload.tenant_id.c_str(),
        "recipient", payload.recipient.c_str(),
        "channel", payload.channel.c_str(),
        "body", payload.body.c_str(),
        "idempotency_key", payload.idempotency_key.c_str(),
        "template_id", payload.template_id.c_str(),
        "provider_name", payload.provider_name.c_str(),
        "retry_count", retry_str.c_str(),
        "is_critical", critical_str.c_str()
    };

    const std::array<size_t, 23> argvlen = {
        4,
        stream_key.size(),
        1,
        10, payload.message_id.size(),
        9, payload.tenant_id.size(),
        9, payload.recipient.size(),
        7, payload.channel.size(),
        4, payload.body.size(),
        15, payload.idempotency_key.size(),
        11, payload.template_id.size(),
        13, payload.provider_name.size(),
        11, retry_str.size(),
        11, critical_str.size()
    };

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        slot.InvalidateAndRelease();
        return std::nullopt;
    }

    std::optional<std::string> entry_id;
    if (reply->type == REDIS_REPLY_STRING && reply->str != nullptr) {
        entry_id = std::string(reply->str, reply->len);
    }
    freeReplyObject(reply);
    return entry_id;
}

std::optional<uint64_t> RedisStreamConsumer::GetPendingCount(RedisConnectionPool& pool,
                                                             const std::string& stream_key,
                                                             const std::string& group_name) {
    if (!pool.IsHealthy()) {
        return std::nullopt;
    }

    ScopedRedisSlot slot(pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return std::nullopt;
    }

    std::array<const char*, 3> argv = {
        "XPENDING", stream_key.c_str(), group_name.c_str()
    };
    const std::array<size_t, 3> argvlen = {
        8, stream_key.size(), group_name.size()
    };

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        slot.InvalidateAndRelease();
        return std::nullopt;
    }

    std::optional<uint64_t> count;
    if (reply->type == REDIS_REPLY_ARRAY && reply->elements >= 1 &&
        reply->element[0] != nullptr && reply->element[0]->type == REDIS_REPLY_INTEGER &&
        reply->element[0]->integer >= 0) {
        count = static_cast<uint64_t>(reply->element[0]->integer);
    }
    freeReplyObject(reply);
    return count;
}

std::optional<uint64_t> RedisStreamConsumer::GetConsumerPendingCount(
    RedisConnectionPool& pool,
    const std::string& stream_key,
    const std::string& group_name,
    const std::string& consumer_name) {
    if (!pool.IsHealthy()) {
        return std::nullopt;
    }

    ScopedRedisSlot slot(pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return std::nullopt;
    }

    std::array<const char*, 3> argv = {
        "XPENDING", stream_key.c_str(), group_name.c_str()
    };
    const std::array<size_t, 3> argvlen = {
        8, stream_key.size(), group_name.size()
    };

    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        slot.InvalidateAndRelease();
        return std::nullopt;
    }

    std::optional<uint64_t> count;
    if (reply->type == REDIS_REPLY_ARRAY && reply->elements >= 4) {
        count = 0;
        redisReply* consumers_reply = reply->element[3];
        if (consumers_reply != nullptr && consumers_reply->type == REDIS_REPLY_ARRAY) {
            for (size_t i = 0; i < consumers_reply->elements; ++i) {
                redisReply* pair = consumers_reply->element[i];
                if (pair == nullptr || pair->type != REDIS_REPLY_ARRAY || pair->elements < 2) {
                    continue;
                }
                redisReply* name_reply = pair->element[0];
                redisReply* num_reply = pair->element[1];
                if (name_reply != nullptr && name_reply->type == REDIS_REPLY_STRING &&
                    name_reply->str != nullptr &&
                    std::string_view(name_reply->str, name_reply->len) == consumer_name &&
                    num_reply != nullptr) {
                    if (num_reply->type == REDIS_REPLY_INTEGER && num_reply->integer >= 0) {
                        count = static_cast<uint64_t>(num_reply->integer);
                    } else if (num_reply->type == REDIS_REPLY_STRING && num_reply->str != nullptr) {
                        uint64_t parsed = 0;
                        if (ParseUint64(std::string_view(num_reply->str, num_reply->len), parsed)) {
                            count = parsed;
                        }
                    }
                    break;
                }
            }
        }
    }
    freeReplyObject(reply);
    return count;
}
