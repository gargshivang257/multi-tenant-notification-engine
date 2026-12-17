#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include <openssl/evp.h>
#include <cstring>
#include <memory>
#include <thread>

namespace {

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* ctx) const noexcept {
        EVP_MD_CTX_free(ctx);
    }
};

class ScopedPoolSlot {
public:
    explicit ScopedPoolSlot(RedisConnectionPool& pool) noexcept : pool_(pool) {
        for (int attempt = 0; attempt < 1024; ++attempt) {
            slot_ = pool_.Acquire();
            if (slot_ >= 0) [[likely]] {
                return;
            }
            std::this_thread::yield();
        }
    }

    ~ScopedPoolSlot() {
        if (slot_ >= 0) {
            pool_.Release(slot_);
        }
    }

    ScopedPoolSlot(const ScopedPoolSlot&) = delete;
    ScopedPoolSlot& operator=(const ScopedPoolSlot&) = delete;

    redisContext* Context() const noexcept {
        return (slot_ >= 0) ? pool_.Get(slot_) : nullptr;
    }

private:
    RedisConnectionPool& pool_;
    int slot_{-1};
};

} // namespace

RedisConnectionPool::RedisConnectionPool(const std::string& host, int port) {
    // Probe slot 0 first so an unreachable Redis server fails once rather than POOL_SIZE times.
    redisContext* first = redisConnect(host.c_str(), port);
    if (first == nullptr || first->err) {
        if (first != nullptr) {
            SafeLogger::Instance().LogLine(std::string("[REDIS KERNEL] Initial connection failed: ") + first->errstr);
            redisFree(first);
        } else {
            SafeLogger::Instance().LogLine("[REDIS KERNEL] Context allocation out-of-memory structural error.");
        }
        return;
    }

    slots_[0].ctx = first;
    connected_count_ = 1;

    for (size_t i = 1; i < POOL_SIZE; ++i) {
        redisContext* ctx = redisConnect(host.c_str(), port);
        if (ctx != nullptr && !ctx->err) {
            slots_[i].ctx = ctx;
            ++connected_count_;
        } else if (ctx != nullptr) {
            redisFree(ctx);
        }
    }

    SafeLogger::Instance().LogLine(
        "[REDIS KERNEL] Core driver mapped. Pooled " + std::to_string(connected_count_) +
        " connections to host cluster at " + host + ":" + std::to_string(port));
}

RedisConnectionPool::~RedisConnectionPool() {
    for (auto& slot : slots_) {
        if (slot.ctx != nullptr) {
            redisFree(slot.ctx);
            slot.ctx = nullptr;
        }
    }
}

int RedisConnectionPool::Acquire() noexcept {
    const size_t start = next_hint_.fetch_add(1, std::memory_order_relaxed);
    for (size_t i = 0; i < POOL_SIZE; ++i) {
        const size_t idx = (start + i) & (POOL_SIZE - 1);
        if (slots_[idx].ctx != nullptr) [[likely]] {
            bool expected = false;
            if (slots_[idx].in_use.compare_exchange_strong(
                    expected, true,
                    std::memory_order_acquire, std::memory_order_relaxed)) [[likely]] {
                return static_cast<int>(idx);
            }
        }
    }
    return -1;
}

void RedisConnectionPool::Release(int index) noexcept {
    slots_[static_cast<size_t>(index)].in_use.store(false, std::memory_order_release);
}

IdempotencyEngine::IdempotencyEngine(std::chrono::seconds reserve_ttl,
                                     const std::string& redis_host,
                                     int redis_port,
                                     RedisFallbackPolicy fallback_policy,
                                     size_t lru_capacity)
    : redis_pool_(redis_host, redis_port),
      reserve_ttl_(reserve_ttl),
      fallback_policy_(fallback_policy),
      lru_capacity_(lru_capacity) {}

std::string IdempotencyEngine::ComputeSha256(const std::string& input) const {
    thread_local std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> tl_ctx{EVP_MD_CTX_new()};
    if (!tl_ctx) [[unlikely]] {
        return "";
    }

    if (EVP_DigestInit_ex(tl_ctx.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(tl_ctx.get(), input.data(), input.size()) != 1) [[unlikely]] {
        return "";
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int length = 0;

    if (EVP_DigestFinal_ex(tl_ctx.get(), hash, &length) != 1) [[unlikely]] {
        return "";
    }

    static constexpr char hex_lut[] = "0123456789abcdef";
    std::string hex(static_cast<size_t>(length) * 2, '\0');
    for (unsigned int i = 0; i < length; ++i) {
        const unsigned char byte = hash[i];
        hex[static_cast<size_t>(i) * 2]     = hex_lut[(byte >> 4) & 0x0F];
        hex[static_cast<size_t>(i) * 2 + 1] = hex_lut[byte & 0x0F];
    }
    return hex;
}

std::string IdempotencyEngine::BuildDedupKey(const NotificationPayload& payload) const {
    if (!payload.idempotency_key.empty()) {
        std::string key;
        key.reserve(payload.tenant_id.size() + 1 + payload.idempotency_key.size());
        key.append(payload.tenant_id);
        key.push_back(':');
        key.append(payload.idempotency_key);
        return key;
    }

    std::string body_hash = ComputeSha256(payload.body);
    std::string key;
    key.reserve(payload.tenant_id.size() + payload.recipient.size() +
                payload.template_id.size() + body_hash.size() + 3);
    key.append(payload.tenant_id);
    key.push_back(':');
    key.append(payload.recipient);
    key.push_back(':');
    key.append(payload.template_id);
    key.push_back(':');
    key.append(body_hash);
    return key;
}

bool IdempotencyEngine::TryInsertLocalLru(const std::string& composite_key,
                                          std::chrono::seconds entry_ttl) {
    if (lru_capacity_ == 0) [[unlikely]] {
        return false;
    }

    std::lock_guard<std::mutex> lock(lru_mutex_);
    auto now = std::chrono::steady_clock::now();
    auto it = lru_map_.find(composite_key);
    if (it != lru_map_.end()) {
        if (now < it->second->expires_at) {
            lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
            return false; // Duplicate within TTL
        }
        // Expired entry: remove and re-insert below
        lru_list_.erase(it->second);
        lru_map_.erase(it);
    }

    if (lru_list_.size() >= lru_capacity_) {
        const std::string& oldest_key = lru_list_.back().key;
        lru_map_.erase(oldest_key);
        lru_list_.pop_back();
    }

    lru_list_.push_front(LruEntry{composite_key, now + entry_ttl});
    lru_map_[composite_key] = lru_list_.begin();
    return true;
}

void IdempotencyEngine::UpsertLocalLru(const std::string& composite_key,
                                       std::chrono::seconds entry_ttl) {
    if (lru_capacity_ == 0) {
        return;
    }

    std::lock_guard<std::mutex> lock(lru_mutex_);
    auto now = std::chrono::steady_clock::now();
    auto it = lru_map_.find(composite_key);
    if (it != lru_map_.end()) {
        it->second->expires_at = now + entry_ttl;
        lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
        return;
    }

    if (lru_list_.size() >= lru_capacity_) {
        const std::string& oldest_key = lru_list_.back().key;
        lru_map_.erase(oldest_key);
        lru_list_.pop_back();
    }

    lru_list_.push_front(LruEntry{composite_key, now + entry_ttl});
    lru_map_[composite_key] = lru_list_.begin();
}

void IdempotencyEngine::EraseLocalLru(const std::string& composite_key) {
    std::lock_guard<std::mutex> lock(lru_mutex_);
    auto it = lru_map_.find(composite_key);
    if (it != lru_map_.end()) {
        lru_list_.erase(it->second);
        lru_map_.erase(it);
    }
}

ReserveResult IdempotencyEngine::Reserve(const std::string& dedup_key,
                                         const std::string& tenant_id) {
    const long long ttl_seconds = static_cast<long long>(reserve_ttl_.count());

    if (has_test_hook_.load(std::memory_order_acquire)) {
        RedisSetNxExHook hook_copy;
        {
            std::lock_guard<std::mutex> lock(lru_mutex_);
            hook_copy = redis_test_hook_;
        }
        if (hook_copy) {
            redis_command_count_.fetch_add(1, std::memory_order_relaxed);
            std::optional<bool> hook_res = hook_copy(dedup_key, ttl_seconds);
            if (hook_res.has_value()) [[likely]] {
                return *hook_res ? ReserveResult::RESERVED : ReserveResult::DUPLICATE;
            }
            MetricsEngine::Instance().IncrementIngestionCount(tenant_id, 503);
            if (fallback_policy_ == RedisFallbackPolicy::LOCAL_LRU) {
                return TryInsertLocalLru(dedup_key, reserve_ttl_)
                           ? ReserveResult::RESERVED
                           : ReserveResult::DUPLICATE;
            }
            return ReserveResult::UNAVAILABLE;
        }
    }

    if (!redis_pool_.HasAnyConnection()) [[unlikely]] {
        MetricsEngine::Instance().IncrementIngestionCount(tenant_id, 503);
        if (fallback_policy_ == RedisFallbackPolicy::LOCAL_LRU) {
            return TryInsertLocalLru(dedup_key, reserve_ttl_)
                       ? ReserveResult::RESERVED
                       : ReserveResult::DUPLICATE;
        }
        return ReserveResult::UNAVAILABLE;
    }

    ScopedPoolSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) [[unlikely]] {
        MetricsEngine::Instance().IncrementIngestionCount(tenant_id, 503);
        if (fallback_policy_ == RedisFallbackPolicy::LOCAL_LRU) {
            return TryInsertLocalLru(dedup_key, reserve_ttl_)
                       ? ReserveResult::RESERVED
                       : ReserveResult::DUPLICATE;
        }
        return ReserveResult::UNAVAILABLE;
    }

    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    redisReply* reply = static_cast<redisReply*>(redisCommand(
        ctx, "SET %s reserved NX EX %lld", dedup_key.c_str(), ttl_seconds));

    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR) [[unlikely]] {
        SafeLogger::Instance().LogLine("[REDIS KERNEL] Command error during Reserve.");
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        MetricsEngine::Instance().IncrementIngestionCount(tenant_id, 503);
        if (fallback_policy_ == RedisFallbackPolicy::LOCAL_LRU) {
            return TryInsertLocalLru(dedup_key, reserve_ttl_)
                       ? ReserveResult::RESERVED
                       : ReserveResult::DUPLICATE;
        }
        return ReserveResult::UNAVAILABLE;
    }

    bool reserved = false;
    if (reply->type == REDIS_REPLY_STATUS && reply->str != nullptr &&
        std::strcmp(reply->str, "OK") == 0) [[likely]] {
        reserved = true;
    }
    freeReplyObject(reply);
    return reserved ? ReserveResult::RESERVED : ReserveResult::DUPLICATE;
}

void IdempotencyEngine::Release(const std::string& dedup_key) {
    EraseLocalLru(dedup_key);

    if (!redis_pool_.HasAnyConnection()) {
        return;
    }

    ScopedPoolSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return;
    }

    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "DEL %s", dedup_key.c_str()));
    if (reply != nullptr) {
        freeReplyObject(reply);
    }
}

void IdempotencyEngine::Confirm(const std::string& dedup_key,
                                std::chrono::seconds confirm_ttl) {
    if (fallback_policy_ == RedisFallbackPolicy::LOCAL_LRU) {
        UpsertLocalLru(dedup_key, confirm_ttl);
    }

    if (!redis_pool_.HasAnyConnection()) {
        return;
    }

    ScopedPoolSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return;
    }

    const long long confirm_seconds = static_cast<long long>(confirm_ttl.count());
    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "SET %s done EX %lld", dedup_key.c_str(), confirm_seconds));
    if (reply != nullptr) {
        freeReplyObject(reply);
    }
}

bool IdempotencyEngine::TryInsert(const std::string& key, const std::string& tenant_id) {
    std::string composite_key;
    composite_key.reserve(tenant_id.size() + 1 + key.size());
    composite_key.append(tenant_id);
    composite_key.push_back(':');
    composite_key.append(key);
    return Reserve(composite_key, tenant_id) == ReserveResult::RESERVED;
}

std::optional<std::string> IdempotencyEngine::GetCachedResponse(const std::string& key) {
    (void)key;
    return std::nullopt;
}

void IdempotencyEngine::UpdateStatus(const std::string& key, const std::string& response_body) {
    if (!redis_pool_.HasAnyConnection()) [[unlikely]] {
        return;
    }

    ScopedPoolSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) [[unlikely]] {
        return;
    }

    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "SET %s %s KEEPTTL", key.c_str(), response_body.c_str()));
    if (reply != nullptr) {
        freeReplyObject(reply);
    }
}

size_t IdempotencyEngine::LocalCacheSize() const {
    std::lock_guard<std::mutex> lock(lru_mutex_);
    return lru_map_.size();
}

std::optional<std::string> IdempotencyEngine::GetValueForTesting(const std::string& key) {
    if (!redis_pool_.HasAnyConnection()) {
        return std::nullopt;
    }

    ScopedPoolSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return std::nullopt;
    }

    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "GET %s", key.c_str()));
    if (reply == nullptr) {
        return std::nullopt;
    }

    std::optional<std::string> result;
    if (reply->type == REDIS_REPLY_STRING && reply->str != nullptr) {
        result = std::string(reply->str, reply->len);
    }
    freeReplyObject(reply);
    return result;
}

void IdempotencyEngine::DeleteKeyForTesting(const std::string& key) {
    EraseLocalLru(key);
    if (!redis_pool_.HasAnyConnection()) {
        return;
    }

    ScopedPoolSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return;
    }

    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "DEL %s", key.c_str()));
    if (reply != nullptr) {
        freeReplyObject(reply);
    }
}

void IdempotencyEngine::SetRedisHookForTesting(RedisSetNxExHook hook) {
    std::lock_guard<std::mutex> lock(lru_mutex_);
    redis_test_hook_ = std::move(hook);
    has_test_hook_.store(static_cast<bool>(redis_test_hook_), std::memory_order_release);
}
