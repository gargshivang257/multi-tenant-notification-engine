#ifndef IDEMPOTENCY_ENGINE_HPP
#define IDEMPOTENCY_ENGINE_HPP

#include "gateway/NotificationPayload.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <hiredis/hiredis.h>

enum class RedisFallbackPolicy {
    FAIL_CLOSED,
    LOCAL_LRU
};

class RedisConnectionPool {
public:
    static constexpr size_t POOL_SIZE = 8;

    RedisConnectionPool(const std::string& host, int port);
    ~RedisConnectionPool();

    RedisConnectionPool(const RedisConnectionPool&) = delete;
    RedisConnectionPool& operator=(const RedisConnectionPool&) = delete;

    // Atomic CAS acquisition of a pooled redisContext*; returns -1 if none available.
    int Acquire() noexcept;
    void Release(int index) noexcept;
    redisContext* Get(int index) const noexcept { return slots_[index].ctx; }
    bool HasAnyConnection() const noexcept { return connected_count_ > 0; }

private:
    struct alignas(64) PooledSlot {
        redisContext* ctx{nullptr};
        std::atomic<bool> in_use{false};
    };

    std::array<PooledSlot, POOL_SIZE> slots_;
    std::atomic<size_t> next_hint_{0};
    size_t connected_count_{0};
};

class IdempotencyEngine {
public:
    static constexpr size_t DEFAULT_LRU_CAPACITY = 100000;

    explicit IdempotencyEngine(std::chrono::seconds entry_ttl,
                               const std::string& redis_host = "127.0.0.1",
                               int redis_port = 6379,
                               RedisFallbackPolicy fallback_policy = RedisFallbackPolicy::FAIL_CLOSED,
                               size_t lru_capacity = DEFAULT_LRU_CAPACITY);
    ~IdempotencyEngine() = default;

    IdempotencyEngine(const IdempotencyEngine&) = delete;
    IdempotencyEngine& operator=(const IdempotencyEngine&) = delete;
    IdempotencyEngine(IdempotencyEngine&&) = delete;
    IdempotencyEngine& operator=(IdempotencyEngine&&) = delete;

    std::string ComputeSha256(const std::string& input) const;

    bool TryInsert(const std::string& key, const std::string& tenant_id);

    std::optional<std::string> GetCachedResponse(const std::string& key);

    void UpdateStatus(const std::string& key, const std::string& response_body);

    size_t LocalCacheSize() const;

    // Test hook: intercepts Redis SET <key> PENDING NX EX <ttl>.
    // Return true if SET NX EX succeeded ("OK"), false if key exists (NIL),
    // or std::nullopt if Redis is unavailable.
    using RedisSetNxExHook = std::function<std::optional<bool>(const std::string& composite_key, long long ttl_seconds)>;
    void SetRedisHookForTesting(RedisSetNxExHook hook);

private:
    struct LruEntry {
        std::string key;
        std::chrono::steady_clock::time_point expires_at;
    };

    bool TryInsertLocalLru(const std::string& composite_key);

    RedisConnectionPool redis_pool_;
    mutable std::mutex lru_mutex_;
    std::chrono::seconds ttl_;
    RedisFallbackPolicy fallback_policy_;
    size_t lru_capacity_;

    std::list<LruEntry> lru_list_;
    std::unordered_map<std::string, std::list<LruEntry>::iterator> lru_map_;
    RedisSetNxExHook redis_test_hook_;
};

#endif 