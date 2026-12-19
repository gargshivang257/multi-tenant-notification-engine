#ifndef IDEMPOTENCY_ENGINE_HPP
#define IDEMPOTENCY_ENGINE_HPP

#include "gateway/NotificationPayload.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include "gateway/LeaseTable.hpp"
#include <hiredis/hiredis.h>

enum class RedisFallbackPolicy {
    FailClosed,
    FailOpenLRU,
    // Compatibility aliases
    FAIL_CLOSED = FailClosed,
    LOCAL_LRU = FailOpenLRU
};

enum class ReserveResult {
    RESERVED_VALUE,
    DUPLICATE_VALUE,
    UNAVAILABLE
};

enum class ConfirmResult {
    CONFIRMED,
    ALREADY_DONE,
    OWNERSHIP_LOST,
    UNAVAILABLE
};

struct RedisReconnectConfig {
    std::chrono::milliseconds connect_timeout{200};
    std::chrono::milliseconds base_backoff{50};
    std::chrono::milliseconds max_backoff{2000};
    std::chrono::milliseconds ping_interval{250};
    std::chrono::milliseconds command_timeout{0};
};

class RedisConnectionPool {
public:
    static constexpr size_t POOL_SIZE = 8;

    RedisConnectionPool(const std::string& host,
                        int port,
                        RedisReconnectConfig reconnect_cfg = {},
                        bool report_fallback_metric = false);
    ~RedisConnectionPool();

    RedisConnectionPool(const RedisConnectionPool&) = delete;
    RedisConnectionPool& operator=(const RedisConnectionPool&) = delete;

    // Atomic CAS acquisition of a pooled, connected slot; returns -1 if none available.
    int Acquire() noexcept;
    void Release(int index) noexcept;
    redisContext* Get(int index) const noexcept { return slots_[index].ctx; }

    // Resets a failed slot handle and triggers exponential-backoff + jitter reconnection.
    void InvalidateAndMarkUnhealthy(int index);
    void MarkUnhealthy();

    bool HasAnyConnection() const noexcept;
    bool IsHealthy() const noexcept {
        return healthy_.load(std::memory_order_acquire);
    }

private:
    struct alignas(64) PooledSlot {
        redisContext* ctx{nullptr};
        std::atomic<bool> in_use{false};
    };

    int AcquireSlotForMaintenance() noexcept;
    bool TryConnectSlot(size_t index, bool verify_ping);
    void FreeSlot(size_t index) noexcept;
    void ReconnectAllSlots();
    void SetHealthy(bool healthy);
    void HealthMonitorLoop(std::stop_token stop_token);

    std::string host_;
    int port_;
    RedisReconnectConfig reconnect_cfg_;
    bool report_fallback_metric_;

    std::array<PooledSlot, POOL_SIZE> slots_;
    std::atomic<size_t> next_hint_{0};
    std::atomic<bool> healthy_{false};

    std::mutex health_mutex_;
    std::condition_variable_any health_cv_;
    bool reconnect_requested_{false};
    std::jthread health_thread_;
};

class ScopedRedisSlot {
public:
    explicit ScopedRedisSlot(RedisConnectionPool& pool, int max_attempts = 4096) noexcept;
    ~ScopedRedisSlot();

    ScopedRedisSlot(const ScopedRedisSlot&) = delete;
    ScopedRedisSlot& operator=(const ScopedRedisSlot&) = delete;

    int SlotIndex() const noexcept { return slot_; }

    redisContext* Context() const noexcept {
        return (slot_ >= 0) ? pool_.Get(slot_) : nullptr;
    }

    void InvalidateAndRelease() noexcept;

private:
    RedisConnectionPool& pool_;
    int slot_{-1};
};

struct LeaseConfig {
    // < 0ms => auto (reserve_ttl / 3); 0ms => disabled (test hook).
    std::chrono::milliseconds heartbeat{-1};
    std::chrono::milliseconds max_hold{std::chrono::seconds(300)};
    size_t batch_limit{100};
};

class IdempotencyEngine {
public:
    static constexpr size_t DEFAULT_LRU_CAPACITY = 100000;
    static constexpr std::chrono::seconds DEFAULT_CONFIRM_TTL{86400};

    // Must be constructed after fork() (spawns Redis health thread and generates per-instance nonce).
    explicit IdempotencyEngine(std::chrono::seconds reserve_ttl,
                               const std::string& redis_host = "127.0.0.1",
                               int redis_port = 6379,
                               RedisFallbackPolicy fallback_policy = RedisFallbackPolicy::FailClosed,
                               size_t lru_capacity = DEFAULT_LRU_CAPACITY,
                               RedisReconnectConfig reconnect_cfg = {},
                               LeaseConfig lease_cfg = {});
    ~IdempotencyEngine();

    IdempotencyEngine(const IdempotencyEngine&) = delete;
    IdempotencyEngine& operator=(const IdempotencyEngine&) = delete;
    IdempotencyEngine(IdempotencyEngine&&) = delete;
    IdempotencyEngine& operator=(IdempotencyEngine&&) = delete;

    std::string ComputeSha256(const std::string& input) const;

    // Builds <tenant>:<idempotency_key> when idempotency_key is provided,
    // or <tenant>:<recipient>:<template_id>:<body_hash> when omitted.
    std::string BuildDedupKey(const NotificationPayload& payload) const;

    enum class DedupState {
        MISSING,
        RESERVED,
        DONE,
        UNAVAILABLE
    };

    // Lifecycle:
    //   Reserve:        SET <key> reserved:<token> NX EX <reserve_ttl> (outputs fencing token)
    //   ReleaseIfOwner: Lua CAS DEL <key> only when value == reserved:<expected_token>
    //   ConfirmIfOwner: Lua CAS SET <key> done EX <confirm_ttl> (24h default) when missing or owned
    ReserveResult Reserve(const std::string& dedup_key,
                          const std::string& tenant_id,
                          std::string& out_token);

    // Returns true only when Redis deleted the matching reservation; returns false when
    // Redis is unavailable (even if the local FailOpenLRU entry was erased) or expected_token is empty.
    bool ReleaseIfOwner(const std::string& dedup_key, const std::string& expected_token);

    ConfirmResult ConfirmIfOwner(const std::string& dedup_key,
                                 const std::string& expected_token,
                                 std::chrono::seconds confirm_ttl = DEFAULT_CONFIRM_TTL);

    // Used by RedisStreamConsumer PEL reclaim when breaking an expired/orphaned reservation.

    DedupState GetDedupState(const std::string& dedup_key);

    // Test-only / legacy unconditional overloads & compatibility helpers (prefer token-fenced
    // Reserve / ReleaseIfOwner / ConfirmIfOwner in production code).
    ReserveResult Reserve(const std::string& dedup_key, const std::string& tenant_id);
    void Release(const std::string& dedup_key);
    bool Confirm(const std::string& dedup_key,
                 std::chrono::seconds confirm_ttl = DEFAULT_CONFIRM_TTL);

    // Test-only / legacy compatibility helper delegating to 2-arg Reserve(<tenant>:<key>, tenant_id).
    bool TryInsert(const std::string& key, const std::string& tenant_id);

    size_t LocalCacheSize() const;
    bool HasRedisConnection() const noexcept { return redis_pool_.HasAnyConnection(); }
    bool IsRedisHealthy() const noexcept { return redis_pool_.IsHealthy(); }
    RedisFallbackPolicy FallbackPolicy() const noexcept { return fallback_policy_; }
    uint64_t RedisCommandCount() const noexcept {
        return redis_command_count_.load(std::memory_order_relaxed);
    }

    // Testing helpers for inspecting/cleaning real Redis state.
    std::optional<std::string> GetValueForTesting(const std::string& key);
    void DeleteKeyForTesting(const std::string& key);

    // Test hook: intercepts Redis SET <key> reserved NX EX <ttl>.
    // Return true if SET NX EX succeeded ("OK"), false if key exists (NIL),
    // or std::nullopt if Redis is unavailable.
    using RedisSetNxExHook = std::function<std::optional<bool>(const std::string& composite_key, long long ttl_seconds)>;
    void SetRedisHookForTesting(RedisSetNxExHook hook);

private:
    enum class LruState {
        RESERVED_VALUE,
        DONE
    };

    struct LruEntry {
        std::string key;
        LruState state{LruState::RESERVED_VALUE};
        std::chrono::steady_clock::time_point expires_at;
        std::string value{};
    };

    std::string GenerateDedupToken();
    bool TryReserveLocalLru(const std::string& composite_key,
                            std::chrono::seconds entry_ttl,
                            const std::string& value);
    void ConfirmLocalLru(const std::string& composite_key, std::chrono::seconds confirm_ttl);
    void ConfirmLocalLruIfOwner(const std::string& composite_key,
                                const std::string& expected_value,
                                std::chrono::seconds confirm_ttl);
    void EraseLocalLru(const std::string& composite_key);
    bool EraseLocalLruIfValueMatches(const std::string& composite_key,
                                     const std::string& expected_value);
    ReserveResult HandleRedisUnavailable(const std::string& dedup_key,
                                         const std::string& tenant_id,
                                         const std::string& token,
                                         std::string& out_token);

    RedisConnectionPool redis_pool_;
    mutable std::mutex lru_mutex_;
    std::chrono::seconds reserve_ttl_;
    RedisFallbackPolicy fallback_policy_;
    size_t lru_capacity_;
    std::string instance_nonce_hex_;
    std::atomic<uint64_t> token_seq_{0};

    std::list<LruEntry> lru_list_;
    std::unordered_map<std::string, std::list<LruEntry>::iterator> lru_map_;
    std::atomic<bool> has_test_hook_{false};
    RedisSetNxExHook redis_test_hook_;
public:
    size_t RenewLeasesOnce(size_t batch_limit = 100);
    std::chrono::milliseconds LeaseMaxHold() const noexcept { return lease_max_hold_; }
    size_t LeaseTableSize() const { return lease_table_.Size(); }
    uint64_t LeaseRenewalsCount() const { return lease_renewals_count_.load(std::memory_order_relaxed); }
    uint64_t LeaseLostCount() const { return lease_lost_count_.load(std::memory_order_relaxed); }
    void TrackLeaseForTesting(const std::string& dedup_key, const std::string& token) {
        lease_table_.Add(dedup_key, "reserved:" + token);
    }

private:
    std::atomic<uint64_t> redis_command_count_{0};
    LeaseTable lease_table_;
    std::atomic<uint64_t> lease_renewals_count_{0};
    std::atomic<uint64_t> lease_lost_count_{0};

    void LeaseKeeperLoop();
    std::chrono::milliseconds lease_heartbeat_{0};
    std::chrono::milliseconds lease_max_hold_{0};
    size_t lease_batch_limit_{100};
    std::mutex lease_cv_mutex_;
    std::condition_variable lease_cv_;
    bool lease_stop_{false};
    std::thread lease_keeper_thread_;
};

#endif
