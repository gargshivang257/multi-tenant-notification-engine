#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/time.h>
#endif

#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <random>
#include <string_view>
#include <thread>
namespace {

static constexpr std::string_view kReservedPrefix = "reserved:";

std::string MakeReservedValue(std::string_view token) {
    std::string value;
    value.reserve(kReservedPrefix.size() + token.size());
    value.append(kReservedPrefix);
    value.append(token);
    return value;
}

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* ctx) const noexcept {
        EVP_MD_CTX_free(ctx);
    }
};

struct timeval ToTimeval(std::chrono::milliseconds ms) {
    struct timeval tv{};
    const auto clamped = std::max<long long>(1, ms.count());
    tv.tv_sec = static_cast<long>(clamped / 1000);
    tv.tv_usec = static_cast<long>((clamped % 1000) * 1000);
    return tv;
}

bool PingContext(redisContext* ctx) {
    if (ctx == nullptr || ctx->err != 0) {
        return false;
    }
    redisReply* reply = static_cast<redisReply*>(redisCommand(ctx, "PING"));
    if (reply == nullptr) {
        return false;
    }
    const bool pong = (reply->type == REDIS_REPLY_STATUS && reply->str != nullptr &&
                       std::strcmp(reply->str, "PONG") == 0);
    freeReplyObject(reply);
    return pong;
}

std::string GenerateInstanceNonceHex() {
    std::random_device rd;
    std::seed_seq seed{rd(), rd(), rd(), rd()};
    std::mt19937_64 rng(seed);
    uint64_t value = rng();

    static constexpr char kHexLut[] = "0123456789abcdef";
    std::string hex(16, '0');
    for (int i = 15; i >= 0; --i) {
        hex[static_cast<size_t>(i)] = kHexLut[value & 0x0F];
        value >>= 4;
    }
    return hex;
}

} // namespace

ScopedRedisSlot::ScopedRedisSlot(RedisConnectionPool& pool, int max_attempts) noexcept
    : pool_(pool) {
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        slot_ = pool_.Acquire();
        if (slot_ >= 0) [[likely]] {
            return;
        }
        if (!pool_.IsHealthy()) {
            return;
        }
        std::this_thread::yield();
    }
}

ScopedRedisSlot::~ScopedRedisSlot() {
    if (slot_ >= 0) {
        pool_.Release(slot_);
    }
}

void ScopedRedisSlot::InvalidateAndRelease() noexcept {
    if (slot_ >= 0) {
        int idx = slot_;
        slot_ = -1;
        pool_.InvalidateAndMarkUnhealthy(idx);
    }
}

RedisConnectionPool::RedisConnectionPool(const std::string& host,
                                         int port,
                                         RedisReconnectConfig reconnect_cfg,
                                         bool report_fallback_metric)
    : host_(host),
      port_(port),
      reconnect_cfg_(reconnect_cfg),
      report_fallback_metric_(report_fallback_metric) {
    if (!host_.empty() && port_ > 0) {
        if (TryConnectSlot(0, /*verify_ping=*/true)) {
            size_t connected = 1;
            for (size_t i = 1; i < POOL_SIZE; ++i) {
                if (TryConnectSlot(i, /*verify_ping=*/false)) {
                    ++connected;
                }
            }
            SetHealthy(true);
            SafeLogger::Instance().LogLine(
                "[REDIS KERNEL] Core driver mapped. Pooled " + std::to_string(connected) +
                " connections to host cluster at " + host_ + ":" + std::to_string(port_));
        } else {
            SetHealthy(false);
        }

        health_thread_ = std::jthread([this](std::stop_token st) {
            HealthMonitorLoop(st);
        });
    } else {
        SetHealthy(false);
    }
}

RedisConnectionPool::~RedisConnectionPool() {
    if (health_thread_.joinable()) {
        health_thread_.request_stop();
        health_cv_.notify_all();
        health_thread_.join();
    }
    for (size_t i = 0; i < POOL_SIZE; ++i) {
        FreeSlot(i);
    }
}

bool RedisConnectionPool::TryConnectSlot(size_t index, bool verify_ping) {
    FreeSlot(index);
    struct timeval tv = ToTimeval(reconnect_cfg_.connect_timeout);
    redisContext* ctx = redisConnectWithTimeout(host_.c_str(), port_, tv);
    if (ctx == nullptr || ctx->err != 0) {
        if (ctx != nullptr) {
            if (index == 0) {
                SafeLogger::Instance().LogLine(
                    std::string("[REDIS KERNEL] Initial connection failed: ") + ctx->errstr);
            }
            redisFree(ctx);
        } else if (index == 0) {
            SafeLogger::Instance().LogLine(
                "[REDIS KERNEL] Context allocation out-of-memory structural error.");
        }
        return false;
    }

    const auto cmd_timeout = (reconnect_cfg_.command_timeout.count() > 0)
                                 ? reconnect_cfg_.command_timeout
                                 : reconnect_cfg_.connect_timeout;
    struct timeval cmd_tv = ToTimeval(cmd_timeout);
    redisSetTimeout(ctx, cmd_tv);
    if (verify_ping && !PingContext(ctx)) {
        redisFree(ctx);
        return false;
    }

    slots_[index].ctx = ctx;
    return true;
}

void RedisConnectionPool::FreeSlot(size_t index) noexcept {
    if (slots_[index].ctx != nullptr) {
        redisFree(slots_[index].ctx);
        slots_[index].ctx = nullptr;
    }
}

void RedisConnectionPool::SetHealthy(bool healthy) {
    healthy_.store(healthy, std::memory_order_release);
    if (report_fallback_metric_) {
        MetricsEngine::Instance().SetRedisFallbackActive(!healthy);
    }
}

bool RedisConnectionPool::HasAnyConnection() const noexcept {
    return healthy_.load(std::memory_order_acquire);
}

int RedisConnectionPool::Acquire() noexcept {
    if (!healthy_.load(std::memory_order_acquire)) {
        return -1;
    }
    const size_t start = next_hint_.fetch_add(1, std::memory_order_relaxed);
    for (size_t i = 0; i < POOL_SIZE; ++i) {
        const size_t idx = (start + i) & (POOL_SIZE - 1);
        bool expected = false;
        if (slots_[idx].in_use.compare_exchange_strong(
                expected, true,
                std::memory_order_acquire, std::memory_order_relaxed)) [[likely]] {
            if (slots_[idx].ctx != nullptr && slots_[idx].ctx->err == 0) [[likely]] {
                return static_cast<int>(idx);
            }
            slots_[idx].in_use.store(false, std::memory_order_release);
        }
    }
    return -1;
}

int RedisConnectionPool::AcquireSlotForMaintenance() noexcept {
    for (int attempt = 0; attempt < 1024; ++attempt) {
        for (size_t idx = 0; idx < POOL_SIZE; ++idx) {
            bool expected = false;
            if (slots_[idx].in_use.compare_exchange_strong(
                    expected, true,
                    std::memory_order_acquire, std::memory_order_relaxed)) {
                return static_cast<int>(idx);
            }
        }
        std::this_thread::yield();
    }
    return -1;
}

void RedisConnectionPool::Release(int index) noexcept {
    slots_[static_cast<size_t>(index)].in_use.store(false, std::memory_order_release);
}

void RedisConnectionPool::InvalidateAndMarkUnhealthy(int index) {
    if (index >= 0 && static_cast<size_t>(index) < POOL_SIZE) {
        FreeSlot(static_cast<size_t>(index));
        Release(index);
    }
    MarkUnhealthy();
}

void RedisConnectionPool::MarkUnhealthy() {
    SetHealthy(false);
    {
        std::lock_guard<std::mutex> lock(health_mutex_);
        reconnect_requested_ = true;
    }
    health_cv_.notify_one();
}

void RedisConnectionPool::ReconnectAllSlots() {
    // Acquire slot 0 exclusively to probe Redis availability first.
    while (slots_[0].in_use.exchange(true, std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    const bool slot0_ok = TryConnectSlot(0, /*verify_ping=*/true);
    slots_[0].in_use.store(false, std::memory_order_release);

    if (!slot0_ok) {
        SetHealthy(false);
        return;
    }

    for (size_t i = 1; i < POOL_SIZE; ++i) {
        while (slots_[i].in_use.exchange(true, std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        TryConnectSlot(i, /*verify_ping=*/false);
        slots_[i].in_use.store(false, std::memory_order_release);
    }

    SetHealthy(true);
    SafeLogger::Instance().LogLine(
        "[REDIS KERNEL] Reconnected to Redis at " + host_ + ":" + std::to_string(port_));
}

void RedisConnectionPool::HealthMonitorLoop(std::stop_token stop_token) {
    std::mt19937_64 rng(std::random_device{}());
    auto backoff = std::max(std::chrono::milliseconds(1), reconnect_cfg_.base_backoff);
    const auto max_backoff = std::max(backoff, reconnect_cfg_.max_backoff);

    while (!stop_token.stop_requested()) {
        if (healthy_.load(std::memory_order_acquire)) {
            std::unique_lock<std::mutex> lock(health_mutex_);
            health_cv_.wait_for(lock, stop_token, reconnect_cfg_.ping_interval, [this]() {
                return reconnect_requested_ || !healthy_.load(std::memory_order_acquire);
            });
            reconnect_requested_ = false;
            if (stop_token.stop_requested()) {
                break;
            }
            lock.unlock();

            if (!healthy_.load(std::memory_order_acquire)) {
                continue;
            }

            // Periodic PING health check
            const int slot = AcquireSlotForMaintenance();
            if (slot >= 0) {
                const size_t idx = static_cast<size_t>(slot);
                const bool ok = PingContext(slots_[idx].ctx);
                if (!ok) {
                    FreeSlot(idx);
                }
                Release(slot);
                if (!ok) {
                    SetHealthy(false);
                } else {
                    backoff = std::max(std::chrono::milliseconds(1), reconnect_cfg_.base_backoff);
                }
            }
        } else {
            // Exponential backoff + jitter [0.5x, 1.5x]
            std::uniform_real_distribution<double> jitter_dist(0.5, 1.5);
            const auto jittered_ms = std::chrono::milliseconds(
                std::max<long long>(1, static_cast<long long>(static_cast<double>(backoff.count()) * jitter_dist(rng))));

            {
                std::unique_lock<std::mutex> lock(health_mutex_);
                health_cv_.wait_for(lock, stop_token, jittered_ms, []() { return false; });
                reconnect_requested_ = false;
            }
            if (stop_token.stop_requested()) {
                break;
            }

            ReconnectAllSlots();
            if (healthy_.load(std::memory_order_acquire)) {
                backoff = std::max(std::chrono::milliseconds(1), reconnect_cfg_.base_backoff);
            } else {
                backoff = std::min(max_backoff, backoff * 2);
            }
        }
    }
}

IdempotencyEngine::IdempotencyEngine(std::chrono::seconds reserve_ttl,
                                     const std::string& redis_host,
                                     int redis_port,
                                     RedisFallbackPolicy fallback_policy,
                                     size_t lru_capacity,
                                     RedisReconnectConfig reconnect_cfg,
                                     LeaseConfig lease_cfg)
    : redis_pool_(redis_host, redis_port, reconnect_cfg, /*report_fallback_metric=*/true),
      reserve_ttl_(reserve_ttl),
      fallback_policy_(fallback_policy),
      lru_capacity_(lru_capacity),
      instance_nonce_hex_(GenerateInstanceNonceHex()),
      lease_max_hold_(lease_cfg.max_hold),
      lease_batch_limit_(lease_cfg.batch_limit == 0 ? 100 : lease_cfg.batch_limit) {
    if (lease_cfg.heartbeat.count() < 0) {
        const auto ttl_ms = std::chrono::duration_cast<std::chrono::milliseconds>(reserve_ttl_);
        lease_heartbeat_ = std::max(std::chrono::milliseconds(1), ttl_ms / 3);
    } else {
        lease_heartbeat_ = lease_cfg.heartbeat;
    }

    if (lease_heartbeat_.count() > 0) {
        lease_keeper_thread_ = std::thread(&IdempotencyEngine::LeaseKeeperLoop, this);
    }
}

IdempotencyEngine::~IdempotencyEngine() {
    if (lease_keeper_thread_.joinable()) {
        {
            std::lock_guard<std::mutex> lock(lease_cv_mutex_);
            lease_stop_ = true;
        }
        lease_cv_.notify_all();
        lease_keeper_thread_.join();
    }
}

void IdempotencyEngine::LeaseKeeperLoop() {
    std::unique_lock<std::mutex> lock(lease_cv_mutex_);
    while (!lease_stop_) {
        lease_cv_.wait_for(lock, lease_heartbeat_, [this] { return lease_stop_; });
        if (lease_stop_) {
            break;
        }
        lock.unlock();
        if (lease_max_hold_.count() > 0) {
            lease_table_.ReapExpired(LeaseTable::Clock::now(), lease_max_hold_);
        }
        RenewLeasesOnce(lease_batch_limit_);
        lock.lock();
    }
}

std::string IdempotencyEngine::GenerateDedupToken() {
    const uint64_t seq = token_seq_.fetch_add(1, std::memory_order_relaxed) + 1;
    const std::string seq_str = std::to_string(seq);
    std::string token;
    token.reserve(instance_nonce_hex_.size() + 1 + seq_str.size());
    token.append(instance_nonce_hex_);
    token.push_back('-');
    token.append(seq_str);
    return token;
}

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

bool IdempotencyEngine::TryReserveLocalLru(const std::string& composite_key,
                                           std::chrono::seconds entry_ttl,
                                           const std::string& value) {
    if (lru_capacity_ == 0) [[unlikely]] {
        return false;
    }

    std::lock_guard<std::mutex> lock(lru_mutex_);
    auto now = std::chrono::steady_clock::now();
    auto it = lru_map_.find(composite_key);
    if (it != lru_map_.end()) {
        if (now < it->second->expires_at) {
            lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
            return false; // Duplicate within TTL (NX semantics for RESERVED_VALUE or DONE)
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

    lru_list_.push_front(LruEntry{composite_key, LruState::RESERVED_VALUE, now + entry_ttl, value});
    lru_map_[composite_key] = lru_list_.begin();
    return true;
}

void IdempotencyEngine::ConfirmLocalLru(const std::string& composite_key,
                                        std::chrono::seconds confirm_ttl) {
    if (lru_capacity_ == 0) {
        return;
    }

    std::lock_guard<std::mutex> lock(lru_mutex_);
    auto now = std::chrono::steady_clock::now();
    auto it = lru_map_.find(composite_key);
    if (it != lru_map_.end()) {
        it->second->state = LruState::DONE;
        it->second->value = "done";
        it->second->expires_at = now + confirm_ttl;
        lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
        return;
    }

    if (lru_list_.size() >= lru_capacity_) {
        const std::string& oldest_key = lru_list_.back().key;
        lru_map_.erase(oldest_key);
        lru_list_.pop_back();
    }

    lru_list_.push_front(LruEntry{composite_key, LruState::DONE, now + confirm_ttl, "done"});
    lru_map_[composite_key] = lru_list_.begin();
}

void IdempotencyEngine::ConfirmLocalLruIfOwner(const std::string& composite_key,
                                               const std::string& expected_value,
                                               std::chrono::seconds confirm_ttl) {
    if (lru_capacity_ == 0) {
        return;
    }

    std::lock_guard<std::mutex> lock(lru_mutex_);
    const auto now = std::chrono::steady_clock::now();
    auto it = lru_map_.find(composite_key);
    if (it != lru_map_.end()) {
        if (now < it->second->expires_at) {
            if (it->second->state == LruState::RESERVED_VALUE &&
                !expected_value.empty() &&
                it->second->value == expected_value) {
                it->second->state = LruState::DONE;
                it->second->value = "done";
                it->second->expires_at = now + confirm_ttl;
                lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
            }
            return;
        }
        // Expired entry: treat as missing (v == false) and insert DONE below
        lru_list_.erase(it->second);
        lru_map_.erase(it);
    }

    if (lru_list_.size() >= lru_capacity_) {
        const std::string& oldest_key = lru_list_.back().key;
        lru_map_.erase(oldest_key);
        lru_list_.pop_back();
    }

    lru_list_.push_front(LruEntry{composite_key, LruState::DONE, now + confirm_ttl, "done"});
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

bool IdempotencyEngine::EraseLocalLruIfValueMatches(const std::string& composite_key,
                                                    const std::string& expected_value) {
    if (lru_capacity_ == 0) {
        return false;
    }

    std::lock_guard<std::mutex> lock(lru_mutex_);
    auto it = lru_map_.find(composite_key);
    if (it == lru_map_.end()) {
        return false;
    }

    const auto now = std::chrono::steady_clock::now();
    if (now >= it->second->expires_at) {
        lru_list_.erase(it->second);
        lru_map_.erase(it);
        return false;
    }

    if (it->second->state == LruState::RESERVED_VALUE &&
        it->second->value == expected_value) {
        lru_list_.erase(it->second);
        lru_map_.erase(it);
        return true;
    }
    return false;
}

ReserveResult IdempotencyEngine::HandleRedisUnavailable(const std::string& dedup_key,
                                                        const std::string& tenant_id,
                                                        const std::string& token,
                                                        std::string& out_token) {
    MetricsEngine::Instance().IncrementIngestionCount(tenant_id, 503);
    MetricsEngine::Instance().SetRedisFallbackActive(true);
    if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
        const std::string reserved_value = MakeReservedValue(token);
        if (TryReserveLocalLru(dedup_key, reserve_ttl_, reserved_value)) {
            out_token = token;
            return ReserveResult::RESERVED_VALUE;
        }
        return ReserveResult::DUPLICATE_VALUE;
    }
    return ReserveResult::UNAVAILABLE;
}

ReserveResult IdempotencyEngine::Reserve(const std::string& dedup_key,
                                         const std::string& tenant_id) {
    std::string ignored_token;
    return Reserve(dedup_key, tenant_id, ignored_token);
}

ReserveResult IdempotencyEngine::Reserve(const std::string& dedup_key,
                                         const std::string& tenant_id,
                                         std::string& out_token) {
    out_token.clear();
    const long long ttl_seconds = static_cast<long long>(reserve_ttl_.count());
    std::string token = GenerateDedupToken();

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
                MetricsEngine::Instance().SetRedisFallbackActive(false);
                if (*hook_res) {
                    out_token = std::move(token);
                    return ReserveResult::RESERVED_VALUE;
                }
                return ReserveResult::DUPLICATE_VALUE;
            }
            return HandleRedisUnavailable(dedup_key, tenant_id, token, out_token);
        }
    }

    if (!redis_pool_.IsHealthy()) [[unlikely]] {
        return HandleRedisUnavailable(dedup_key, tenant_id, token, out_token);
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) [[unlikely]] {
        return HandleRedisUnavailable(dedup_key, tenant_id, token, out_token);
    }

    const std::string reserved_value = MakeReservedValue(token);
    const std::string ttl_str = std::to_string(ttl_seconds);
    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    std::array<const char*, 6> argv = {
        "SET", dedup_key.c_str(), reserved_value.c_str(), "NX", "EX", ttl_str.c_str()
    };

    const std::array<size_t, 6> argvlen = {
        3, dedup_key.size(), reserved_value.size(), 2, 2, ttl_str.size()
    };
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));

    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) [[unlikely]] {
        SafeLogger::Instance().LogLine("[REDIS KERNEL] Command error during Reserve; resetting slot.");
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        return HandleRedisUnavailable(dedup_key, tenant_id, token, out_token);
    }

    bool reserved = false;
    if (reply->type == REDIS_REPLY_STATUS && reply->str != nullptr &&
        std::strcmp(reply->str, "OK") == 0) [[likely]] {
        reserved = true;
    }
    freeReplyObject(reply);
    if (reserved) {
        lease_table_.Add(dedup_key, reserved_value);
        out_token = std::move(token);
        return ReserveResult::RESERVED_VALUE;
    }
    return ReserveResult::DUPLICATE_VALUE;
}

void IdempotencyEngine::Release(const std::string& dedup_key) {
    EraseLocalLru(dedup_key);

    if (!redis_pool_.IsHealthy()) {
        return;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return;
    }

    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "DEL %s", dedup_key.c_str()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        return;
    }
    freeReplyObject(reply);
}

bool IdempotencyEngine::Confirm(const std::string& dedup_key,
                                std::chrono::seconds confirm_ttl) {
    if (!redis_pool_.IsHealthy()) {
        if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
            ConfirmLocalLru(dedup_key, confirm_ttl);
        }
        return false;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
            ConfirmLocalLru(dedup_key, confirm_ttl);
        }
        return false;
    }

    const std::string confirm_seconds = std::to_string(confirm_ttl.count());
    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    std::array<const char*, 5> argv = {
        "SET", dedup_key.c_str(), "done", "EX", confirm_seconds.c_str()
    };
    const std::array<size_t, 5> argvlen = {
        3, dedup_key.size(), 4, 2, confirm_seconds.size()
    };
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
            ConfirmLocalLru(dedup_key, confirm_ttl);
        }
        return false;
    }
    const bool ok = (reply->type == REDIS_REPLY_STATUS && reply->str != nullptr &&
                     std::strcmp(reply->str, "OK") == 0);
    freeReplyObject(reply);
    return ok;
}

ConfirmResult IdempotencyEngine::ConfirmIfOwner(const std::string& dedup_key,
                                                const std::string& expected_token,
                                                std::chrono::seconds confirm_ttl) {
    const std::string expected_value =
        expected_token.empty() ? std::string{} : MakeReservedValue(expected_token);

    if (!redis_pool_.IsHealthy()) {
        if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
            ConfirmLocalLruIfOwner(dedup_key, expected_value, confirm_ttl);
        }
        return ConfirmResult::UNAVAILABLE;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
            ConfirmLocalLruIfOwner(dedup_key, expected_value, confirm_ttl);
        }
        return ConfirmResult::UNAVAILABLE;
    }

    static constexpr char kConfirmIfOwnerLua[] =
        "local v = redis.call('GET', KEYS[1])\n"
        "if v == false or v == ARGV[1] then\n"
        "  redis.call('SET', KEYS[1], 'done', 'EX', ARGV[2]); return 1\n"
        "elseif v == 'done' then return 2\n"
        "else return 0 end";

    const std::string confirm_seconds =
        std::to_string(std::max<long long>(1, confirm_ttl.count()));
    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    std::array<const char*, 6> argv = {
        "EVAL",
        kConfirmIfOwnerLua,
        "1",
        dedup_key.c_str(),
        expected_value.c_str(),
        confirm_seconds.c_str()
    };
    const std::array<size_t, 6> argvlen = {
        4,
        sizeof(kConfirmIfOwnerLua) - 1,
        1,
        dedup_key.size(),
        expected_value.size(),
        confirm_seconds.size()
    };
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
            ConfirmLocalLruIfOwner(dedup_key, expected_value, confirm_ttl);
        }
        return ConfirmResult::UNAVAILABLE;
    }

    ConfirmResult result = ConfirmResult::UNAVAILABLE;
    if (reply->type == REDIS_REPLY_INTEGER) {
        if (reply->integer == 1) {
            result = ConfirmResult::CONFIRMED;
        } else if (reply->integer == 2) {
            result = ConfirmResult::ALREADY_DONE;
        } else if (reply->integer == 0) {
            result = ConfirmResult::OWNERSHIP_LOST;
        }
    }
    freeReplyObject(reply);
    if (result != ConfirmResult::UNAVAILABLE) {
        lease_table_.RemoveIfMatches(dedup_key, expected_value);
    }
    return result;
}

IdempotencyEngine::DedupState IdempotencyEngine::GetDedupState(const std::string& dedup_key) {
    if (!redis_pool_.IsHealthy()) {
        return DedupState::UNAVAILABLE;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return DedupState::UNAVAILABLE;
    }

    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    std::array<const char*, 2> argv = {"GET", dedup_key.c_str()};
    const std::array<size_t, 2> argvlen = {3, dedup_key.size()};
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        return DedupState::UNAVAILABLE;
    }

    DedupState state = DedupState::MISSING;
    if (reply->type == REDIS_REPLY_STRING && reply->str != nullptr) {
        const std::string_view val(reply->str, reply->len);
        state = (val == "done") ? DedupState::DONE : DedupState::RESERVED;
    }
    freeReplyObject(reply);
    return state;
}

bool IdempotencyEngine::ReleaseIfReserved(const std::string& dedup_key) {
    EraseLocalLru(dedup_key);
    if (!redis_pool_.IsHealthy()) {
        return false;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return false;
    }

    static constexpr char kReleaseLua[] =
        "local v = redis.call('GET', KEYS[1]) "
        "if v == 'reserved' or (type(v) == 'string' and string.find(v, 'reserved:', 1, true) == 1) then "
        "return redis.call('DEL', KEYS[1]) else return 0 end";

    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    std::array<const char*, 4> argv = {
        "EVAL", kReleaseLua, "1", dedup_key.c_str()
    };
    const std::array<size_t, 4> argvlen = {
        4, sizeof(kReleaseLua) - 1, 1, dedup_key.size()
    };
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        return false;
    }

    const bool deleted = (reply->type == REDIS_REPLY_INTEGER && reply->integer == 1);
    freeReplyObject(reply);
    return deleted;
}

bool IdempotencyEngine::ReleaseIfOwner(const std::string& dedup_key,
                                       const std::string& expected_token) {
    if (expected_token.empty()) {
        return false;
    }
    const std::string expected_value = MakeReservedValue(expected_token);
    if (fallback_policy_ == RedisFallbackPolicy::FailOpenLRU) {
        EraseLocalLruIfValueMatches(dedup_key, expected_value);
    }
    if (!redis_pool_.IsHealthy()) {
        return false;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return false;
    }

    static constexpr char kReleaseIfOwnerLua[] =
        "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) else return 0 end";

    redis_command_count_.fetch_add(1, std::memory_order_relaxed);
    std::array<const char*, 5> argv = {
        "EVAL",
        kReleaseIfOwnerLua,
        "1",
        dedup_key.c_str(),
        expected_value.c_str()
    };
    const std::array<size_t, 5> argvlen = {
        4,
        sizeof(kReleaseIfOwnerLua) - 1,
        1,
        dedup_key.size(),
        expected_value.size()
    };
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        return false;
    }

    const bool deleted = (reply->type == REDIS_REPLY_INTEGER && reply->integer == 1);
    freeReplyObject(reply);
    lease_table_.RemoveIfMatches(dedup_key, expected_value);
    return deleted;
}

bool IdempotencyEngine::TryInsert(const std::string& key, const std::string& tenant_id) {
    std::string composite_key;
    composite_key.reserve(tenant_id.size() + 1 + key.size());
    composite_key.append(tenant_id);
    composite_key.push_back(':');
    composite_key.append(key);
    return Reserve(composite_key, tenant_id) == ReserveResult::RESERVED_VALUE;
}

size_t IdempotencyEngine::LocalCacheSize() const {
    std::lock_guard<std::mutex> lock(lru_mutex_);
    return lru_map_.size();
}

std::optional<std::string> IdempotencyEngine::GetValueForTesting(const std::string& key) {
    if (!redis_pool_.IsHealthy()) {
        return std::nullopt;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return std::nullopt;
    }

    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "GET %s", key.c_str()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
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
    if (!redis_pool_.IsHealthy()) {
        return;
    }

    ScopedRedisSlot scoped_conn(redis_pool_);
    redisContext* ctx = scoped_conn.Context();
    if (ctx == nullptr) {
        return;
    }

    redisReply* reply = static_cast<redisReply*>(
        redisCommand(ctx, "DEL %s", key.c_str()));
    if (reply == nullptr || reply->type == REDIS_REPLY_ERROR || ctx->err != 0) {
        if (reply != nullptr) {
            freeReplyObject(reply);
        }
        scoped_conn.InvalidateAndRelease();
        return;
    }
    freeReplyObject(reply);
}

void IdempotencyEngine::SetRedisHookForTesting(RedisSetNxExHook hook) {
    std::lock_guard<std::mutex> lock(lru_mutex_);
    redis_test_hook_ = std::move(hook);
    has_test_hook_.store(static_cast<bool>(redis_test_hook_), std::memory_order_release);
}

size_t IdempotencyEngine::RenewLeasesOnce(size_t batch_limit) {
    if (batch_limit == 0) {
        batch_limit = 1;
    }

    const auto snapshot = lease_table_.Snapshot();
    if (snapshot.empty()) {
        return 0;
    }

    static constexpr char kBatchRenewLua[] =
        "local out = {}\n"
        "for i = 1, #KEYS do\n"
        "  if redis.call('GET', KEYS[i]) == ARGV[i+1] then\n"
        "    redis.call('PEXPIRE', KEYS[i], ARGV[1]); out[i] = 1\n"
        "  else out[i] = 0 end\n"
        "end\n"
        "return out";

    const long long ttl_ms = std::max<long long>(
        1, std::chrono::duration_cast<std::chrono::milliseconds>(reserve_ttl_).count());
    const std::string ttl_ms_str = std::to_string(ttl_ms);

    size_t total_renewed = 0;

    for (size_t offset = 0; offset < snapshot.size(); offset += batch_limit) {
        const size_t end = std::min(offset + batch_limit, snapshot.size());
        const size_t batch_size = end - offset;

        ScopedRedisSlot scoped_conn(redis_pool_);
        redisContext* ctx = scoped_conn.Context();
        if (ctx == nullptr) {
            // Keep entries and retry next tick.
            break;
        }

        const std::string numkeys_str = std::to_string(batch_size);

        std::vector<const char*> argv;
        std::vector<size_t> argvlen;
        argv.reserve(4 + batch_size * 2);
        argvlen.reserve(4 + batch_size * 2);

        argv.push_back("EVAL");
        argvlen.push_back(4);
        argv.push_back(kBatchRenewLua);
        argvlen.push_back(sizeof(kBatchRenewLua) - 1);
        argv.push_back(numkeys_str.c_str());
        argvlen.push_back(numkeys_str.size());

        for (size_t i = offset; i < end; ++i) {
            argv.push_back(snapshot[i].key.c_str());
            argvlen.push_back(snapshot[i].key.size());
        }

        argv.push_back(ttl_ms_str.c_str());
        argvlen.push_back(ttl_ms_str.size());

        for (size_t i = offset; i < end; ++i) {
            argv.push_back(snapshot[i].value.c_str());
            argvlen.push_back(snapshot[i].value.size());
        }

        // Count lease renewal commands separately from redis_command_count_.
        lease_renewals_count_.fetch_add(1, std::memory_order_relaxed);

        redisReply* reply = static_cast<redisReply*>(
            redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
        if (reply == nullptr || reply->type != REDIS_REPLY_ARRAY || ctx->err != 0) {
            if (reply != nullptr) {
                freeReplyObject(reply);
            }
            scoped_conn.InvalidateAndRelease();
            // Keep entries and retry next tick.
            break;
        }

        const size_t count = std::min(batch_size, reply->elements);
        for (size_t i = 0; i < count; ++i) {
            const auto& entry = snapshot[offset + i];
            const redisReply* elem = reply->element[i];
            if (elem != nullptr && elem->type == REDIS_REPLY_INTEGER && elem->integer == 1) {
                ++total_renewed;
            } else {
                // Only count as lost if still tracked with the same value.
                if (lease_table_.RemoveIfMatches(entry.key, entry.value)) {
                    lease_lost_count_.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }

        freeReplyObject(reply);
    }

    return total_renewed;
}
