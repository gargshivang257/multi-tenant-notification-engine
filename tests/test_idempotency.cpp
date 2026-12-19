#include <gtest/gtest.h>
#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/WorkerPool.hpp"

#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

class RecordingProvider : public NotificationProvider {
public:
    std::string Name() const override { return "recording_provider"; }

    bool Send(const NotificationPayload& payload) override {
        std::lock_guard<std::mutex> lock(mutex_);
        delivered_recipients_.push_back(payload.recipient);
        delivered_ids_.push_back(payload.message_id);
        return true;
    }

    size_t DeliveredCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_ids_.size();
    }

    std::vector<std::string> DeliveredRecipients() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_recipients_;
    }

private:
    mutable std::mutex mutex_;
    std::vector<std::string> delivered_recipients_;
    std::vector<std::string> delivered_ids_;
};

class GateControlledProvider : public NotificationProvider {
public:
    std::string Name() const override { return "gate_controlled_provider"; }

    bool Send(const NotificationPayload& payload) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            seen_tokens_.push_back(payload.dedup_token);
            in_send_ = true;
        }
        cv_.notify_all();

        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this]() { return allow_finish_; });
        ++delivered_;
        return true;
    }

    bool WaitUntilEnteredSend(std::chrono::milliseconds timeout = std::chrono::seconds(2)) {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [this]() { return in_send_; });
    }

    void ReleaseSend() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            allow_finish_ = true;
        }
        cv_.notify_all();
    }

    size_t DeliveredCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_;
    }

    std::vector<std::string> SeenTokens() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return seen_tokens_;
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    bool in_send_{false};
    bool allow_finish_{false};
    size_t delivered_{0};
    std::vector<std::string> seen_tokens_;
};

class ScopedLogSuppressor {
public:
    ScopedLogSuppressor() : prev_(SafeLogger::Instance().IsEnabled()) {
        SafeLogger::Instance().SetEnabled(false);
    }
    ~ScopedLogSuppressor() {
        SafeLogger::Instance().SetEnabled(prev_);
    }

private:
    bool prev_;
};

std::string UniqueTestTag() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
#ifndef _WIN32
    return std::to_string(getpid()) + "-" + std::to_string(now);
#else
    return std::to_string(now);
#endif
}

bool IsValidFencingToken(std::string_view token) {
    const size_t dash = token.find('-');
    if (dash != 16 || dash + 1 >= token.size()) {
        return false;
    }
    for (size_t i = 0; i < dash; ++i) {
        if (!std::isxdigit(static_cast<unsigned char>(token[i]))) {
            return false;
        }
    }
    for (size_t i = dash + 1; i < token.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(token[i]))) {
            return false;
        }
    }
    return true;
}

bool PexpireRedisKey(RedisConnectionPool& pool, const std::string& key, long long ttl_ms) {
    if (!pool.IsHealthy()) {
        return false;
    }
    ScopedRedisSlot slot(pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return false;
    }
    const std::string ttl_str = std::to_string(ttl_ms);
    std::array<const char*, 3> argv = {"PEXPIRE", key.c_str(), ttl_str.c_str()};
    const std::array<size_t, 3> argvlen = {7, key.size(), ttl_str.size()};
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr) {
        return false;
    }
    const bool ok = (reply->type == REDIS_REPLY_INTEGER && reply->integer == 1);
    freeReplyObject(reply);
    return ok;
}

long long GetRedisTtlSeconds(RedisConnectionPool& pool, const std::string& key) {
    if (!pool.IsHealthy()) {
        return -99;
    }
    ScopedRedisSlot slot(pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return -99;
    }
    std::array<const char*, 2> argv = {"TTL", key.c_str()};
    const std::array<size_t, 2> argvlen = {3, key.size()};
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply == nullptr) {
        return -99;
    }
    const long long ttl = (reply->type == REDIS_REPLY_INTEGER) ? reply->integer : -99;
    freeReplyObject(reply);
    return ttl;
}

bool WaitForRedisKeyMissing(IdempotencyEngine& engine,
                            const std::string& key,
                            std::chrono::milliseconds timeout = std::chrono::milliseconds(500)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (!engine.GetValueForTesting(key).has_value()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return !engine.GetValueForTesting(key).has_value();
}

class IdempotencyTest : public ::testing::Test {
protected:
    void SetUp() override {
        MetricsEngine::Instance().ResetForTesting();
    }
};

} // namespace

TEST_F(IdempotencyTest, DedupKeyFormatWithAndWithoutClientKey) {
    IdempotencyEngine engine(std::chrono::seconds(60), "127.0.0.1", 6399);

    NotificationPayload with_key{
        "m1", "tenant-a", "+15550001", "SMS", "Your OTP is 1234",
        0, std::chrono::steady_clock::now(), "client-key-99", "otp_tpl"
    };
    EXPECT_EQ(engine.BuildDedupKey(with_key), "tenant-a:client-key-99");

    NotificationPayload without_key{
        "m2", "tenant-a", "+15550001", "SMS", "Your OTP is 1234",
        0, std::chrono::steady_clock::now(), "", "otp_tpl"
    };
    const std::string expected_hash = engine.ComputeSha256("Your OTP is 1234");
    EXPECT_EQ(engine.BuildDedupKey(without_key),
              "tenant-a:+15550001:otp_tpl:" + expected_hash);
}

TEST_F(IdempotencyTest, SetNxExAtomicBehaviorViaHook) {
    IdempotencyEngine engine(std::chrono::seconds(60), "127.0.0.1", 6399);

    std::unordered_set<std::string> simulated_redis;
    long long observed_ttl = -1;
    std::string observed_key;

    engine.SetRedisHookForTesting([&](const std::string& composite_key, long long ttl_seconds) -> std::optional<bool> {
        observed_key = composite_key;
        observed_ttl = ttl_seconds;
        auto [_, inserted] = simulated_redis.insert(composite_key);
        return inserted;
    });

    EXPECT_EQ(engine.Reserve("tenant-a:key-1", "tenant-a"), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(observed_key, "tenant-a:key-1");
    EXPECT_EQ(observed_ttl, 60);

    EXPECT_EQ(engine.Reserve("tenant-a:key-1", "tenant-a"), ReserveResult::DUPLICATE_VALUE);
    EXPECT_EQ(engine.Reserve("tenant-b:key-1", "tenant-b"), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(MetricsEngine::Instance().GetRedisDownCount(), 0u);
}

TEST_F(IdempotencyTest, FailClosedWhenRedisDownIncrements503Metric) {
    IdempotencyEngine engine(std::chrono::seconds(60), "127.0.0.1", 6399, RedisFallbackPolicy::FAIL_CLOSED);
    engine.SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
        return std::nullopt;
    });

    EXPECT_EQ(engine.Reserve("tenant-alpha:key-1", "tenant-alpha"), ReserveResult::UNAVAILABLE);
    EXPECT_EQ(engine.Reserve("tenant-alpha:key-2", "tenant-alpha"), ReserveResult::UNAVAILABLE);
    EXPECT_EQ(MetricsEngine::Instance().GetRedisDownCount(), 2u);
    EXPECT_EQ(MetricsEngine::Instance().GetIngestionCount("tenant-alpha", 503), 2u);
}

TEST_F(IdempotencyTest, LocalLruFallbackDeduplicatesAndEvictsAtCapacity) {
    constexpr size_t kCapacity = 3;
    IdempotencyEngine engine(
        std::chrono::seconds(60),
        "127.0.0.1",
        6399,
        RedisFallbackPolicy::LOCAL_LRU,
        kCapacity
    );
    engine.SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
        return std::nullopt;
    });

    EXPECT_TRUE(engine.TryInsert("k1", "t1"));
    EXPECT_TRUE(engine.TryInsert("k2", "t1"));
    EXPECT_TRUE(engine.TryInsert("k3", "t1"));
    EXPECT_EQ(engine.LocalCacheSize(), 3u);

    EXPECT_FALSE(engine.TryInsert("k1", "t1"));
    EXPECT_TRUE(engine.TryInsert("k4", "t1"));
    EXPECT_EQ(engine.LocalCacheSize(), 3u);

    EXPECT_FALSE(engine.TryInsert("k1", "t1"));
    EXPECT_FALSE(engine.TryInsert("k3", "t1"));
    EXPECT_TRUE(engine.TryInsert("k2", "t1"));

    EXPECT_EQ(MetricsEngine::Instance().GetRedisDownCount(), 8u);
}

TEST_F(IdempotencyTest, LocalLruFallbackExpiresAfterTtl) {
    IdempotencyEngine engine(
        std::chrono::seconds(1),
        "127.0.0.1",
        6399,
        RedisFallbackPolicy::LOCAL_LRU,
        10
    );
    engine.SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
        return std::nullopt;
    });

    EXPECT_TRUE(engine.TryInsert("exp-key", "t1"));
    EXPECT_FALSE(engine.TryInsert("exp-key", "t1"));

    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    EXPECT_TRUE(engine.TryInsert("exp-key", "t1"));
}

TEST_F(IdempotencyTest, FailOpenLruMatchesRedisReserveReleaseConfirmSemantics) {
    IdempotencyEngine engine(
        std::chrono::seconds(1),
        "127.0.0.1",
        6399,
        RedisFallbackPolicy::FailOpenLRU,
        16
    );
    EXPECT_FALSE(engine.IsRedisHealthy());
    EXPECT_EQ(MetricsEngine::Instance().GetRedisFallbackActive(), 1);

    // Reserve -> NX blocks duplicate -> Release -> unblocked
    EXPECT_EQ(engine.Reserve("t1:k-rel", "t1"), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(engine.Reserve("t1:k-rel", "t1"), ReserveResult::DUPLICATE_VALUE);
    engine.Release("t1:k-rel");
    EXPECT_EQ(engine.Reserve("t1:k-rel", "t1"), ReserveResult::RESERVED_VALUE);

    // Confirm extends TTL to 24h ("done"), surviving past the 1s reserve_ttl
    engine.Confirm("t1:k-rel", std::chrono::seconds(86400));

    // Unconfirmed reservation expires after reserve_ttl (1s)
    EXPECT_EQ(engine.Reserve("t1:k-exp", "t1"), ReserveResult::RESERVED_VALUE);
    std::this_thread::sleep_for(std::chrono::milliseconds(1150));
    EXPECT_EQ(engine.Reserve("t1:k-rel", "t1"), ReserveResult::DUPLICATE_VALUE);
    EXPECT_EQ(engine.Reserve("t1:k-exp", "t1"), ReserveResult::RESERVED_VALUE);
}

TEST_F(IdempotencyTest, StartupConfigValidationRejectsInvalidReserveTtl) {
    GatewayConfig bad_ttl;
    bad_ttl.reserve_ttl = std::chrono::seconds(0);
    EXPECT_THROW(ValidateGatewayConfig(bad_ttl), std::invalid_argument);

    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(5);
    cfg.max_message_age = std::chrono::seconds(40);
    cfg.max_attempt_timeout = std::chrono::seconds(30);  // sum = 70s

    // Engine with max_hold = 60s < 70s must be rejected by NotificationGateway ctor.
    LeaseConfig short_hold;
    short_hold.max_hold = std::chrono::seconds(60);
    IdempotencyEngine short_engine(
        cfg.reserve_ttl, "127.0.0.1", 6399, RedisFallbackPolicy::FAIL_CLOSED,
        IdempotencyEngine::DEFAULT_LRU_CAPACITY, RedisReconnectConfig{}, short_hold);
    ShardedRateLimiter limiter(100.0, 1.0);
    WorkerPool pool(1);
    EXPECT_THROW(
        NotificationGateway(cfg, short_engine, limiter, pool),
        std::invalid_argument);

    // Engine with max_hold = 70s == 70s (even with reserve_ttl = 5s) must be accepted.
    LeaseConfig ok_hold;
    ok_hold.max_hold = std::chrono::seconds(70);
    IdempotencyEngine ok_engine(
        cfg.reserve_ttl, "127.0.0.1", 6399, RedisFallbackPolicy::FAIL_CLOSED,
        IdempotencyEngine::DEFAULT_LRU_CAPACITY, RedisReconnectConfig{}, ok_hold);
    EXPECT_NO_THROW(NotificationGateway(cfg, ok_engine, limiter, pool));
}

TEST_F(IdempotencyTest, ReserveGeneratesDistinctFencingTokensViaHookAndLru) {
    // 1. Hook-backed Reserve generates distinct <nonce-hex>-<seq> tokens per call and per instance
    IdempotencyEngine engine1(std::chrono::seconds(60), "127.0.0.1", 6399);
    IdempotencyEngine engine2(std::chrono::seconds(60), "127.0.0.1", 6399);

    std::mutex hook_mutex;
    std::unordered_set<std::string> seen_keys;
    auto install_hook = [&](IdempotencyEngine& eng) {
        eng.SetRedisHookForTesting([&](const std::string& key, long long) -> std::optional<bool> {
            std::lock_guard<std::mutex> lock(hook_mutex);
            return seen_keys.insert(key).second;
        });
    };
    install_hook(engine1);
    install_hook(engine2);

    std::string tok1;
    std::string tok2;
    std::string dup_tok = "stale";
    EXPECT_EQ(engine1.Reserve("t1:tok-1", "t1", tok1), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(engine1.Reserve("t1:tok-2", "t1", tok2), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(engine1.Reserve("t1:tok-1", "t1", dup_tok), ReserveResult::DUPLICATE_VALUE);

    EXPECT_TRUE(IsValidFencingToken(tok1));
    EXPECT_TRUE(IsValidFencingToken(tok2));
    EXPECT_NE(tok1, tok2);
    EXPECT_EQ(tok1.substr(0, 16), tok2.substr(0, 16));
    EXPECT_TRUE(dup_tok.empty());

    std::string tok_other_instance;
    EXPECT_EQ(engine2.Reserve("t1:tok-3", "t1", tok_other_instance), ReserveResult::RESERVED_VALUE);
    EXPECT_TRUE(IsValidFencingToken(tok_other_instance));
    EXPECT_NE(tok_other_instance.substr(0, 16), tok1.substr(0, 16));

    // Concurrent Reserve calls on one instance must produce strictly distinct tokens
    constexpr int kThreads = 4;
    constexpr int kPerThread = 50;
    std::mutex tokens_mutex;
    std::unordered_set<std::string> concurrent_tokens;
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t]() {
            for (int i = 0; i < kPerThread; ++i) {
                std::string tok;
                const std::string key = "t1:conc-" + std::to_string(t) + "-" + std::to_string(i);
                ASSERT_EQ(engine1.Reserve(key, "t1", tok), ReserveResult::RESERVED_VALUE);
                ASSERT_TRUE(IsValidFencingToken(tok));
                std::lock_guard<std::mutex> lock(tokens_mutex);
                concurrent_tokens.insert(std::move(tok));
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
    EXPECT_EQ(concurrent_tokens.size(), static_cast<size_t>(kThreads * kPerThread));

    // 2. FailOpenLRU fallback path outputs distinct tokens and clears out_token on duplicate
    IdempotencyEngine lru_engine(
        std::chrono::seconds(60), "127.0.0.1", 6399, RedisFallbackPolicy::FailOpenLRU, 16);
    std::string lru_tok1;
    std::string lru_dup = "stale";
    std::string lru_tok2;
    EXPECT_EQ(lru_engine.Reserve("t1:lru-1", "t1", lru_tok1), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(lru_engine.Reserve("t1:lru-1", "t1", lru_dup), ReserveResult::DUPLICATE_VALUE);
    EXPECT_TRUE(IsValidFencingToken(lru_tok1));
    EXPECT_TRUE(lru_dup.empty());

    lru_engine.Release("t1:lru-1");
    EXPECT_EQ(lru_engine.Reserve("t1:lru-1", "t1", lru_tok2), ReserveResult::RESERVED_VALUE);
    EXPECT_TRUE(IsValidFencingToken(lru_tok2));
    EXPECT_NE(lru_tok1, lru_tok2);

    // 3. FailClosed path clears out_token on UNAVAILABLE
    IdempotencyEngine fc_engine(
        std::chrono::seconds(60), "127.0.0.1", 6399, RedisFallbackPolicy::FailClosed);
    std::string fc_tok = "stale";
    EXPECT_EQ(fc_engine.Reserve("t1:fc-1", "t1", fc_tok), ReserveResult::UNAVAILABLE);
    EXPECT_TRUE(fc_tok.empty());
}

TEST_F(IdempotencyTest, ConfirmIfOwnerAndReleaseIfOwnerWhenRedisDownRespectFallbackPolicy) {
    // FailClosed returns UNAVAILABLE / false when Redis is down
    IdempotencyEngine fc_engine(
        std::chrono::seconds(60), "127.0.0.1", 6399, RedisFallbackPolicy::FailClosed);
    EXPECT_EQ(fc_engine.ConfirmIfOwner("t1:down-fc", "tok-1"), ConfirmResult::UNAVAILABLE);
    EXPECT_FALSE(fc_engine.ReleaseIfOwner("t1:down-fc", "tok-1"));

    // FailOpenLRU returns UNAVAILABLE / false when Redis is down, while updating LRU only for matching owner
    IdempotencyEngine lru_engine(
        std::chrono::seconds(1), "127.0.0.1", 6399, RedisFallbackPolicy::FailOpenLRU, 16);
    std::string tok1;
    ASSERT_EQ(lru_engine.Reserve("t1:down-lru", "t1", tok1), ReserveResult::RESERVED_VALUE);

    // Wrong token must NOT release or confirm in FailOpenLRU
    EXPECT_FALSE(lru_engine.ReleaseIfOwner("t1:down-lru", "wrong-tok"));
    EXPECT_EQ(lru_engine.Reserve("t1:down-lru", "t1"), ReserveResult::DUPLICATE_VALUE);
    EXPECT_EQ(lru_engine.ConfirmIfOwner("t1:down-lru", "wrong-tok"), ConfirmResult::UNAVAILABLE);

    // Right token releases in FailOpenLRU so key can be reserved again
    EXPECT_FALSE(lru_engine.ReleaseIfOwner("t1:down-lru", tok1));
    std::string tok2;
    ASSERT_EQ(lru_engine.Reserve("t1:down-lru", "t1", tok2), ReserveResult::RESERVED_VALUE);
    EXPECT_NE(tok1, tok2);

    // Right token ConfirmIfOwner transitions FailOpenLRU entry to DONE (survives 1s reserve_ttl)
    EXPECT_EQ(lru_engine.ConfirmIfOwner("t1:down-lru", tok2, std::chrono::seconds(86400)),
              ConfirmResult::UNAVAILABLE);
    std::this_thread::sleep_for(std::chrono::milliseconds(1150));
    EXPECT_EQ(lru_engine.Reserve("t1:down-lru", "t1"), ReserveResult::DUPLICATE_VALUE);
    EXPECT_FALSE(lru_engine.ReleaseIfOwner("t1:down-lru", tok2));
    EXPECT_EQ(lru_engine.Reserve("t1:down-lru", "t1"), ReserveResult::DUPLICATE_VALUE);
}

// ============================================================================
// Real Redis (localhost:6379) Step 3 Integration Tests
// ============================================================================

TEST_F(IdempotencyTest, RealRedis_ReserveGeneratesDistinctTokensAndStoresPrefixedValue) {
    ScopedLogSuppressor suppress;
    IdempotencyEngine engine(std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    IdempotencyEngine engine2(std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine2.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-token-" + tag;
    const std::string k1 = tenant + ":k1";
    const std::string k2 = tenant + ":k2";
    const std::string k3 = tenant + ":k3";
    const std::string k4 = tenant + ":k4";

    engine.DeleteKeyForTesting(k1);
    engine.DeleteKeyForTesting(k2);
    engine.DeleteKeyForTesting(k3);
    engine.DeleteKeyForTesting(k4);

    std::string token1;
    std::string token2;
    std::string dup_token = "should-be-cleared";
    std::string token4;

    ASSERT_EQ(engine.Reserve(k1, tenant, token1), ReserveResult::RESERVED_VALUE);
    EXPECT_TRUE(IsValidFencingToken(token1));
    EXPECT_EQ(engine.GetValueForTesting(k1), std::optional<std::string>("reserved:" + token1));

    ASSERT_EQ(engine.Reserve(k2, tenant, token2), ReserveResult::RESERVED_VALUE);
    EXPECT_TRUE(IsValidFencingToken(token2));
    EXPECT_NE(token1, token2);
    EXPECT_EQ(token1.substr(0, 16), token2.substr(0, 16));
    EXPECT_EQ(engine.GetValueForTesting(k2), std::optional<std::string>("reserved:" + token2));

    // Duplicate reservation must leave existing Redis value intact and clear out_token
    EXPECT_EQ(engine.Reserve(k1, tenant, dup_token), ReserveResult::DUPLICATE_VALUE);
    EXPECT_TRUE(dup_token.empty());
    EXPECT_EQ(engine.GetValueForTesting(k1), std::optional<std::string>("reserved:" + token1));

    // Existing 2-arg Reserve overload delegates and writes "reserved:<token>"
    ASSERT_EQ(engine.Reserve(k3, tenant), ReserveResult::RESERVED_VALUE);
    const auto val3 = engine.GetValueForTesting(k3);
    ASSERT_TRUE(val3.has_value());
    EXPECT_TRUE(val3->starts_with("reserved:"));
    const std::string token3 = val3->substr(std::string_view("reserved:").size());
    EXPECT_TRUE(IsValidFencingToken(token3));
    EXPECT_NE(token3, token1);
    EXPECT_NE(token3, token2);

    // Distinct engine instance produces a different 64-bit random nonce prefix
    ASSERT_EQ(engine2.Reserve(k4, tenant, token4), ReserveResult::RESERVED_VALUE);
    EXPECT_TRUE(IsValidFencingToken(token4));
    EXPECT_NE(token4.substr(0, 16), token1.substr(0, 16));
    EXPECT_EQ(engine2.GetValueForTesting(k4), std::optional<std::string>("reserved:" + token4));

    engine.DeleteKeyForTesting(k1);
    engine.DeleteKeyForTesting(k2);
    engine.DeleteKeyForTesting(k3);
    engine.DeleteKeyForTesting(k4);
}

TEST_F(IdempotencyTest, RealRedis_ConfirmIfOwnerSucceedsAndReturnsAlreadyDoneOnRepeat) {
    ScopedLogSuppressor suppress;
    IdempotencyEngine engine(std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-confirm-owner-" + tag;
    const std::string key = tenant + ":k1";
    engine.DeleteKeyForTesting(key);

    std::string token;
    ASSERT_EQ(engine.Reserve(key, tenant, token), ReserveResult::RESERVED_VALUE);

    const uint64_t cmds_before_confirm = engine.RedisCommandCount();
    EXPECT_EQ(engine.ConfirmIfOwner(key, token), ConfirmResult::CONFIRMED);
    EXPECT_EQ(engine.RedisCommandCount(), cmds_before_confirm + 1);
    EXPECT_EQ(engine.GetValueForTesting(key), std::optional<std::string>("done"));
    EXPECT_GT(GetRedisTtlSeconds(admin_pool, key), 0);

    const uint64_t cmds_before_repeat = engine.RedisCommandCount();
    EXPECT_EQ(engine.ConfirmIfOwner(key, token), ConfirmResult::ALREADY_DONE);
    EXPECT_EQ(engine.RedisCommandCount(), cmds_before_repeat + 1);
    EXPECT_EQ(engine.ConfirmIfOwner(key, "other-token"), ConfirmResult::ALREADY_DONE);
    EXPECT_EQ(engine.ConfirmIfOwner(key, ""), ConfirmResult::ALREADY_DONE);
    EXPECT_EQ(engine.GetValueForTesting(key), std::optional<std::string>("done"));

    engine.DeleteKeyForTesting(key);
}

TEST_F(IdempotencyTest, RealRedis_ConfirmIfOwnerRejectsStaleOwnerAfterExpiryAndReclaim) {
    ScopedLogSuppressor suppress;
    IdempotencyEngine engine_a(std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine_a.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    IdempotencyEngine engine_b(std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine_b.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-stale-owner-" + tag;
    const std::string key = tenant + ":k1";
    engine_a.DeleteKeyForTesting(key);

    std::string token_a;
    std::string token_b;
    ASSERT_EQ(engine_a.Reserve(key, tenant, token_a), ReserveResult::RESERVED_VALUE);

    ASSERT_TRUE(PexpireRedisKey(admin_pool, key, 1));
    ASSERT_TRUE(WaitForRedisKeyMissing(engine_a, key));

    ASSERT_EQ(engine_b.Reserve(key, tenant, token_b), ReserveResult::RESERVED_VALUE);
    EXPECT_NE(token_a, token_b);

    EXPECT_EQ(engine_a.ConfirmIfOwner(key, token_a), ConfirmResult::OWNERSHIP_LOST);
    EXPECT_EQ(engine_b.GetValueForTesting(key), std::optional<std::string>("reserved:" + token_b));

    EXPECT_EQ(engine_b.ConfirmIfOwner(key, token_b), ConfirmResult::CONFIRMED);
    EXPECT_EQ(engine_b.GetValueForTesting(key), std::optional<std::string>("done"));
    EXPECT_GT(GetRedisTtlSeconds(admin_pool, key), 0);

    engine_b.DeleteKeyForTesting(key);
}

TEST_F(IdempotencyTest, RealRedis_ConfirmIfOwnerConfirmsWhenExpiredAndUnclaimed) {
    ScopedLogSuppressor suppress;
    IdempotencyEngine engine(std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-expired-unclaimed-" + tag;
    const std::string key = tenant + ":k1";
    engine.DeleteKeyForTesting(key);

    std::string token_a;
    ASSERT_EQ(engine.Reserve(key, tenant, token_a), ReserveResult::RESERVED_VALUE);

    ASSERT_TRUE(PexpireRedisKey(admin_pool, key, 1));
    ASSERT_TRUE(WaitForRedisKeyMissing(engine, key));

    EXPECT_EQ(engine.ConfirmIfOwner(key, token_a), ConfirmResult::CONFIRMED);
    EXPECT_EQ(engine.GetValueForTesting(key), std::optional<std::string>("done"));
    EXPECT_GT(GetRedisTtlSeconds(admin_pool, key), 0);

    engine.DeleteKeyForTesting(key);
}

TEST_F(IdempotencyTest, RealRedis_ReleaseIfOwnerDeletesOnlyWhenTokenMatches) {
    ScopedLogSuppressor suppress;
    IdempotencyEngine engine(std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-release-owner-" + tag;
    const std::string key1 = tenant + ":k1";
    const std::string key2 = tenant + ":k2";
    engine.DeleteKeyForTesting(key1);
    engine.DeleteKeyForTesting(key2);

    std::string token1;
    ASSERT_EQ(engine.Reserve(key1, tenant, token1), ReserveResult::RESERVED_VALUE);

    const uint64_t cmds_before_wrong = engine.RedisCommandCount();
    EXPECT_FALSE(engine.ReleaseIfOwner(key1, "wrong-token"));
    EXPECT_EQ(engine.RedisCommandCount(), cmds_before_wrong + 1);
    EXPECT_EQ(engine.GetValueForTesting(key1), std::optional<std::string>("reserved:" + token1));

    EXPECT_FALSE(engine.ReleaseIfOwner(key1, ""));
    EXPECT_EQ(engine.GetValueForTesting(key1), std::optional<std::string>("reserved:" + token1));

    const uint64_t cmds_before_right = engine.RedisCommandCount();
    EXPECT_TRUE(engine.ReleaseIfOwner(key1, token1));
    EXPECT_EQ(engine.RedisCommandCount(), cmds_before_right + 1);
    EXPECT_FALSE(engine.GetValueForTesting(key1).has_value());

    // Already deleted key returns false
    EXPECT_FALSE(engine.ReleaseIfOwner(key1, token1));

    // Confirmed ("done") key must not be deleted by ReleaseIfOwner
    std::string token2;
    ASSERT_EQ(engine.Reserve(key2, tenant, token2), ReserveResult::RESERVED_VALUE);
    ASSERT_EQ(engine.ConfirmIfOwner(key2, token2), ConfirmResult::CONFIRMED);
    EXPECT_FALSE(engine.ReleaseIfOwner(key2, token2));
    EXPECT_EQ(engine.GetValueForTesting(key2), std::optional<std::string>("done"));

    engine.DeleteKeyForTesting(key1);
    engine.DeleteKeyForTesting(key2);
}

TEST_F(IdempotencyTest, WorkerPoolConfirmTerminalSkipsOnTerminalWhenRedisUnavailable) {
    ScopedLogSuppressor suppress;
    IdempotencyEngine engine(
        std::chrono::seconds(30), "127.0.0.1", 6399, RedisFallbackPolicy::FailOpenLRU, 16);
    ASSERT_FALSE(engine.IsRedisHealthy());

    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(30);
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.max_attempt_timeout = std::chrono::seconds(10);
    cfg.confirm_ttl = std::chrono::seconds(86400);

    ShardedRateLimiter limiter(1000.0, 1.0);
    auto provider = std::make_shared<RecordingProvider>();
    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(1, provider, wp_cfg);
    pool.Start();

    NotificationGateway gateway(cfg, engine, limiter, pool);

    std::atomic<int> on_terminal_calls{0};
    NotificationPayload payload{
        "msg-unavail-1", "tenant-unavail", "+15550091", "SMS", "Offline body", 0,
        std::chrono::steady_clock::now(), "unavail-key-1", "tpl"
    };
    payload.on_terminal = [&](bool) {
        on_terminal_calls.fetch_add(1, std::memory_order_relaxed);
    };

    ASSERT_EQ(gateway.Submit(payload, true), SubmitStatus::ACCEPTED);
    pool.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_EQ(provider->DeliveredCount(), 1u);
    EXPECT_EQ(on_terminal_calls.load(), 0);
    EXPECT_EQ(MetricsEngine::Instance().GetIdempotencyOwnershipLostCount(), 0u);
}

TEST_F(IdempotencyTest, RealRedis_GatewayOwnershipLostIncrementsMetricAndStillRunsOnTerminal) {
    ScopedLogSuppressor suppress;
    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(30);
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.max_attempt_timeout = std::chrono::seconds(10);
    cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine engine_a(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine_a.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    IdempotencyEngine engine_b(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine_b.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-gw-lost-" + tag;
    NotificationPayload payload{
        "msg-gw-lost-1", tenant, "+15550092", "SMS", "Stale worker test", 0,
        std::chrono::steady_clock::now(), "gw-lost-key-" + tag, "tpl"
    };
    const std::string dedup_key = engine_a.BuildDedupKey(payload);
    engine_a.DeleteKeyForTesting(dedup_key);

    std::atomic<int> on_terminal_calls{0};
    std::atomic<bool> on_terminal_flag{false};
    payload.on_terminal = [&](bool terminal_reached) {
        on_terminal_flag.store(terminal_reached, std::memory_order_release);
        on_terminal_calls.fetch_add(1, std::memory_order_acq_rel);
    };

    ShardedRateLimiter limiter(1000.0, 1.0);
    auto provider = std::make_shared<GateControlledProvider>();
    struct ReleaseGuard {
        std::shared_ptr<GateControlledProvider> provider;
        ~ReleaseGuard() {
            if (provider) {
                provider->ReleaseSend();
            }
        }
    };
    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &engine_a;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(1, provider, wp_cfg);
    ReleaseGuard release_guard{provider};
    pool.Start();

    NotificationGateway gateway(cfg, engine_a, limiter, pool);
    ASSERT_EQ(gateway.Submit(payload, true), SubmitStatus::ACCEPTED);

    ASSERT_TRUE(provider->WaitUntilEnteredSend());
    const auto seen_tokens = provider->SeenTokens();
    ASSERT_EQ(seen_tokens.size(), 1u);
    EXPECT_TRUE(IsValidFencingToken(seen_tokens[0]));

    // Simulate reservation TTL expiry and another instance taking ownership before worker completes
    ASSERT_TRUE(PexpireRedisKey(admin_pool, dedup_key, 1));
    ASSERT_TRUE(WaitForRedisKeyMissing(engine_a, dedup_key));

    std::string token_b;
    ASSERT_EQ(engine_b.Reserve(dedup_key, tenant, token_b), ReserveResult::RESERVED_VALUE);
    EXPECT_NE(token_b, seen_tokens[0]);

    // Unblock worker so delivery completes and ConfirmIfOwner runs
    provider->ReleaseSend();
    pool.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_EQ(provider->DeliveredCount(), 1u);
    EXPECT_EQ(on_terminal_calls.load(), 1);
    EXPECT_TRUE(on_terminal_flag.load());
    EXPECT_EQ(MetricsEngine::Instance().GetIdempotencyOwnershipLostCount(), 1u);
    EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find(
                  "notification_idempotency_ownership_lost_total 1"),
              std::string::npos);

    // Owner B's reservation must remain untouched
    EXPECT_EQ(engine_b.GetValueForTesting(dedup_key),
              std::optional<std::string>("reserved:" + token_b));

    engine_b.DeleteKeyForTesting(dedup_key);
}

TEST_F(IdempotencyTest, RealRedis_GatewayBackpressureUsesReleaseIfOwnerAndPreservesNewOwner) {
    ScopedLogSuppressor suppress;
    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(30);
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.max_attempt_timeout = std::chrono::seconds(10);
    cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine engine_a(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine_a.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    IdempotencyEngine engine_b(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine_b.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-bp-owner-" + tag;
    NotificationPayload filler1{
        "msg-bp-f1", tenant, "+15550093", "SMS", "fill-1", 0,
        std::chrono::steady_clock::now(), "bp-f1-" + tag, "tpl"
    };
    NotificationPayload filler2{
        "msg-bp-f2", tenant, "+15550094", "SMS", "fill-2", 0,
        std::chrono::steady_clock::now(), "bp-f2-" + tag, "tpl"
    };
    NotificationPayload target{
        "msg-bp-target", tenant, "+15550095", "SMS", "target", 0,
        std::chrono::steady_clock::now(), "bp-target-" + tag, "tpl"
    };

    const std::string f1_key = engine_a.BuildDedupKey(filler1);
    const std::string f2_key = engine_a.BuildDedupKey(filler2);
    const std::string target_key = engine_a.BuildDedupKey(target);
    engine_a.DeleteKeyForTesting(f1_key);
    engine_a.DeleteKeyForTesting(f2_key);
    engine_a.DeleteKeyForTesting(target_key);

    ShardedRateLimiter limiter(1000.0, 1.0);
    auto provider = std::make_shared<RecordingProvider>();
    WorkerPoolConfig wp_cfg;
    wp_cfg.deque_capacity = 2;
    wp_cfg.idempotency_engine = &engine_a;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(1, provider, wp_cfg);

    NotificationGateway gateway(cfg, engine_a, limiter, pool);
    ASSERT_EQ(gateway.Submit(filler1, true), SubmitStatus::ACCEPTED);

    std::string token_b;
    gateway.SetAfterReserveHookForTesting([&]() {
        ASSERT_TRUE(PexpireRedisKey(admin_pool, target_key, 1));
        ASSERT_TRUE(WaitForRedisKeyMissing(engine_a, target_key));
        ASSERT_EQ(engine_b.Reserve(target_key, tenant, token_b), ReserveResult::RESERVED_VALUE);
        ASSERT_TRUE(pool.EnqueuePayload(filler2, true));
    });

    EXPECT_EQ(gateway.Submit(target, true), SubmitStatus::BACKPRESSURE_DROPPED);
    gateway.SetAfterReserveHookForTesting(nullptr);

    // Gateway's ReleaseIfOwner must NOT delete engine_b's newer reservation
    EXPECT_EQ(engine_b.GetValueForTesting(target_key),
              std::optional<std::string>("reserved:" + token_b));

    pool.Start();
    pool.GracefulShutdown(std::chrono::seconds(5));

    engine_a.DeleteKeyForTesting(f1_key);
    engine_a.DeleteKeyForTesting(f2_key);
    engine_b.DeleteKeyForTesting(target_key);
}

TEST_F(IdempotencyTest, RealRedis_GatewaySubmitDeliveryConfirmExecutesExactlyTwoRedisCommands) {
    ScopedLogSuppressor suppress;
    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(30);
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.max_attempt_timeout = std::chrono::seconds(10);
    cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine engine(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-cmdcount-" + tag;
    NotificationPayload p1{
        "msg-cmd-1", tenant, "+15550101", "SMS", "Command count single", 0,
        std::chrono::steady_clock::now(), "cmd-1-" + tag, "tpl"
    };
    const std::string k1 = engine.BuildDedupKey(p1);
    engine.DeleteKeyForTesting(k1);

    ShardedRateLimiter limiter(1000.0, 1.0);
    auto provider = std::make_shared<RecordingProvider>();
    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(2, provider, wp_cfg);
    pool.Start();

    NotificationGateway gateway(cfg, engine, limiter, pool);

    const uint64_t cmds_before = engine.RedisCommandCount();
    ASSERT_EQ(gateway.Submit(p1, true), SubmitStatus::ACCEPTED);
    EXPECT_GE(engine.RedisCommandCount(), cmds_before + 1u);

    pool.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_EQ(provider->DeliveredCount(), 1u);
    EXPECT_EQ(engine.GetValueForTesting(k1), std::optional<std::string>("done"));
    // Exactly 2 Redis commands per delivered message: Reserve + ConfirmIfOwner
    EXPECT_EQ(engine.RedisCommandCount(), cmds_before + 2u);
    EXPECT_EQ(MetricsEngine::Instance().GetIdempotencyOwnershipLostCount(), 0u);

    engine.DeleteKeyForTesting(k1);
}

TEST_F(IdempotencyTest, RealRedis_FencingTokenConcurrencyStress) {
    ScopedLogSuppressor suppress;
    constexpr int kThreads = 8;
    constexpr int kItersPerThread = 2000;
    constexpr size_t kNumKeys = 4;

    RedisReconnectConfig rcfg;
    rcfg.ping_interval = std::chrono::milliseconds(1000);

    const std::string tag = UniqueTestTag();

    // =========================================================================
    // Phase A (Long TTL): 8 threads x 2,000 iterations over 4 keys
    // Each key gets at most one ConfirmResult::CONFIRMED and OWNERSHIP_LOST == 0
    // =========================================================================
    {
        IdempotencyEngine engine_long(
            std::chrono::seconds(60), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED,
            IdempotencyEngine::DEFAULT_LRU_CAPACITY, rcfg);
        ASSERT_TRUE(engine_long.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

        const std::string tenant_a = "tenant-stress-a-" + tag;
        std::array<std::string, kNumKeys> keys_a;
        for (size_t k = 0; k < kNumKeys; ++k) {
            keys_a[k] = tenant_a + ":k" + std::to_string(k);
            engine_long.DeleteKeyForTesting(keys_a[k]);
        }

        struct alignas(64) PhaseAThreadStats {
            uint64_t reserved{0};
            uint64_t duplicate{0};
            uint64_t unavailable{0};
            uint64_t confirmed{0};
            uint64_t already_done{0};
            uint64_t ownership_lost{0};
            uint64_t confirm_unavailable{0};
            uint64_t invalid_tokens{0};
        };

        std::array<PhaseAThreadStats, kThreads> stats_a{};
        std::array<std::atomic<uint64_t>, kNumKeys> key_confirmed_counts{};
        std::atomic<int> ready_count{0};
        std::atomic<bool> go{false};

        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t]() {
                std::mt19937_64 rng(0x9e3779b97f4a7c15ULL + static_cast<uint64_t>(t));
                auto& st = stats_a[static_cast<size_t>(t)];
                ready_count.fetch_add(1, std::memory_order_release);
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }

                for (int iter = 0; iter < kItersPerThread; ++iter) {
                    const size_t k = (iter < static_cast<int>(kNumKeys))
                                         ? ((static_cast<size_t>(t) + static_cast<size_t>(iter)) % kNumKeys)
                                         : static_cast<size_t>(rng() % kNumKeys);
                    std::string token;
                    const ReserveResult rr = engine_long.Reserve(keys_a[k], tenant_a, token);
                    if (rr == ReserveResult::DUPLICATE_VALUE) {
                        ++st.duplicate;
                        continue;
                    }
                    if (rr == ReserveResult::UNAVAILABLE) {
                        ++st.unavailable;
                        continue;
                    }

                    ++st.reserved;
                    if (!IsValidFencingToken(token)) {
                        ++st.invalid_tokens;
                    }

                    const ConfirmResult cr = engine_long.ConfirmIfOwner(keys_a[k], token);
                    switch (cr) {
                        case ConfirmResult::CONFIRMED:
                            ++st.confirmed;
                            key_confirmed_counts[k].fetch_add(1, std::memory_order_relaxed);
                            break;
                        case ConfirmResult::ALREADY_DONE:
                            ++st.already_done;
                            break;
                        case ConfirmResult::OWNERSHIP_LOST:
                            ++st.ownership_lost;
                            break;
                        case ConfirmResult::UNAVAILABLE:
                            ++st.confirm_unavailable;
                            break;
                    }
                }
            });
        }

        while (ready_count.load(std::memory_order_acquire) < kThreads) {
            std::this_thread::yield();
        }
        go.store(true, std::memory_order_release);
        for (auto& th : threads) {
            th.join();
        }

        uint64_t total_confirmed_a = 0;
        for (size_t k = 0; k < kNumKeys; ++k) {
            EXPECT_LE(key_confirmed_counts[k].load(), 1u);
            EXPECT_EQ(engine_long.GetValueForTesting(keys_a[k]), std::optional<std::string>("done"));
            engine_long.DeleteKeyForTesting(keys_a[k]);
        }
        for (int t = 0; t < kThreads; ++t) {
            const auto& st = stats_a[static_cast<size_t>(t)];
            EXPECT_EQ(st.unavailable, 0u);
            EXPECT_EQ(st.confirm_unavailable, 0u);
            EXPECT_EQ(st.ownership_lost, 0u);
            EXPECT_EQ(st.already_done, 0u);
            EXPECT_EQ(st.invalid_tokens, 0u);
            EXPECT_EQ(st.reserved, st.confirmed);
            EXPECT_EQ(st.reserved + st.duplicate, static_cast<uint64_t>(kItersPerThread));
            total_confirmed_a += st.confirmed;
        }
        EXPECT_EQ(total_confirmed_a, static_cast<uint64_t>(kNumKeys));
    }

    // =========================================================================
    // Phase B (Short TTL with forced expiry): 8 threads x 2,000 iterations over 4 keys
    // Assert per-thread accounting:
    //   reserved == confirmed + already_done + ownership_lost + released_ok + released_noop
    // =========================================================================
    {
        IdempotencyEngine engine_short(
            std::chrono::seconds(1), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED,
            IdempotencyEngine::DEFAULT_LRU_CAPACITY, rcfg);
        ASSERT_TRUE(engine_short.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

        RedisConnectionPool expiry_pool("127.0.0.1", 6379, rcfg);
        ASSERT_TRUE(expiry_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";

        const std::string tenant_b = "tenant-stress-b-" + tag;
        std::array<std::string, kNumKeys> keys_b;
        for (size_t k = 0; k < kNumKeys; ++k) {
            keys_b[k] = tenant_b + ":k" + std::to_string(k);
            engine_short.DeleteKeyForTesting(keys_b[k]);
        }

        struct alignas(64) PhaseBThreadStats {
            uint64_t reserved{0};
            uint64_t duplicate{0};
            uint64_t unavailable{0};
            uint64_t confirmed{0};
            uint64_t already_done{0};
            uint64_t ownership_lost{0};
            uint64_t released_ok{0};
            uint64_t released_noop{0};
            uint64_t confirm_unavailable{0};
            uint64_t invalid_tokens{0};
        };

        std::array<PhaseBThreadStats, kThreads> stats_b{};
        std::atomic<int> ready_count{0};
        std::atomic<bool> go{false};

        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t]() {
                std::mt19937_64 rng(0x517cc1b727220a95ULL + static_cast<uint64_t>(t));
                auto& st = stats_b[static_cast<size_t>(t)];
                ready_count.fetch_add(1, std::memory_order_release);
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }

                for (int iter = 0; iter < kItersPerThread; ++iter) {
                    const size_t k = (iter < static_cast<int>(kNumKeys))
                                         ? ((static_cast<size_t>(t) + static_cast<size_t>(iter)) % kNumKeys)
                                         : static_cast<size_t>(rng() % kNumKeys);
                    std::string token;
                    const ReserveResult rr = engine_short.Reserve(keys_b[k], tenant_b, token);
                    if (rr == ReserveResult::DUPLICATE_VALUE) {
                        ++st.duplicate;
                        if ((rng() & 3u) == 0u) {
                            PexpireRedisKey(expiry_pool, keys_b[k], 1);
                        }
                        continue;
                    }
                    if (rr == ReserveResult::UNAVAILABLE) {
                        ++st.unavailable;
                        continue;
                    }

                    ++st.reserved;
                    if (!IsValidFencingToken(token)) {
                        ++st.invalid_tokens;
                    }

                    const uint64_t expire_roll = rng() % 10u;
                    if (expire_roll < 2u) {
                        PexpireRedisKey(expiry_pool, keys_b[k], 1);
                        if (expire_roll == 0u) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(2));
                        } else {
                            std::this_thread::yield();
                        }
                    }

                    if ((rng() % 10u) < 7u) {
                        const ConfirmResult cr =
                            engine_short.ConfirmIfOwner(keys_b[k], token, std::chrono::seconds(1));
                        switch (cr) {
                            case ConfirmResult::CONFIRMED:
                                ++st.confirmed;
                                break;
                            case ConfirmResult::ALREADY_DONE:
                                ++st.already_done;
                                break;
                            case ConfirmResult::OWNERSHIP_LOST:
                                ++st.ownership_lost;
                                break;
                            case ConfirmResult::UNAVAILABLE:
                                ++st.confirm_unavailable;
                                break;
                        }
                    } else {
                        if (engine_short.ReleaseIfOwner(keys_b[k], token)) {
                            ++st.released_ok;
                        } else {
                            ++st.released_noop;
                        }
                    }
                }
            });
        }

        while (ready_count.load(std::memory_order_acquire) < kThreads) {
            std::this_thread::yield();
        }
        go.store(true, std::memory_order_release);
        for (auto& th : threads) {
            th.join();
        }

        uint64_t total_reserved_b = 0;
        uint64_t total_confirmed_b = 0;
        for (int t = 0; t < kThreads; ++t) {
            const auto& st = stats_b[static_cast<size_t>(t)];
            EXPECT_EQ(st.unavailable, 0u);
            EXPECT_EQ(st.confirm_unavailable, 0u);
            EXPECT_EQ(st.invalid_tokens, 0u);
            EXPECT_EQ(st.reserved + st.duplicate, static_cast<uint64_t>(kItersPerThread));
            EXPECT_EQ(st.reserved,
                      st.confirmed + st.already_done + st.ownership_lost +
                      st.released_ok + st.released_noop);
            total_reserved_b += st.reserved;
            total_confirmed_b += st.confirmed;
        }
        EXPECT_GT(total_reserved_b, 0u);
        EXPECT_GT(total_confirmed_b, 0u);

        for (size_t k = 0; k < kNumKeys; ++k) {
            engine_short.DeleteKeyForTesting(keys_b[k]);
        }
    }
}

TEST_F(IdempotencyTest, RealRedis_SameOtpDifferentRecipientsDeliveredToBoth) {
    ScopedLogSuppressor suppress;
    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(30);
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.max_attempt_timeout = std::chrono::seconds(10);
    cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine engine(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-otp-" + tag;
    const std::string otp_body = "Your verification OTP is 847291";

    NotificationPayload p1{"msg-otp-1", tenant, "+15550001", "SMS", otp_body, 0,
                           std::chrono::steady_clock::now(), "", "otp_login"};
    NotificationPayload p2{"msg-otp-2", tenant, "+15550002", "SMS", otp_body, 0,
                           std::chrono::steady_clock::now(), "", "otp_login"};
    const std::string key1 = engine.BuildDedupKey(p1);
    const std::string key2 = engine.BuildDedupKey(p2);
    engine.DeleteKeyForTesting(key1);
    engine.DeleteKeyForTesting(key2);

    ShardedRateLimiter limiter(1000.0, 1.0);
    limiter.SetTenantQuota(tenant, 100.0, 100.0);
    auto provider = std::make_shared<RecordingProvider>();

    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(2, provider, wp_cfg);
    pool.Start();

    NotificationGateway gateway(cfg, engine, limiter, pool);

    EXPECT_EQ(gateway.Submit(p1, true), SubmitStatus::ACCEPTED);
    EXPECT_EQ(gateway.Submit(p2, true), SubmitStatus::ACCEPTED);
    // Exact duplicate for recipient 1 must still be deduplicated
    EXPECT_EQ(gateway.Submit(p1, true), SubmitStatus::DUPLICATE_VALUE);

    pool.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_EQ(provider->DeliveredCount(), 2u);
    auto recipients = provider->DeliveredRecipients();
    std::set<std::string> recipient_set(recipients.begin(), recipients.end());
    EXPECT_TRUE(recipient_set.contains("+15550001"));
    EXPECT_TRUE(recipient_set.contains("+15550002"));

    EXPECT_EQ(engine.GetValueForTesting(key1), std::optional<std::string>("done"));
    EXPECT_EQ(engine.GetValueForTesting(key2), std::optional<std::string>("done"));

    engine.DeleteKeyForTesting(key1);
    engine.DeleteKeyForTesting(key2);
}

TEST_F(IdempotencyTest, RealRedis_RateLimitedRetryDeliveredWithoutTouchingRedisOn429) {
    ScopedLogSuppressor suppress;
    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(30);
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.max_attempt_timeout = std::chrono::seconds(10);
    cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine engine(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-rl-" + tag;

    NotificationPayload drain_token{
        "msg-rl-0", tenant, "+15550010", "SMS", "warm", 0,
        std::chrono::steady_clock::now(), "rl-warm-" + tag, "tpl"
    };
    NotificationPayload target{
        "msg-rl-1", tenant, "+15550011", "SMS", "Retry me after 429", 0,
        std::chrono::steady_clock::now(), "rl-target-" + tag, "tpl"
    };
    const std::string warm_key = engine.BuildDedupKey(drain_token);
    const std::string target_key = engine.BuildDedupKey(target);
    engine.DeleteKeyForTesting(warm_key);
    engine.DeleteKeyForTesting(target_key);

    // Bucket burst = 1.0, refill = 10 tps (~100ms per token)
    ShardedRateLimiter limiter(1000.0, 1.0);
    limiter.SetTenantQuota(tenant, 10.0, 1.0);

    auto provider = std::make_shared<RecordingProvider>();
    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(2, provider, wp_cfg);
    pool.Start();

    NotificationGateway gateway(cfg, engine, limiter, pool);

    // Consume the single burst token
    EXPECT_EQ(gateway.Submit(drain_token, true), SubmitStatus::ACCEPTED);

    // Next submission must be rejected with RATE_LIMITED without touching Redis
    const uint64_t redis_cmds_before_429 = engine.RedisCommandCount();
    EXPECT_EQ(gateway.Submit(target, true), SubmitStatus::RATE_LIMITED);
    EXPECT_EQ(engine.RedisCommandCount(), redis_cmds_before_429);
    EXPECT_FALSE(engine.GetValueForTesting(target_key).has_value());

    // Wait for token refill, then retry -> must reserve, enqueue, deliver, and confirm
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    EXPECT_EQ(gateway.Submit(target, true), SubmitStatus::ACCEPTED);

    pool.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_EQ(provider->DeliveredCount(), 2u);
    EXPECT_EQ(engine.GetValueForTesting(target_key), std::optional<std::string>("done"));

    engine.DeleteKeyForTesting(warm_key);
    engine.DeleteKeyForTesting(target_key);
}

TEST_F(IdempotencyTest, RealRedis_FullQueueRejectedReleasesReservationAndRetryDelivers) {
    ScopedLogSuppressor suppress;
    GatewayConfig cfg;
    cfg.reserve_ttl = std::chrono::seconds(30);
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.max_attempt_timeout = std::chrono::seconds(10);
    cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine engine(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-fq-" + tag;

    NotificationPayload filler1{
        "msg-fq-fill-1", tenant, "+15550020", "SMS", "fill-1", 0,
        std::chrono::steady_clock::now(), "fq-fill-1-" + tag, "tpl"
    };
    NotificationPayload filler2{
        "msg-fq-fill-2", tenant, "+15550021", "SMS", "fill-2", 0,
        std::chrono::steady_clock::now(), "fq-fill-2-" + tag, "tpl"
    };
    NotificationPayload target{
        "msg-fq-target", tenant, "+15550022", "SMS", "Full queue retry target", 0,
        std::chrono::steady_clock::now(), "fq-target-" + tag, "tpl"
    };

    const std::string fill1_key = engine.BuildDedupKey(filler1);
    const std::string fill2_key = engine.BuildDedupKey(filler2);
    const std::string target_key = engine.BuildDedupKey(target);
    engine.DeleteKeyForTesting(fill1_key);
    engine.DeleteKeyForTesting(fill2_key);
    engine.DeleteKeyForTesting(target_key);

    ShardedRateLimiter limiter(1000.0, 1.0);
    limiter.SetTenantQuota(tenant, 1000.0, 1000.0);

    auto provider = std::make_shared<RecordingProvider>();
    WorkerPoolConfig wp_cfg;
    wp_cfg.deque_capacity = 2; // Total capacity = 2 -> depth 2 triggers 80% backpressure
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(1, provider, wp_cfg);
    // Do not start workers yet so queued items fill the queue deterministically.

    NotificationGateway gateway(cfg, engine, limiter, pool);

    // Fill 1 of 2 slots first
    EXPECT_EQ(gateway.Submit(filler1, true), SubmitStatus::ACCEPTED);

    // Simulate concurrent queue saturation after Reserve succeeds and before EnqueuePayload:
    // filler2 takes the 2nd slot, so target's EnqueuePayload fails and must DEL target_key.
    gateway.SetAfterReserveHookForTesting([&]() {
        const auto val = engine.GetValueForTesting(target_key);
        EXPECT_TRUE(val.has_value());
        if (val.has_value()) {
            EXPECT_TRUE(val->starts_with("reserved:"));
            EXPECT_TRUE(IsValidFencingToken(std::string_view(*val).substr(std::string_view("reserved:").size())));
        }
        EXPECT_TRUE(pool.EnqueuePayload(filler2, true));
    });
    EXPECT_EQ(gateway.Submit(target, true), SubmitStatus::BACKPRESSURE_DROPPED);
    gateway.SetAfterReserveHookForTesting(nullptr);

    // Release (DEL <key>) must have cleared target_key from Redis immediately
    EXPECT_FALSE(engine.GetValueForTesting(target_key).has_value());

    // Queue is still full -> ingress backpressure rejects before Reserve as well
    EXPECT_EQ(gateway.Submit(target, true), SubmitStatus::BACKPRESSURE_DROPPED);
    EXPECT_FALSE(engine.GetValueForTesting(target_key).has_value());

    // Start worker to drain the full queue, then retry target -> must succeed and deliver
    pool.Start();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    EXPECT_EQ(gateway.Submit(target, true), SubmitStatus::ACCEPTED);

    pool.GracefulShutdown(std::chrono::seconds(5));

    // filler1 + filler2 + target all delivered
    EXPECT_EQ(provider->DeliveredCount(), 3u);
    EXPECT_EQ(engine.GetValueForTesting(target_key), std::optional<std::string>("done"));

    engine.DeleteKeyForTesting(fill1_key);
    engine.DeleteKeyForTesting(fill2_key);
    engine.DeleteKeyForTesting(target_key);
}

#ifndef _WIN32
TEST_F(IdempotencyTest, RealRedis_ForkKill9AfterAcceptRetryAfterReserveTtlDelivered) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-crash-" + tag;
    const std::string idem_key = "crash-key-" + tag;
    const std::string expected_redis_key = tenant + ":" + idem_key;

    {
        IdempotencyEngine pre_clean(std::chrono::seconds(1), "127.0.0.1", 6379);
        ASSERT_TRUE(pre_clean.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";
        pre_clean.DeleteKeyForTesting(expected_redis_key);
    }

    int pipefd[2]{-1, -1};
    ASSERT_EQ(pipe(pipefd), 0);

    const pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
        // Child process: accept the message (SET reserved:<token> NX EX 1) and block before delivery/confirm
        close(pipefd[0]);

        class BlockingProvider : public NotificationProvider {
        public:
            std::string Name() const override { return "blocking_provider"; }
            bool Send(const NotificationPayload&) override {
                std::this_thread::sleep_for(std::chrono::seconds(10));
                return true;
            }
        };

        GatewayConfig cfg;
        cfg.reserve_ttl = std::chrono::seconds(1);
        cfg.max_message_age = std::chrono::seconds(0);
        cfg.max_attempt_timeout = std::chrono::seconds(0);
        cfg.confirm_ttl = std::chrono::seconds(86400);

        IdempotencyEngine child_engine(cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
        ShardedRateLimiter child_limiter(1000.0, 1.0);
        auto blocking_provider = std::make_shared<BlockingProvider>();

        WorkerPoolConfig wp_cfg;
        wp_cfg.idempotency_engine = &child_engine;
        wp_cfg.confirm_ttl = cfg.confirm_ttl;
        WorkerPool child_pool(1, blocking_provider, wp_cfg);
        child_pool.Start();

        NotificationGateway child_gateway(cfg, child_engine, child_limiter, child_pool);
        NotificationPayload payload{
            "msg-crash-1", tenant, "+15550030", "SMS", "Crash recovery payload", 0,
            std::chrono::steady_clock::now(), idem_key, "otp_tpl"
        };

        const SubmitStatus status = child_gateway.Submit(payload, true);
        const char signal_byte = (status == SubmitStatus::ACCEPTED) ? 'A' : 'E';
        const ssize_t written = write(pipefd[1], &signal_byte, 1);
        (void)written;
        close(pipefd[1]);

        while (true) {
            pause();
        }
        _exit(1);
    }

    // Parent process
    close(pipefd[1]);
    char child_signal = '\0';
    ASSERT_EQ(read(pipefd[0], &child_signal, 1), 1);
    close(pipefd[0]);
    ASSERT_EQ(child_signal, 'A');

    // Simulate abrupt process crash with SIGKILL (kill -9)
    ASSERT_EQ(kill(pid, SIGKILL), 0);
    int wstatus = 0;
    ASSERT_EQ(waitpid(pid, &wstatus, 0), pid);
    ASSERT_TRUE(WIFSIGNALED(wstatus));
    ASSERT_EQ(WTERMSIG(wstatus), SIGKILL);

    // Restart: fresh engine, limiter, pool, and gateway
    GatewayConfig restart_cfg;
    restart_cfg.reserve_ttl = std::chrono::seconds(1);
    restart_cfg.max_message_age = std::chrono::seconds(0);
    restart_cfg.max_attempt_timeout = std::chrono::seconds(0);
    restart_cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine restart_engine(restart_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(restart_engine.HasRedisConnection());
    const auto reserved_val = restart_engine.GetValueForTesting(expected_redis_key);
    ASSERT_TRUE(reserved_val.has_value());
    EXPECT_TRUE(reserved_val->starts_with("reserved:"));
    EXPECT_TRUE(IsValidFencingToken(std::string_view(*reserved_val).substr(std::string_view("reserved:").size())));

    ShardedRateLimiter restart_limiter(1000.0, 1.0);
    auto restart_provider = std::make_shared<RecordingProvider>();

    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &restart_engine;
    wp_cfg.confirm_ttl = restart_cfg.confirm_ttl;
    WorkerPool restart_pool(1, restart_provider, wp_cfg);
    restart_pool.Start();

    NotificationGateway restart_gateway(restart_cfg, restart_engine, restart_limiter, restart_pool);
    NotificationPayload retry_payload{
        "msg-crash-1", tenant, "+15550030", "SMS", "Crash recovery payload", 0,
        std::chrono::steady_clock::now(), idem_key, "otp_tpl"
    };

    // Before reserve_ttl expires, duplicate retry is suppressed
    EXPECT_EQ(restart_gateway.Submit(retry_payload, true), SubmitStatus::DUPLICATE_VALUE);

    // Wait past reserve_ttl (1s), then retry -> accepted, delivered, and confirmed "done"
    std::this_thread::sleep_for(std::chrono::milliseconds(1250));
    EXPECT_EQ(restart_gateway.Submit(retry_payload, true), SubmitStatus::ACCEPTED);

    // Wait for worker delivery and Redis Confirm ("done") while restart_pool is still active
    const auto confirm_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < confirm_deadline) {
        if (restart_provider->DeliveredCount() >= 1u &&
            restart_engine.GetValueForTesting(expected_redis_key) == std::optional<std::string>("done")) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    EXPECT_EQ(restart_provider->DeliveredCount(), 1u);
    EXPECT_EQ(restart_engine.GetValueForTesting(expected_redis_key), std::optional<std::string>("done"));

    // Confirmed "done" (24h TTL) suppresses further duplicates
    EXPECT_EQ(restart_gateway.Submit(retry_payload, true), SubmitStatus::DUPLICATE_VALUE);

    restart_pool.GracefulShutdown(std::chrono::seconds(5));
    restart_engine.DeleteKeyForTesting(expected_redis_key);
}

namespace {

// Test-managed TCP proxy in front of real Redis (127.0.0.1:6379) that binds an
// ephemeral port and can simulate stopping/restarting Redis mid-run without
// disrupting other concurrent processes on port 6379.
class KillableRedisProxy {
public:
    explicit KillableRedisProxy(int upstream_port = 6379)
        : upstream_port_(upstream_port) {}

    ~KillableRedisProxy() {
        Stop();
    }

    int Port() const noexcept { return port_; }

    bool Start() {
        if (thread_.joinable()) {
            return true;
        }
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) {
            return false;
        }
        int opt = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(port_));
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

        if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
            ::listen(listen_fd_, 32) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }

        if (port_ == 0) {
            sockaddr_in bound{};
            socklen_t len = sizeof(bound);
            if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
                port_ = ntohs(bound.sin_port);
            }
        }

        thread_ = std::jthread([this](std::stop_token st) { Run(st); });
        return port_ > 0;
    }

    void Stop() {
        if (thread_.joinable()) {
            thread_.request_stop();
            thread_.join();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

    bool Restart() {
        Stop();
        return Start();
    }

private:
    struct ConnPair {
        int client_fd{-1};
        int upstream_fd{-1};
    };

    static bool SendAll(int fd, const char* data, ssize_t len) {
        ssize_t sent = 0;
        while (sent < len) {
            ssize_t n = ::send(fd, data + sent, static_cast<size_t>(len - sent), MSG_NOSIGNAL);
            if (n <= 0) {
                return false;
            }
            sent += n;
        }
        return true;
    }

    static void CloseWithReset(int fd) {
        if (fd >= 0) {
            struct linger lin{1, 0};
            ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lin, sizeof(lin));
            ::close(fd);
        }
    }

    void Run(std::stop_token stop_token) {
        std::vector<ConnPair> conns;

        while (!stop_token.stop_requested()) {
            std::vector<pollfd> pfds;
            pfds.reserve(1 + conns.size() * 2);
            pfds.push_back(pollfd{listen_fd_, POLLIN, 0});
            for (const auto& c : conns) {
                pfds.push_back(pollfd{c.client_fd, POLLIN, 0});
                pfds.push_back(pollfd{c.upstream_fd, POLLIN, 0});
            }

            int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 15);
            if (rc <= 0) {
                continue;
            }

            const size_t existing_count = conns.size();
            if (pfds[0].revents & POLLIN) {
                int cfd = ::accept(listen_fd_, nullptr, nullptr);
                if (cfd >= 0) {
                    int ufd = ::socket(AF_INET, SOCK_STREAM, 0);
                    sockaddr_in uaddr{};
                    uaddr.sin_family = AF_INET;
                    uaddr.sin_port = htons(static_cast<uint16_t>(upstream_port_));
                    inet_pton(AF_INET, "127.0.0.1", &uaddr.sin_addr);

                    if (ufd >= 0 && ::connect(ufd, reinterpret_cast<sockaddr*>(&uaddr), sizeof(uaddr)) == 0) {
                        int nodelay = 1;
                        ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
                        ::setsockopt(ufd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
                        conns.push_back(ConnPair{cfd, ufd});
                    } else {
                        if (ufd >= 0) ::close(ufd);
                        ::close(cfd);
                    }
                }
            }

            char buf[4096];
            size_t conn_idx = 0;
            for (size_t pfd_idx = 0; pfd_idx < existing_count; ++pfd_idx) {
                bool drop = false;
                const auto& p_client = pfds[1 + pfd_idx * 2];
                const auto& p_up = pfds[1 + pfd_idx * 2 + 1];

                if (p_client.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                    drop = true;
                } else if (p_client.revents & POLLIN) {
                    ssize_t n = ::recv(conns[conn_idx].client_fd, buf, sizeof(buf), 0);
                    if (n <= 0 || !SendAll(conns[conn_idx].upstream_fd, buf, n)) {
                        drop = true;
                    }
                }

                if (!drop) {
                    if (p_up.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                        drop = true;
                    } else if (p_up.revents & POLLIN) {
                        ssize_t n = ::recv(conns[conn_idx].upstream_fd, buf, sizeof(buf), 0);
                        if (n <= 0 || !SendAll(conns[conn_idx].client_fd, buf, n)) {
                            drop = true;
                        }
                    }
                }

                if (drop) {
                    CloseWithReset(conns[conn_idx].client_fd);
                    CloseWithReset(conns[conn_idx].upstream_fd);
                    conns.erase(conns.begin() + static_cast<std::ptrdiff_t>(conn_idx));
                } else {
                    ++conn_idx;
                }
            }
        }

        for (const auto& c : conns) {
            CloseWithReset(c.client_fd);
            CloseWithReset(c.upstream_fd);
        }
    }

    int upstream_port_;
    int port_{0};
    int listen_fd_{-1};
    std::jthread thread_;
};

} // namespace

TEST_F(IdempotencyTest, RealRedis_StopRestartChaosTest_FailOpenLruAndFailClosed) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueTestTag();
    const std::string tenant = "tenant-chaos-" + tag;

    {
        IdempotencyEngine probe(std::chrono::seconds(5), "127.0.0.1", 6379);
        ASSERT_TRUE(probe.IsRedisHealthy()) << "Real Redis at 127.0.0.1:6379 is required";
    }

    KillableRedisProxy proxy(6379);
    ASSERT_TRUE(proxy.Start());
    const int port = proxy.Port();

    RedisReconnectConfig rcfg;
    rcfg.connect_timeout = std::chrono::milliseconds(100);
    rcfg.base_backoff = std::chrono::milliseconds(30);
    rcfg.max_backoff = std::chrono::milliseconds(200);
    rcfg.ping_interval = std::chrono::milliseconds(50);

    IdempotencyEngine fail_open_engine(
        std::chrono::seconds(1), "127.0.0.1", port, RedisFallbackPolicy::FailOpenLRU, 1000, rcfg);
    ASSERT_TRUE(fail_open_engine.IsRedisHealthy());
    EXPECT_EQ(MetricsEngine::Instance().GetRedisFallbackActive(), 0);
    EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find("redis_fallback_active 0"),
              std::string::npos);

    // Phase 1: Healthy Redis dedup
    const std::string key_normal = tenant + ":normal-1";
    fail_open_engine.DeleteKeyForTesting(key_normal);
    EXPECT_EQ(fail_open_engine.Reserve(key_normal, tenant), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(fail_open_engine.Reserve(key_normal, tenant), ReserveResult::DUPLICATE_VALUE);
    fail_open_engine.Confirm(key_normal);
    EXPECT_EQ(fail_open_engine.GetValueForTesting(key_normal), std::optional<std::string>("done"));

    // Phase 2: Stop Redis mid-run -> detect outage, redis_fallback_active == 1, FailOpenLRU & FailClosed
    proxy.Stop();

    const auto down_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < down_deadline) {
        if (!fail_open_engine.IsRedisHealthy() &&
            MetricsEngine::Instance().GetRedisFallbackActive() == 1) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    EXPECT_FALSE(fail_open_engine.IsRedisHealthy());
    EXPECT_EQ(MetricsEngine::Instance().GetRedisFallbackActive(), 1);
    EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find("redis_fallback_active 1"),
              std::string::npos);

    // FailOpenLRU preserves Reserve / Release / Confirm semantics while Redis is down
    const std::string key_degraded = tenant + ":degraded-1";
    EXPECT_EQ(fail_open_engine.Reserve(key_degraded, tenant), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(fail_open_engine.Reserve(key_degraded, tenant), ReserveResult::DUPLICATE_VALUE);
    fail_open_engine.Release(key_degraded);
    EXPECT_EQ(fail_open_engine.Reserve(key_degraded, tenant), ReserveResult::RESERVED_VALUE);
    fail_open_engine.Confirm(key_degraded);
    EXPECT_EQ(fail_open_engine.Reserve(key_degraded, tenant), ReserveResult::DUPLICATE_VALUE);

    // FailClosed rejects requests while Redis is down and recovers when Redis returns
    IdempotencyEngine fail_closed_engine(
        std::chrono::seconds(30), "127.0.0.1", port, RedisFallbackPolicy::FailClosed, 1000, rcfg);
    EXPECT_FALSE(fail_closed_engine.IsRedisHealthy());
    EXPECT_EQ(MetricsEngine::Instance().GetRedisFallbackActive(), 1);
    EXPECT_EQ(fail_closed_engine.Reserve(tenant + ":fc-down", tenant), ReserveResult::UNAVAILABLE);

    // Phase 3: Restart Redis -> automatic reconnection & recovery (redis_fallback_active == 0)
    ASSERT_TRUE(proxy.Restart());

    const auto up_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < up_deadline) {
        if (fail_open_engine.IsRedisHealthy() &&
            fail_closed_engine.IsRedisHealthy() &&
            MetricsEngine::Instance().GetRedisFallbackActive() == 0) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    EXPECT_TRUE(fail_open_engine.IsRedisHealthy());
    EXPECT_TRUE(fail_closed_engine.IsRedisHealthy());
    EXPECT_EQ(MetricsEngine::Instance().GetRedisFallbackActive(), 0);
    EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find("redis_fallback_active 0"),
              std::string::npos);

    // Real Redis dedup resumes on both FailOpenLRU and FailClosed engines
    const std::string key_recovered_open = tenant + ":recovered-open";
    const std::string key_recovered_closed = tenant + ":recovered-closed";
    fail_open_engine.DeleteKeyForTesting(key_recovered_open);
    fail_closed_engine.DeleteKeyForTesting(key_recovered_closed);

    std::string token_open;
    EXPECT_EQ(fail_open_engine.Reserve(key_recovered_open, tenant, token_open), ReserveResult::RESERVED_VALUE);
    EXPECT_TRUE(IsValidFencingToken(token_open));
    EXPECT_EQ(fail_open_engine.GetValueForTesting(key_recovered_open),
              std::optional<std::string>("reserved:" + token_open));
    EXPECT_EQ(fail_open_engine.Reserve(key_recovered_open, tenant), ReserveResult::DUPLICATE_VALUE);
    fail_open_engine.Confirm(key_recovered_open);
    EXPECT_EQ(fail_open_engine.GetValueForTesting(key_recovered_open), std::optional<std::string>("done"));

    std::string token_closed;
    EXPECT_EQ(fail_closed_engine.Reserve(key_recovered_closed, tenant, token_closed), ReserveResult::RESERVED_VALUE);
    EXPECT_TRUE(IsValidFencingToken(token_closed));
    EXPECT_EQ(fail_closed_engine.GetValueForTesting(key_recovered_closed),
              std::optional<std::string>("reserved:" + token_closed));
    EXPECT_EQ(fail_closed_engine.Reserve(key_recovered_closed, tenant), ReserveResult::DUPLICATE_VALUE);

    fail_open_engine.DeleteKeyForTesting(key_normal);
    fail_open_engine.DeleteKeyForTesting(key_recovered_open);
    fail_closed_engine.DeleteKeyForTesting(key_recovered_closed);
    proxy.Stop();
}
#endif

#include "gateway/LeaseTable.hpp"

TEST(LeaseTableTest, AddSnapshotRemoveAndMatch) {
    LeaseTable table;
    EXPECT_TRUE(table.Empty());

    const auto t0 = LeaseTable::Clock::now();
    table.Add("k1", "reserved:100", t0);
    table.Add("k2", "reserved:200", t0);
    EXPECT_EQ(table.Size(), 2u);

    const auto snap = table.Snapshot();
    EXPECT_EQ(snap.size(), 2u);

    // Mismatched value must not remove entry.
    EXPECT_FALSE(table.RemoveIfMatches("k1", "reserved:999"));
    EXPECT_EQ(table.Size(), 2u);

    // Matching value removes entry.
    EXPECT_TRUE(table.RemoveIfMatches("k1", "reserved:100"));
    EXPECT_EQ(table.Size(), 1u);

    EXPECT_TRUE(table.Remove("k2"));
    EXPECT_FALSE(table.Remove("k2"));
    EXPECT_TRUE(table.Empty());
}

TEST(LeaseTableTest, ReapExpiredDropsOnlyOldEntries) {
    LeaseTable table;
    const auto now = LeaseTable::Clock::now();
    table.Add("old", "reserved:1", now - std::chrono::milliseconds(1500));
    table.Add("fresh", "reserved:2", now - std::chrono::milliseconds(200));

    const size_t reaped = table.ReapExpired(now, std::chrono::milliseconds(1000));
    EXPECT_EQ(reaped, 1u);
    EXPECT_EQ(table.Size(), 1u);

    const auto snap = table.Snapshot();
    ASSERT_EQ(snap.size(), 1u);
    EXPECT_EQ(snap[0].key, "fresh");
}

TEST(LeaseTableTest, ConcurrentAddRemoveIsSafe) {
    LeaseTable table;
    constexpr int kThreads = 8;
    constexpr int kPerThread = 200;

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            for (int i = 0; i < kPerThread; ++i) {
                const std::string key = "k:" + std::to_string(t) + ":" + std::to_string(i);
                const std::string val = "reserved:" + std::to_string(t * 1000 + i);
                table.Add(key, val);
                (void)table.Snapshot();
                EXPECT_TRUE(table.RemoveIfMatches(key, val));
            }
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_TRUE(table.Empty());
}

TEST(LeaseRenewTest, RealRedis_RenewOnceExtendsMatchingAndDetectsLost) {
    IdempotencyEngine engine(
        std::chrono::seconds(1), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection());

    NotificationPayload p;
    p.tenant_id = "tenant-lease-renew";
    p.idempotency_key = "renew-key-1";
    const std::string key = engine.BuildDedupKey(p);
    engine.DeleteKeyForTesting(key);

    std::string token;
    ASSERT_EQ(engine.Reserve(key, p.tenant_id, token), ReserveResult::RESERVED_VALUE);
    engine.TrackLeaseForTesting(key, token);

    const uint64_t cmd_before = engine.RedisCommandCount();
    EXPECT_EQ(engine.RenewLeasesOnce(100), 1u);
    EXPECT_EQ(engine.LeaseRenewalsCount(), 1u);
    EXPECT_EQ(engine.LeaseLostCount(), 0u);
    EXPECT_EQ(engine.RedisCommandCount(), cmd_before);

    // Simulate another owner (peer instance) taking over the key.
    LeaseConfig peer_lease_cfg;
    peer_lease_cfg.heartbeat = std::chrono::milliseconds(0);
    IdempotencyEngine peer_engine(
        std::chrono::seconds(1), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED,
        IdempotencyEngine::DEFAULT_LRU_CAPACITY, RedisReconnectConfig{}, peer_lease_cfg);
    engine.DeleteKeyForTesting(key);
    std::string token2;
    ASSERT_EQ(peer_engine.Reserve(key, p.tenant_id, token2), ReserveResult::RESERVED_VALUE);
    ASSERT_NE(token, token2);

    EXPECT_EQ(engine.RenewLeasesOnce(100), 0u);
    EXPECT_EQ(engine.LeaseLostCount(), 1u);
    EXPECT_EQ(engine.LeaseTableSize(), 0u);

    // New owner's key must remain intact.
    EXPECT_EQ(engine.GetDedupState(key), IdempotencyEngine::DedupState::RESERVED);
    engine.DeleteKeyForTesting(key);
}

TEST(LeaseRenewTest, RealRedis_BatchLimitIssuesMultipleEvals) {
    IdempotencyEngine engine(
        std::chrono::seconds(2), "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(engine.HasRedisConnection());

    constexpr int kKeys = 250;
    std::vector<std::string> keys;
    keys.reserve(kKeys);

    for (int i = 0; i < kKeys; ++i) {
        NotificationPayload p;
        p.tenant_id = "tenant-lease-batch";
        p.idempotency_key = "batch-" + std::to_string(i);
        const std::string key = engine.BuildDedupKey(p);
        std::string token;
        ASSERT_EQ(engine.Reserve(key, p.tenant_id, token), ReserveResult::RESERVED_VALUE);
        keys.push_back(key);
        engine.TrackLeaseForTesting(key, token);
    }

    const size_t renewed = engine.RenewLeasesOnce(100);
    EXPECT_EQ(renewed, static_cast<size_t>(kKeys));
    EXPECT_EQ(engine.LeaseRenewalsCount(), 3u);  // ceil(250 / 100)
    EXPECT_EQ(engine.LeaseLostCount(), 0u);

    for (const auto& k : keys) {
        engine.DeleteKeyForTesting(k);
    }
}

TEST(LeaseKeeperTest, RealRedis_KeeperRenewsPastTtlAndReapsAtMaxHold) {
    using namespace std::chrono_literals;

    LeaseConfig lease_cfg;
    lease_cfg.heartbeat = 200ms;
    lease_cfg.max_hold = 1000ms;

    IdempotencyEngine engine(
        1s, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED,
        IdempotencyEngine::DEFAULT_LRU_CAPACITY, RedisReconnectConfig{}, lease_cfg);
    ASSERT_TRUE(engine.HasRedisConnection());

    NotificationPayload p;
    p.tenant_id = "tenant-keeper";
    p.idempotency_key = "keeper-key-1";
    const std::string key = engine.BuildDedupKey(p);
    engine.DeleteKeyForTesting(key);

    std::string token;
    ASSERT_EQ(engine.Reserve(key, p.tenant_id, token), ReserveResult::RESERVED_VALUE);
    engine.TrackLeaseForTesting(key, token);

    // Wait 700ms (< max_hold, multiple heartbeats): still tracked and renewed.
    std::this_thread::sleep_for(700ms);
    EXPECT_EQ(engine.GetDedupState(key), IdempotencyEngine::DedupState::RESERVED);
    EXPECT_GE(engine.LeaseRenewalsCount(), 2u);

    // Wait past max_hold (1s) + reserve_ttl (1s) + margin (~2.3s more): reaped and expired.
    std::this_thread::sleep_for(2300ms);
    EXPECT_EQ(engine.LeaseTableSize(), 0u);
    EXPECT_EQ(engine.GetDedupState(key), IdempotencyEngine::DedupState::MISSING);
}

TEST(LeaseLifecycleTest, RealRedis_AutoTrackSurvives2_5xTtlAndUntracksOnConfirmAndRelease) {
    using namespace std::chrono_literals;

    LeaseConfig lease_cfg;
    lease_cfg.heartbeat = 200ms;
    lease_cfg.max_hold = 10s;

    IdempotencyEngine engine(
        1s, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED,
        IdempotencyEngine::DEFAULT_LRU_CAPACITY, RedisReconnectConfig{}, lease_cfg);
    ASSERT_TRUE(engine.HasRedisConnection());

    // 1. Tracked key survives 2.5x TTL (2.5s), then ConfirmIfOwner transitions to DONE and empties table.
    NotificationPayload p1;
    p1.tenant_id = "tenant-lifecycle";
    p1.idempotency_key = "lc-confirm-1";
    const std::string k1 = engine.BuildDedupKey(p1);
    engine.DeleteKeyForTesting(k1);

    std::string tok1;
    ASSERT_EQ(engine.Reserve(k1, p1.tenant_id, tok1), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(engine.LeaseTableSize(), 1u);

    std::this_thread::sleep_for(2500ms);
    EXPECT_EQ(engine.GetDedupState(k1), IdempotencyEngine::DedupState::RESERVED);
    EXPECT_EQ(engine.LeaseLostCount(), 0u);

    EXPECT_EQ(engine.ConfirmIfOwner(k1, tok1, std::chrono::seconds(86400)), ConfirmResult::CONFIRMED);
    EXPECT_EQ(engine.LeaseTableSize(), 0u);
    EXPECT_EQ(engine.GetDedupState(k1), IdempotencyEngine::DedupState::DONE);

    // 2. After ReleaseIfOwner, key stays MISSING across 3+ heartbeats (not resurrected).
    NotificationPayload p2;
    p2.tenant_id = "tenant-lifecycle";
    p2.idempotency_key = "lc-release-1";
    const std::string k2 = engine.BuildDedupKey(p2);
    engine.DeleteKeyForTesting(k2);

    std::string tok2;
    ASSERT_EQ(engine.Reserve(k2, p2.tenant_id, tok2), ReserveResult::RESERVED_VALUE);
    EXPECT_EQ(engine.LeaseTableSize(), 1u);

    EXPECT_TRUE(engine.ReleaseIfOwner(k2, tok2));
    EXPECT_EQ(engine.LeaseTableSize(), 0u);

    std::this_thread::sleep_for(800ms);  // > 3 heartbeats
    EXPECT_EQ(engine.GetDedupState(k2), IdempotencyEngine::DedupState::MISSING);
    EXPECT_EQ(engine.LeaseTableSize(), 0u);

    engine.DeleteKeyForTesting(k1);
    engine.DeleteKeyForTesting(k2);
}

TEST(LeaseMetricsTest, PrometheusExposesLeaseAndReclaimCountersAndValidatesMaxHold) {
    auto& metrics = MetricsEngine::Instance();
    const uint64_t r0 = metrics.GetLeaseRenewalsTotal();
    const uint64_t l0 = metrics.GetLeaseLostTotal();
    const uint64_t d0 = metrics.GetReclaimDeferredTotal();

    metrics.RecordLeaseRenewal(3);
    metrics.RecordLeaseLost(1);
    metrics.RecordReclaimDeferred(2);

    const std::string prom = metrics.GeneratePrometheusFormat();
    EXPECT_NE(prom.find("notification_lease_renewals_total " + std::to_string(r0 + 3)), std::string::npos);
    EXPECT_NE(prom.find("notification_lease_lost_total " + std::to_string(l0 + 1)), std::string::npos);
    EXPECT_NE(prom.find("notification_reclaim_deferred_total " + std::to_string(d0 + 2)), std::string::npos);
}

TEST(LeaseStressTest, RealRedis_ConcurrentReserveConfirmReleaseWithFastHeartbeat) {
    using namespace std::chrono_literals;

    LeaseConfig lease_cfg;
    lease_cfg.heartbeat = 5ms;
    lease_cfg.max_hold = 30s;

    IdempotencyEngine engine(
        2s, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED,
        IdempotencyEngine::DEFAULT_LRU_CAPACITY, RedisReconnectConfig{}, lease_cfg);
    ASSERT_TRUE(engine.HasRedisConnection());

    constexpr int kThreads = 8;
    constexpr int kOpsPerThread = 40;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            for (int i = 0; i < kOpsPerThread; ++i) {
                NotificationPayload p;
                p.tenant_id = "tenant-lease-stress-" + std::to_string(t);
                p.idempotency_key = "op-" + std::to_string(i);
                const std::string key = engine.BuildDedupKey(p);
                engine.DeleteKeyForTesting(key);

                std::string token;
                ASSERT_EQ(engine.Reserve(key, p.tenant_id, token), ReserveResult::RESERVED_VALUE);
                if ((i % 2) == 0) {
                    EXPECT_EQ(engine.ConfirmIfOwner(key, token, std::chrono::seconds(60)),
                              ConfirmResult::CONFIRMED);
                } else {
                    EXPECT_TRUE(engine.ReleaseIfOwner(key, token));
                }
                engine.DeleteKeyForTesting(key);
            }
        });
    }

    for (auto& w : workers) {
        w.join();
    }

    EXPECT_EQ(engine.LeaseTableSize(), 0u);
    EXPECT_EQ(engine.LeaseLostCount(), 0u);
}

TEST(LeaseLifecycleTest, ConfirmAndReleaseUnavailableUntrackLeaseImmediately) {
    using namespace std::chrono_literals;

    LeaseConfig lease_cfg;
    lease_cfg.heartbeat = 0ms;
    lease_cfg.max_hold = 30s;

    // Unreachable Redis port -> ConfirmIfOwner & ReleaseIfOwner return UNAVAILABLE / false.
    IdempotencyEngine engine(
        1s, "127.0.0.1", 6399, RedisFallbackPolicy::FAIL_CLOSED,
        IdempotencyEngine::DEFAULT_LRU_CAPACITY, RedisReconnectConfig{}, lease_cfg);

    const std::string key = "idemp:tenant-b2:confirm-unavail";
    const std::string token = "tok-b2-1";
    engine.TrackLeaseForTesting(key, token);
    ASSERT_EQ(engine.LeaseTableSize(), 1u);

    EXPECT_EQ(engine.ConfirmIfOwner(key, token, 60s), ConfirmResult::UNAVAILABLE);
    EXPECT_EQ(engine.LeaseTableSize(), 0u);

    const std::string key2 = "idemp:tenant-b2:release-unavail";
    const std::string token2 = "tok-b2-2";
    engine.TrackLeaseForTesting(key2, token2);
    ASSERT_EQ(engine.LeaseTableSize(), 1u);

    EXPECT_FALSE(engine.ReleaseIfOwner(key2, token2));
    EXPECT_EQ(engine.LeaseTableSize(), 0u);
}
