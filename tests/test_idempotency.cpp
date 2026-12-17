#include <gtest/gtest.h>
#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "providers/NotificationProvider.hpp"
#include "queue/RabbitClient.hpp"
#include "worker/WorkerPool.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#ifndef _WIN32
#include <csignal>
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

    EXPECT_EQ(engine.Reserve("tenant-a:key-1", "tenant-a"), ReserveResult::RESERVED);
    EXPECT_EQ(observed_key, "tenant-a:key-1");
    EXPECT_EQ(observed_ttl, 60);

    EXPECT_EQ(engine.Reserve("tenant-a:key-1", "tenant-a"), ReserveResult::DUPLICATE);
    EXPECT_EQ(engine.Reserve("tenant-b:key-1", "tenant-b"), ReserveResult::RESERVED);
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

TEST_F(IdempotencyTest, StartupConfigValidationRejectsInvalidReserveTtl) {
    GatewayConfig equal_cfg;
    equal_cfg.reserve_ttl = std::chrono::seconds(30);
    equal_cfg.max_message_age = std::chrono::seconds(20);
    equal_cfg.max_attempt_timeout = std::chrono::seconds(10);
    EXPECT_THROW(ValidateGatewayConfig(equal_cfg), std::invalid_argument);

    GatewayConfig smaller_cfg = equal_cfg;
    smaller_cfg.reserve_ttl = std::chrono::seconds(25);
    EXPECT_THROW(ValidateGatewayConfig(smaller_cfg), std::invalid_argument);

    IdempotencyEngine engine(std::chrono::seconds(30), "127.0.0.1", 6399);
    ShardedRateLimiter limiter(100.0, 1.0);
    RabbitClient rabbit("");
    WorkerPool pool(1, rabbit);
    EXPECT_THROW(
        NotificationGateway(equal_cfg, engine, limiter, pool),
        std::invalid_argument);

    GatewayConfig valid_cfg = equal_cfg;
    valid_cfg.reserve_ttl = std::chrono::seconds(31);
    EXPECT_NO_THROW(ValidateGatewayConfig(valid_cfg));
    EXPECT_NO_THROW(NotificationGateway(valid_cfg, engine, limiter, pool));
}

// ============================================================================
// Real Redis (localhost:6379) Step 3 Integration Tests
// ============================================================================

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
    RabbitClient rabbit("");
    auto provider = std::make_shared<RecordingProvider>();

    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(2, rabbit, provider, wp_cfg);
    pool.Start();

    NotificationGateway gateway(cfg, engine, limiter, pool);

    EXPECT_EQ(gateway.Submit(p1, true), SubmitStatus::ACCEPTED);
    EXPECT_EQ(gateway.Submit(p2, true), SubmitStatus::ACCEPTED);
    // Exact duplicate for recipient 1 must still be deduplicated
    EXPECT_EQ(gateway.Submit(p1, true), SubmitStatus::DUPLICATE);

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

    RabbitClient rabbit("");
    auto provider = std::make_shared<RecordingProvider>();
    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(2, rabbit, provider, wp_cfg);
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

    RabbitClient rabbit("");
    auto provider = std::make_shared<RecordingProvider>();
    WorkerPoolConfig wp_cfg;
    wp_cfg.deque_capacity = 2; // Total capacity = 2 -> depth 2 triggers 80% backpressure
    wp_cfg.idempotency_engine = &engine;
    wp_cfg.confirm_ttl = cfg.confirm_ttl;
    WorkerPool pool(1, rabbit, provider, wp_cfg);
    // Do not start workers yet so queued items fill the queue deterministically.

    NotificationGateway gateway(cfg, engine, limiter, pool);

    // Fill 1 of 2 slots first
    EXPECT_EQ(gateway.Submit(filler1, true), SubmitStatus::ACCEPTED);

    // Simulate concurrent queue saturation after Reserve succeeds and before EnqueuePayload:
    // filler2 takes the 2nd slot, so target's EnqueuePayload fails and must DEL target_key.
    gateway.SetAfterReserveHookForTesting([&]() {
        EXPECT_EQ(engine.GetValueForTesting(target_key), std::optional<std::string>("reserved"));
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
        // Child process: accept the message (SET reserved NX EX 1) and block before delivery/confirm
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
        RabbitClient child_rabbit("");
        auto blocking_provider = std::make_shared<BlockingProvider>();

        WorkerPoolConfig wp_cfg;
        wp_cfg.idempotency_engine = &child_engine;
        wp_cfg.confirm_ttl = cfg.confirm_ttl;
        WorkerPool child_pool(1, child_rabbit, blocking_provider, wp_cfg);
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
    EXPECT_EQ(restart_engine.GetValueForTesting(expected_redis_key), std::optional<std::string>("reserved"));

    ShardedRateLimiter restart_limiter(1000.0, 1.0);
    RabbitClient restart_rabbit("");
    auto restart_provider = std::make_shared<RecordingProvider>();

    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &restart_engine;
    wp_cfg.confirm_ttl = restart_cfg.confirm_ttl;
    WorkerPool restart_pool(1, restart_rabbit, restart_provider, wp_cfg);
    restart_pool.Start();

    NotificationGateway restart_gateway(restart_cfg, restart_engine, restart_limiter, restart_pool);
    NotificationPayload retry_payload{
        "msg-crash-1", tenant, "+15550030", "SMS", "Crash recovery payload", 0,
        std::chrono::steady_clock::now(), idem_key, "otp_tpl"
    };

    // Before reserve_ttl expires, duplicate retry is suppressed
    EXPECT_EQ(restart_gateway.Submit(retry_payload, true), SubmitStatus::DUPLICATE);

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
    EXPECT_EQ(restart_gateway.Submit(retry_payload, true), SubmitStatus::DUPLICATE);

    restart_pool.GracefulShutdown(std::chrono::seconds(5));
    restart_engine.DeleteKeyForTesting(expected_redis_key);
}
#endif
