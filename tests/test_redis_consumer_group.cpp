#include <gtest/gtest.h>
#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/RedisStreamConsumer.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/DlqManager.hpp"
#include "worker/WorkerPool.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef _WIN32
#include <csignal>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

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

std::string UniqueCgTag() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
#ifndef _WIN32
    return std::to_string(getpid()) + "-" + std::to_string(now);
#else
    return std::to_string(now);
#endif
}

void DeleteRedisKey(RedisConnectionPool& pool, const std::string& key) {
    if (!pool.IsHealthy()) {
        return;
    }
    ScopedRedisSlot slot(pool);
    redisContext* ctx = slot.Context();
    if (ctx == nullptr) {
        return;
    }
    std::array<const char*, 2> argv = {"DEL", key.c_str()};
    const std::array<size_t, 2> argvlen = {3, key.size()};
    redisReply* reply = static_cast<redisReply*>(
        redisCommandArgv(ctx, static_cast<int>(argv.size()), argv.data(), argvlen.data()));
    if (reply != nullptr) {
        freeReplyObject(reply);
    }
}

class GatedRecordingProvider : public NotificationProvider {
public:
    explicit GatedRecordingProvider(size_t pass_before_block = 0)
        : pass_before_block_(pass_before_block) {}

    std::string Name() const override { return "gated_recording_provider"; }

    bool Send(const NotificationPayload& payload) override {
        std::unique_lock<std::mutex> lock(mutex_);
        const size_t call_idx = ++calls_;
        if (always_fail_) {
            cv_.notify_all();
            return false;
        }
        if (pass_before_block_ > 0 && call_idx > pass_before_block_ && !released_) {
            waiting_in_send_ = true;
            cv_.notify_all();
            cv_.wait(lock, [this]() { return released_; });
        }
        delivered_ids_.push_back(payload.message_id);
        delivered_tokens_.push_back(payload.dedup_token);
        cv_.notify_all();
        return true;
    }

    void Release() {
        std::lock_guard<std::mutex> lock(mutex_);
        released_ = true;
        cv_.notify_all();
    }

    void SetAlwaysFail(bool fail) {
        std::lock_guard<std::mutex> lock(mutex_);
        always_fail_ = fail;
    }

    bool WaitForBlockedSend(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [this]() { return waiting_in_send_; });
    }

    bool WaitForDeliveredCount(size_t target, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [this, target]() {
            return delivered_ids_.size() >= target;
        });
    }

    std::vector<std::string> DeliveredIds() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_ids_;
    }

    std::vector<std::string> DeliveredTokens() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_tokens_;
    }

    size_t CallCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return calls_;
    }

private:
    size_t pass_before_block_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    size_t calls_{0};
    bool released_{false};
    bool waiting_in_send_{false};
    bool always_fail_{false};
    std::vector<std::string> delivered_ids_;
    std::vector<std::string> delivered_tokens_;
};

class RedisConsumerGroupTest : public ::testing::Test {
protected:
    void SetUp() override {
        MetricsEngine::Instance().ResetForTesting();
    }
};

} // namespace

TEST_F(RedisConsumerGroupTest, RealRedis_ConsumerGroupIdempotentCreationAndRestart) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueCgTag();
    const std::string stream_key = "stream:cg:restart:" + tag;
    const std::string live_stream_key = "stream:cg:live:" + tag;
    const std::string group_name = "grp-restart-" + tag;
    const std::string tenant = "tenant-cg-restart-" + tag;
    const std::string dlq_stream = "dlq:cg:restart:" + tag;

    constexpr int kTotalMessages = 6;
    std::vector<NotificationPayload> payloads;
    payloads.reserve(kTotalMessages);
    for (int i = 0; i < kTotalMessages; ++i) {
        payloads.push_back(NotificationPayload{
            "restart-msg-" + std::to_string(i),
            tenant,
            "+155510000" + std::to_string(i),
            "SMS",
            "Restart test payload " + std::to_string(i),
            0,
            std::chrono::steady_clock::now(),
            "restart-idem-" + tag + "-" + std::to_string(i),
            "otp_tpl"
        });
    }

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    DeleteRedisKey(admin_pool, stream_key);
    DeleteRedisKey(admin_pool, live_stream_key);
    DeleteRedisKey(admin_pool, dlq_stream);

    GatewayConfig gw_cfg;
    gw_cfg.reserve_ttl = std::chrono::seconds(30);
    gw_cfg.max_message_age = std::chrono::seconds(10);
    gw_cfg.max_attempt_timeout = std::chrono::seconds(10);
    gw_cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine idempotency(
        gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(idempotency.HasRedisConnection());

    for (const auto& p : payloads) {
        idempotency.DeleteKeyForTesting(idempotency.BuildDedupKey(p));
        ASSERT_TRUE(RedisStreamConsumer::PublishPayload(admin_pool, stream_key, p, true).has_value());
    }

    // Also verify default "$" start ID handles BUSYGROUP idempotently on repeated initialization.
    {
        ShardedRateLimiter limiter(1000.0, 1.0);
        auto dummy_provider = std::make_shared<GatedRecordingProvider>(0);
        dummy_provider->Release();
        WorkerPool pool(1, dummy_provider);
        NotificationGateway gateway(gw_cfg, idempotency, limiter, pool);

        RedisStreamConsumerConfig live_cfg;
        live_cfg.stream_key = live_stream_key;
        live_cfg.group_name = group_name + "-live";
        live_cfg.consumer_name = "live-1";
        live_cfg.start_id = "$";
        RedisStreamConsumer live_consumer(live_cfg, gateway, idempotency, pool);
        EXPECT_TRUE(live_consumer.EnsureConsumerGroup());
        EXPECT_TRUE(live_consumer.EnsureConsumerGroup());
    }

    // Phase 1: Consumer 1 creates group ("0"), delivers 1 message, blocks on message 2,
    // and shuts down with 0s drain timeout leaving remaining entries unacked in PEL.
    std::vector<std::string> phase1_delivered;
    {
        ShardedRateLimiter limiter(1000.0, 1.0);
        limiter.SetTenantQuota(tenant, 1000.0, 1000.0);

        auto provider1 = std::make_shared<GatedRecordingProvider>(/*pass_before_block=*/1);
        WorkerPoolConfig wp_cfg;
        wp_cfg.idempotency_engine = &idempotency;
        wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
        wp_cfg.dlq_redis_host = "127.0.0.1";
        wp_cfg.dlq_redis_port = 6379;
        wp_cfg.dlq_stream_key = dlq_stream;
        WorkerPool pool1(1, provider1, wp_cfg);
        pool1.Start();

        NotificationGateway gateway1(gw_cfg, idempotency, limiter, pool1);

        RedisStreamConsumerConfig cfg1;
        cfg1.stream_key = stream_key;
        cfg1.group_name = group_name;
        cfg1.consumer_name = "consumer-1";
        cfg1.start_id = "0";
        cfg1.read_count = kTotalMessages;
        cfg1.block_ms = std::chrono::milliseconds(25);
        cfg1.min_idle_ms = std::chrono::milliseconds(120);
        cfg1.reclaim_interval = std::chrono::milliseconds(40);

        RedisStreamConsumer consumer1(cfg1, gateway1, idempotency, pool1);
        // Calling EnsureConsumerGroup twice must handle BUSYGROUP idempotently.
        EXPECT_TRUE(consumer1.EnsureConsumerGroup());
        EXPECT_TRUE(consumer1.EnsureConsumerGroup());
        ASSERT_TRUE(consumer1.Start());

        ASSERT_TRUE(provider1->WaitForDeliveredCount(1, std::chrono::seconds(3)));
        ASSERT_TRUE(provider1->WaitForBlockedSend(std::chrono::seconds(3)));

        // Stop issuing new XREADGROUP reads first; release the in-flight blocked Send()
        // right as GracefulShutdown(0s) aborts remaining queued entries without XACKing them.
        consumer1.StopReader();
        provider1->Release();
        consumer1.GracefulShutdown(std::chrono::seconds(0));

        EXPECT_EQ(pool1.GetDlqManager().GetTotalRoutedCount(), 0u);
        phase1_delivered = provider1->DeliveredIds();
    }

    const auto pending_after_stop =
        RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
    ASSERT_TRUE(pending_after_stop.has_value());
    EXPECT_GT(*pending_after_stop, 0u);

    // Wait past min_idle_ms so restarted consumer reclaims the unacked PEL entries via XAUTOCLAIM.
    std::this_thread::sleep_for(std::chrono::milliseconds(160));

    // Phase 2: Restarted consumer joins the same group and reclaims + delivers all unacked entries.
    std::vector<std::string> phase2_delivered;
    RedisStreamConsumerStats stats2{};
    {
        ShardedRateLimiter limiter(1000.0, 1.0);
        limiter.SetTenantQuota(tenant, 1000.0, 1000.0);

        auto provider2 = std::make_shared<GatedRecordingProvider>(0);
        provider2->Release();

        WorkerPoolConfig wp_cfg;
        wp_cfg.idempotency_engine = &idempotency;
        wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
        wp_cfg.dlq_redis_host = "127.0.0.1";
        wp_cfg.dlq_redis_port = 6379;
        wp_cfg.dlq_stream_key = dlq_stream;
        WorkerPool pool2(2, provider2, wp_cfg);
        pool2.Start();

        NotificationGateway gateway2(gw_cfg, idempotency, limiter, pool2);

        RedisStreamConsumerConfig cfg2;
        cfg2.stream_key = stream_key;
        cfg2.group_name = group_name;
        cfg2.consumer_name = "consumer-restarted";
        cfg2.start_id = "0";
        cfg2.read_count = kTotalMessages;
        cfg2.block_ms = std::chrono::milliseconds(25);
        cfg2.min_idle_ms = std::chrono::milliseconds(120);
        cfg2.reclaim_interval = std::chrono::milliseconds(40);

        RedisStreamConsumer consumer2(cfg2, gateway2, idempotency, pool2);
        ASSERT_TRUE(consumer2.Start());

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline) {
            auto pending = RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
            if (pending.has_value() && *pending == 0u) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }

        consumer2.GracefulShutdown(std::chrono::seconds(5));
        stats2 = consumer2.GetStats();
        phase2_delivered = provider2->DeliveredIds();
    }

    EXPECT_GE(stats2.reclaimed_count, *pending_after_stop);

    std::unordered_set<std::string> all_delivered;
    all_delivered.insert(phase1_delivered.begin(), phase1_delivered.end());
    all_delivered.insert(phase2_delivered.begin(), phase2_delivered.end());
    EXPECT_EQ(all_delivered.size(), static_cast<size_t>(kTotalMessages));

    const auto final_pending =
        RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
    ASSERT_TRUE(final_pending.has_value());
    EXPECT_EQ(*final_pending, 0u);

    DeleteRedisKey(admin_pool, stream_key);
    DeleteRedisKey(admin_pool, live_stream_key);
    DeleteRedisKey(admin_pool, dlq_stream);
    for (const auto& p : payloads) {
        idempotency.DeleteKeyForTesting(idempotency.BuildDedupKey(p));
    }
}

TEST_F(RedisConsumerGroupTest, RealRedis_ConsumerGroupDeadLettersAfterRetriesAndXacks) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueCgTag();
    const std::string stream_key = "stream:cg:dlq:" + tag;
    const std::string group_name = "grp-dlq-" + tag;
    const std::string tenant = "tenant-cg-dlq-" + tag;
    const std::string dlq_stream = "dlq:cg:out:" + tag;

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";
    DeleteRedisKey(admin_pool, stream_key);
    DeleteRedisKey(admin_pool, dlq_stream);

    GatewayConfig gw_cfg;
    gw_cfg.reserve_ttl = std::chrono::seconds(30);
    gw_cfg.max_message_age = std::chrono::seconds(10);
    gw_cfg.max_attempt_timeout = std::chrono::seconds(10);
    gw_cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine idempotency(
        gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(idempotency.HasRedisConnection());

    NotificationPayload failing{
        "cg-dlq-msg-1",
        tenant,
        "+15559998888",
        "SMS",
        "Permanent failure test",
        0,
        std::chrono::steady_clock::now(),
        "cg-dlq-idem-" + tag,
        "alert_tpl"
    };
    const std::string dedup_key = idempotency.BuildDedupKey(failing);
    idempotency.DeleteKeyForTesting(dedup_key);
    ASSERT_TRUE(RedisStreamConsumer::PublishPayload(admin_pool, stream_key, failing, true).has_value());

    ShardedRateLimiter limiter(1000.0, 1.0);
    limiter.SetTenantQuota(tenant, 1000.0, 1000.0);

    auto provider = std::make_shared<GatedRecordingProvider>(0);
    provider->SetAlwaysFail(true);

    WorkerPoolConfig wp_cfg;
    wp_cfg.max_retries = 2;
    wp_cfg.retry_base_ms = 5.0;
    wp_cfg.retry_max_ms = 10.0;
    wp_cfg.circuit_breaker.failure_threshold = 100;
    wp_cfg.idempotency_engine = &idempotency;
    wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
    wp_cfg.dlq_redis_host = "127.0.0.1";
    wp_cfg.dlq_redis_port = 6379;
    wp_cfg.dlq_stream_key = dlq_stream;
    WorkerPool pool(2, provider, wp_cfg);
    pool.GetDlqManager().ClearForTesting();
    pool.Start();

    NotificationGateway gateway(gw_cfg, idempotency, limiter, pool);

    RedisStreamConsumerConfig cfg;
    cfg.stream_key = stream_key;
    cfg.group_name = group_name;
    cfg.consumer_name = "dlq-consumer-1";
    cfg.start_id = "0";
    cfg.block_ms = std::chrono::milliseconds(25);
    cfg.min_idle_ms = std::chrono::milliseconds(250);
    cfg.reclaim_interval = std::chrono::milliseconds(50);

    RedisStreamConsumer consumer(cfg, gateway, idempotency, pool);
    ASSERT_TRUE(consumer.Start());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        auto pending = RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
        if (pool.GetDlqManager().GetPersistedCount() >= 1u &&
            pending.has_value() && *pending == 0u) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    consumer.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_TRUE(provider->DeliveredIds().empty());
    EXPECT_EQ(provider->CallCount(), 2u);
    EXPECT_EQ(pool.GetDlqManager().GetPersistedCount(), 1u);
    EXPECT_EQ(idempotency.GetValueForTesting(dedup_key), std::optional<std::string>("done"));
    EXPECT_EQ(consumer.GetStats().acked_count, 1u);

    const auto final_pending =
        RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
    ASSERT_TRUE(final_pending.has_value());
    EXPECT_EQ(*final_pending, 0u);

    pool.GetDlqManager().ClearForTesting();
    DeleteRedisKey(admin_pool, stream_key);
    idempotency.DeleteKeyForTesting(dedup_key);
}

TEST_F(RedisConsumerGroupTest, RealRedis_StreamConsumerPropagatesFencingTokenAndConfirmsDone) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueCgTag();
    const std::string stream_key = "stream:cg:token:" + tag;
    const std::string group_name = "grp-token-" + tag;
    const std::string tenant = "tenant-cg-token-" + tag;

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    ASSERT_TRUE(admin_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";
    DeleteRedisKey(admin_pool, stream_key);

    GatewayConfig gw_cfg;
    gw_cfg.reserve_ttl = std::chrono::seconds(30);
    gw_cfg.max_message_age = std::chrono::seconds(10);
    gw_cfg.max_attempt_timeout = std::chrono::seconds(10);
    gw_cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine idempotency(
        gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(idempotency.HasRedisConnection());

    NotificationPayload payload{
        "cg-token-msg-1",
        tenant,
        "+15557770001",
        "SMS",
        "Stream fencing token propagation test",
        0,
        std::chrono::steady_clock::now(),
        "cg-token-idem-" + tag,
        "otp_tpl"
    };
    const std::string dedup_key = idempotency.BuildDedupKey(payload);
    idempotency.DeleteKeyForTesting(dedup_key);
    ASSERT_TRUE(RedisStreamConsumer::PublishPayload(admin_pool, stream_key, payload, true).has_value());

    ShardedRateLimiter limiter(1000.0, 1.0);
    limiter.SetTenantQuota(tenant, 1000.0, 1000.0);

    auto provider = std::make_shared<GatedRecordingProvider>(0);
    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &idempotency;
    wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
    WorkerPool pool(2, provider, wp_cfg);
    pool.Start();

    NotificationGateway gateway(gw_cfg, idempotency, limiter, pool);

    RedisStreamConsumerConfig cfg;
    cfg.stream_key = stream_key;
    cfg.group_name = group_name;
    cfg.consumer_name = "token-consumer-1";
    cfg.start_id = "0";
    cfg.block_ms = std::chrono::milliseconds(25);
    cfg.min_idle_ms = std::chrono::milliseconds(250);
    cfg.reclaim_interval = std::chrono::milliseconds(50);

    RedisStreamConsumer consumer(cfg, gateway, idempotency, pool);
    ASSERT_TRUE(consumer.Start());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        auto pending = RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
        if (consumer.GetStats().acked_count >= 1u &&
            pending.has_value() && *pending == 0u) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    consumer.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_EQ(provider->DeliveredIds(), std::vector<std::string>{"cg-token-msg-1"});
    const auto delivered_tokens = provider->DeliveredTokens();
    ASSERT_EQ(delivered_tokens.size(), 1u);
    EXPECT_FALSE(delivered_tokens[0].empty());
    EXPECT_EQ(idempotency.GetValueForTesting(dedup_key), std::optional<std::string>("done"));
    EXPECT_EQ(MetricsEngine::Instance().GetIdempotencyOwnershipLostCount(), 0u);
    EXPECT_EQ(consumer.GetStats().submitted_accepted_count, 1u);
    EXPECT_EQ(consumer.GetStats().acked_count, 1u);
    EXPECT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 0u);

    const auto final_pending =
        RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
    ASSERT_TRUE(final_pending.has_value());
    EXPECT_EQ(*final_pending, 0u);

    DeleteRedisKey(admin_pool, stream_key);
    idempotency.DeleteKeyForTesting(dedup_key);
}

#ifndef _WIN32

namespace {

class AppendLogDeliveryProvider : public NotificationProvider {
public:
    AppendLogDeliveryProvider(std::string log_path,
                              std::string consumer_id,
                              std::chrono::milliseconds pre_delay,
                              std::chrono::milliseconds post_delay)
        : consumer_id_(std::move(consumer_id)),
          pre_delay_(pre_delay),
          post_delay_(post_delay) {
        fd_ = ::open(log_path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
    }

    ~AppendLogDeliveryProvider() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    std::string Name() const override { return "append_log_provider"; }

    bool Send(const NotificationPayload& payload) override {
        if (pre_delay_.count() > 0) {
            std::this_thread::sleep_for(pre_delay_);
        }

        if (fd_ >= 0) {
            const std::string line = payload.message_id + "|" + consumer_id_ + "\n";
            std::lock_guard<std::mutex> lock(write_mutex_);
            const char* ptr = line.data();
            size_t remaining = line.size();
            while (remaining > 0) {
                const ssize_t n = ::write(fd_, ptr, remaining);
                if (n <= 0) {
                    break;
                }
                ptr += n;
                remaining -= static_cast<size_t>(n);
            }
            ::fsync(fd_);
        }

        if (post_delay_.count() > 0) {
            std::this_thread::sleep_for(post_delay_);
        }
        return true;
    }

private:
    std::string consumer_id_;
    std::chrono::milliseconds pre_delay_;
    std::chrono::milliseconds post_delay_;
    int fd_{-1};
    std::mutex write_mutex_;
};

struct FailoverChildStats {
    uint64_t read_count{0};
    uint64_t reclaimed_count{0};
    uint64_t submitted_accepted_count{0};
    uint64_t duplicate_suppressed_count{0};
    uint64_t acked_count{0};
    uint64_t dlq_count{0};
};

struct DeliveryLogSummary {
    size_t total_events{0};
    std::unordered_set<std::string> unique_message_ids;
    std::unordered_map<std::string, size_t> per_consumer_events;
    std::unordered_map<std::string, size_t> per_message_count;
};

DeliveryLogSummary ParseDeliveryLog(const std::string& path) {
    DeliveryLogSummary summary;
    std::ifstream in(path);
    if (!in.is_open()) {
        return summary;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        const size_t sep = line.find('|');
        if (sep == std::string::npos) {
            continue;
        }
        const std::string msg_id = line.substr(0, sep);
        const std::string consumer_id = line.substr(sep + 1);
        ++summary.total_events;
        summary.unique_message_ids.insert(msg_id);
        ++summary.per_consumer_events[consumer_id];
        ++summary.per_message_count[msg_id];
    }
    return summary;
}

bool WriteAllFd(int fd, const void* data, size_t len) {
    const char* ptr = static_cast<const char*>(data);
    size_t remaining = len;
    while (remaining > 0) {
        const ssize_t n = ::write(fd, ptr, remaining);
        if (n <= 0) {
            return false;
        }
        ptr += n;
        remaining -= static_cast<size_t>(n);
    }
    return true;
}

bool ReadAllFd(int fd, void* data, size_t len) {
    char* ptr = static_cast<char*>(data);
    size_t remaining = len;
    while (remaining > 0) {
        const ssize_t n = ::read(fd, ptr, remaining);
        if (n <= 0) {
            return false;
        }
        ptr += n;
        remaining -= static_cast<size_t>(n);
    }
    return true;
}

class ScopedChildGuard {
public:
    explicit ScopedChildGuard(pid_t pid) noexcept : pid_(pid) {}
    ~ScopedChildGuard() {
        if (pid_ > 0) {
            ::kill(pid_, SIGKILL);
            int status = 0;
            ::waitpid(pid_, &status, 0);
        }
    }
    void Release() noexcept { pid_ = -1; }

private:
    pid_t pid_;
};

} // namespace

TEST_F(RedisConsumerGroupTest, RealRedis_MultiInstanceConsumerGroupFailover) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueCgTag();
    const std::string stream_key = "stream:cg:failover:" + tag;
    const std::string group_name = "grp-failover-" + tag;
    const std::string tenant = "tenant-cg-failover-" + tag;
    const std::string dlq_stream = "dlq:cg:failover:" + tag;
    const std::string log_path = "/tmp/cg_failover_deliveries_" + tag + ".log";
    std::remove(log_path.c_str());

    constexpr int kTotalMessages = 180;
    std::vector<NotificationPayload> payloads;
    payloads.reserve(kTotalMessages);
    for (int i = 0; i < kTotalMessages; ++i) {
        payloads.push_back(NotificationPayload{
            "failover-msg-" + std::to_string(i),
            tenant,
            "+15552000" + std::to_string(i),
            "SMS",
            "Failover notification payload #" + std::to_string(i),
            0,
            std::chrono::steady_clock::now(),
            "failover-idem-" + tag + "-" + std::to_string(i),
            "otp_tpl"
        });
    }

    // Pre-setup and publish all messages in a scoped block so zero background threads
    // exist in the parent process when fork() is invoked.
    {
        RedisConnectionPool setup_pool("127.0.0.1", 6379);
        ASSERT_TRUE(setup_pool.HasAnyConnection()) << "Real Redis at 127.0.0.1:6379 is required";
        DeleteRedisKey(setup_pool, stream_key);
        DeleteRedisKey(setup_pool, dlq_stream);

        IdempotencyEngine pre_clean(std::chrono::seconds(30), "127.0.0.1", 6379);
        ASSERT_TRUE(pre_clean.HasRedisConnection());
        for (const auto& p : payloads) {
            pre_clean.DeleteKeyForTesting(pre_clean.BuildDedupKey(p));
            ASSERT_TRUE(RedisStreamConsumer::PublishPayload(setup_pool, stream_key, p, true).has_value());
        }
    }

    int ready_pipe1[2]{-1, -1};
    int ready_pipe2[2]{-1, -1};
    int stop_pipe2[2]{-1, -1};
    int metrics_pipe2[2]{-1, -1};
    ASSERT_EQ(::pipe(ready_pipe1), 0);
    ASSERT_EQ(::pipe(ready_pipe2), 0);
    ASSERT_EQ(::pipe(stop_pipe2), 0);
    ASSERT_EQ(::pipe(metrics_pipe2), 0);

    const pid_t pid1 = ::fork();
    ASSERT_GE(pid1, 0);
    ScopedChildGuard pid1_guard(pid1);

    if (pid1 == 0) {
        pid1_guard.Release();
        // Child Instance 1: runs until killed mid-flight by SIGKILL.
        ::close(ready_pipe1[0]);
        ::close(ready_pipe2[0]);
        ::close(ready_pipe2[1]);
        ::close(stop_pipe2[0]);
        ::close(stop_pipe2[1]);
        ::close(metrics_pipe2[0]);
        ::close(metrics_pipe2[1]);

        GatewayConfig gw_cfg;
        gw_cfg.reserve_ttl = std::chrono::seconds(2);
        gw_cfg.max_message_age = std::chrono::seconds(0);
        gw_cfg.max_attempt_timeout = std::chrono::seconds(1);
        gw_cfg.confirm_ttl = std::chrono::seconds(86400);

        IdempotencyEngine idempotency(
            gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
        ShardedRateLimiter limiter(10000.0, 1.0);
        limiter.SetTenantQuota(tenant, 10000.0, 10000.0);

        auto provider = std::make_shared<AppendLogDeliveryProvider>(
            log_path, "consumer-1", std::chrono::milliseconds(5), std::chrono::milliseconds(5));

        WorkerPoolConfig wp_cfg;
        wp_cfg.idempotency_engine = &idempotency;
        wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
        wp_cfg.dlq_redis_host = "127.0.0.1";
        wp_cfg.dlq_redis_port = 6379;
        wp_cfg.dlq_stream_key = dlq_stream;
        WorkerPool pool(2, provider, wp_cfg);
        pool.Start();

        NotificationGateway gateway(gw_cfg, idempotency, limiter, pool);

        RedisStreamConsumerConfig cfg;
        cfg.stream_key = stream_key;
        cfg.group_name = group_name;
        cfg.consumer_name = "consumer-1";
        cfg.start_id = "0";
        cfg.read_count = 6;
        cfg.max_in_flight = 12;
        cfg.block_ms = std::chrono::milliseconds(25);
        cfg.min_idle_ms = std::chrono::milliseconds(350);
        cfg.reclaim_interval = std::chrono::milliseconds(60);
        cfg.reclaim_count = 16;

        RedisStreamConsumer consumer(cfg, gateway, idempotency, pool);
        const char ready_byte = consumer.Start() ? 'R' : 'E';
        (void)WriteAllFd(ready_pipe1[1], &ready_byte, 1);
        ::close(ready_pipe1[1]);

        while (true) {
            ::pause();
        }
        _exit(1);
    }

    ::close(ready_pipe1[1]);
    char ready1 = '\0';
    ASSERT_TRUE(ReadAllFd(ready_pipe1[0], &ready1, 1));
    ::close(ready_pipe1[0]);
    ASSERT_EQ(ready1, 'R');

    // Let Instance 1 read and deliver an initial subset before starting Instance 2,
    // guaranteeing both consumers participate before Instance 1 is killed.
    const auto warmup_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < warmup_deadline) {
        auto summary = ParseDeliveryLog(log_path);
        if (summary.per_consumer_events["consumer-1"] >= 10u) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    const pid_t pid2 = ::fork();
    ASSERT_GE(pid2, 0);
    ScopedChildGuard pid2_guard(pid2);

    if (pid2 == 0) {
        pid1_guard.Release();
        pid2_guard.Release();
        // Child Instance 2: survives SIGKILL of Instance 1, reclaims PEL via XAUTOCLAIM,
        // and shuts down gracefully on parent signal.
        ::close(ready_pipe2[0]);
        ::close(stop_pipe2[1]);
        ::close(metrics_pipe2[0]);

        FailoverChildStats out_stats{};
        {
            GatewayConfig gw_cfg;
            gw_cfg.reserve_ttl = std::chrono::seconds(2);
            gw_cfg.max_message_age = std::chrono::seconds(0);
            gw_cfg.max_attempt_timeout = std::chrono::seconds(1);
            gw_cfg.confirm_ttl = std::chrono::seconds(86400);

            IdempotencyEngine idempotency(
                gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
            ShardedRateLimiter limiter(10000.0, 1.0);
            limiter.SetTenantQuota(tenant, 10000.0, 10000.0);

            auto provider = std::make_shared<AppendLogDeliveryProvider>(
                log_path, "consumer-2", std::chrono::milliseconds(5), std::chrono::milliseconds(5));

            WorkerPoolConfig wp_cfg;
            wp_cfg.idempotency_engine = &idempotency;
            wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
            wp_cfg.dlq_redis_host = "127.0.0.1";
            wp_cfg.dlq_redis_port = 6379;
            wp_cfg.dlq_stream_key = dlq_stream;
            WorkerPool pool(2, provider, wp_cfg);
            pool.Start();

            NotificationGateway gateway(gw_cfg, idempotency, limiter, pool);

            RedisStreamConsumerConfig cfg;
            cfg.stream_key = stream_key;
            cfg.group_name = group_name;
            cfg.consumer_name = "consumer-2";
            cfg.start_id = "0";
            cfg.read_count = 6;
            cfg.max_in_flight = 12;
            cfg.block_ms = std::chrono::milliseconds(25);
            cfg.min_idle_ms = std::chrono::milliseconds(350);
            cfg.reclaim_interval = std::chrono::milliseconds(60);
            cfg.reclaim_count = 16;

            RedisStreamConsumer consumer(cfg, gateway, idempotency, pool);
            const char ready_byte = consumer.Start() ? 'R' : 'E';
            (void)WriteAllFd(ready_pipe2[1], &ready_byte, 1);
            ::close(ready_pipe2[1]);

            char stop_byte = '\0';
            (void)ReadAllFd(stop_pipe2[0], &stop_byte, 1);
            ::close(stop_pipe2[0]);

            consumer.GracefulShutdown(std::chrono::seconds(5));

            const auto stats = consumer.GetStats();
            out_stats.read_count = stats.read_count;
            out_stats.reclaimed_count = stats.reclaimed_count;
            out_stats.submitted_accepted_count = stats.submitted_accepted_count;
            out_stats.duplicate_suppressed_count = stats.duplicate_suppressed_count;
            out_stats.acked_count = stats.acked_count;
            out_stats.dlq_count = pool.GetDlqManager().GetTotalRoutedCount();
        }

        (void)WriteAllFd(metrics_pipe2[1], &out_stats, sizeof(out_stats));
        ::close(metrics_pipe2[1]);
        _exit(0);
    }

    ::close(ready_pipe2[1]);
    ::close(stop_pipe2[0]);
    ::close(metrics_pipe2[1]);

    char ready2 = '\0';
    ASSERT_TRUE(ReadAllFd(ready_pipe2[0], &ready2, 1));
    ::close(ready_pipe2[0]);
    ASSERT_EQ(ready2, 'R');

    // Parent monitor pool (created after both fork() calls).
    RedisConnectionPool monitor_pool("127.0.0.1", 6379);
    ASSERT_TRUE(monitor_pool.HasAnyConnection());

    // Wait until both instances are actively delivering AND Instance 1 holds >= 1 unacked
    // pending entry in its PEL before issuing SIGKILL.
    const auto midrun_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    bool ready_to_kill = false;
    while (std::chrono::steady_clock::now() < midrun_deadline) {
        auto summary = ParseDeliveryLog(log_path);
        auto c1_pending = RedisStreamConsumer::GetConsumerPendingCount(
            monitor_pool, stream_key, group_name, "consumer-1");
        if (summary.per_consumer_events["consumer-1"] >= 20u &&
            summary.per_consumer_events["consumer-2"] >= 1u &&
            summary.unique_message_ids.size() < static_cast<size_t>(kTotalMessages) &&
            c1_pending.has_value() && *c1_pending >= 1u) {
            ready_to_kill = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_TRUE(ready_to_kill) << "Instance 1 & 2 did not reach active mid-run overlap with PEL > 0";

    // Simulate abrupt process crash (kill -9) on Instance 1.
    ASSERT_EQ(::kill(pid1, SIGKILL), 0);
    int wstatus1 = 0;
    ASSERT_EQ(::waitpid(pid1, &wstatus1, 0), pid1);
    pid1_guard.Release();
    ASSERT_TRUE(WIFSIGNALED(wstatus1));
    ASSERT_EQ(WTERMSIG(wstatus1), SIGKILL);

    // Let Instance 2 drain remaining entries and reclaim Instance 1's PEL via XAUTOCLAIM.
    const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    bool drained = false;
    while (std::chrono::steady_clock::now() < drain_deadline) {
        auto pending = RedisStreamConsumer::GetPendingCount(monitor_pool, stream_key, group_name);
        auto summary = ParseDeliveryLog(log_path);
        if (pending.has_value() && *pending == 0u &&
            summary.unique_message_ids.size() == static_cast<size_t>(kTotalMessages)) {
            drained = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ASSERT_TRUE(drained) << "Stream was not fully drained and acknowledged by Instance 2 within timeout";

    // Signal Instance 2 to perform graceful shutdown and emit its metrics.
    const char stop_cmd = 'S';
    ASSERT_TRUE(WriteAllFd(stop_pipe2[1], &stop_cmd, 1));
    ::close(stop_pipe2[1]);

    FailoverChildStats inst2_stats{};
    ASSERT_TRUE(ReadAllFd(metrics_pipe2[0], &inst2_stats, sizeof(inst2_stats)));
    ::close(metrics_pipe2[0]);

    int wstatus2 = 0;
    ASSERT_EQ(::waitpid(pid2, &wstatus2, 0), pid2);
    pid2_guard.Release();
    ASSERT_TRUE(WIFEXITED(wstatus2));
    EXPECT_EQ(WEXITSTATUS(wstatus2), 0);

    const auto final_summary = ParseDeliveryLog(log_path);
    const auto final_xpending =
        RedisStreamConsumer::GetPendingCount(monitor_pool, stream_key, group_name);
    ASSERT_TRUE(final_xpending.has_value());

    const size_t unique_delivered = final_summary.unique_message_ids.size();
    const size_t duplicate_deliveries =
        (final_summary.total_events >= unique_delivered)
            ? (final_summary.total_events - unique_delivered)
            : 0u;

    std::cout << "[FAILOVER METRICS] published=" << kTotalMessages
              << " unique_delivered=" << unique_delivered
              << " total_deliveries=" << final_summary.total_events
              << " reclaimed_via_xautoclaim=" << inst2_stats.reclaimed_count
              << " duplicate_deliveries=" << duplicate_deliveries
              << " duplicate_suppressed_by_redis=" << inst2_stats.duplicate_suppressed_count
              << " dlq_routed=" << inst2_stats.dlq_count
              << " final_xpending=" << *final_xpending
              << " consumer1_deliveries=" << final_summary.per_consumer_events.at("consumer-1")
              << " consumer2_deliveries=" << final_summary.per_consumer_events.at("consumer-2")
              << "\n";

    // Assert every unique published message ID reached terminal delivery (0 silently lost).
    EXPECT_EQ(unique_delivered, static_cast<size_t>(kTotalMessages));
    for (int i = 0; i < kTotalMessages; ++i) {
        EXPECT_TRUE(final_summary.unique_message_ids.contains("failover-msg-" + std::to_string(i)))
            << "Missing unique message ID failover-msg-" << i;
    }
    EXPECT_EQ(inst2_stats.dlq_count, 0u);

    // Assert Instance 2 reclaimed at least 1 entry from crashed Instance 1 via XAUTOCLAIM.
    EXPECT_GE(inst2_stats.reclaimed_count, 1u);

    // Assert final XPENDING count for the group is 0.
    EXPECT_EQ(*final_xpending, 0u);

    // Duplicates are bounded to entries interrupted between provider Send() and Confirm()/XACK.
    EXPECT_LE(duplicate_deliveries, 6u);

    // Cleanup Redis keys and temporary delivery log.
    DeleteRedisKey(monitor_pool, stream_key);
    DeleteRedisKey(monitor_pool, dlq_stream);
    {
        IdempotencyEngine cleanup_engine(std::chrono::seconds(30), "127.0.0.1", 6379);
        for (const auto& p : payloads) {
            cleanup_engine.DeleteKeyForTesting(cleanup_engine.BuildDedupKey(p));
        }
    }
    std::remove(log_path.c_str());
}

#endif

TEST_F(RedisConsumerGroupTest, RealRedis_SlowButAliveDoesNotDuplicate) {
    using namespace std::chrono_literals;

    const std::string tag = UniqueCgTag();
    const std::string stream_key = "stream:cg:slow:" + tag;
    const std::string group_name = "grp-slow-" + tag;
    const uint64_t deferred_before = MetricsEngine::Instance().GetReclaimDeferredTotal();
    const std::string tenant = "tenant-cg-slow-" + tag;
    const std::string dlq_stream = "dlq:cg:slow:" + tag;

    RedisConnectionPool admin_pool("127.0.0.1", 6379);
    DeleteRedisKey(admin_pool, stream_key);
    DeleteRedisKey(admin_pool, dlq_stream);

    // Lease config: 2s reserve TTL (on main, before LeaseConfig exists, this is just reserve_ttl).
    // Note: max_message_age + max_attempt_timeout must be < reserve_ttl on main until Step 8
    // moves validation to lease_max_hold.
    GatewayConfig gw_cfg;
    gw_cfg.reserve_ttl = std::chrono::seconds(2);
    gw_cfg.max_message_age = std::chrono::seconds(0);
    gw_cfg.max_attempt_timeout = std::chrono::seconds(1);
    gw_cfg.confirm_ttl = std::chrono::seconds(86400);

    // Consumer A blocks inside Send for 3x reserve_ttl (6s).
    const auto block_duration = std::chrono::seconds(6);

    IdempotencyEngine idempotency_a(
        gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    IdempotencyEngine idempotency_b(
        gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(idempotency_a.HasRedisConnection());
    ASSERT_TRUE(idempotency_b.HasRedisConnection());

    NotificationPayload payload;
    payload.message_id = "slow-msg-1";
    payload.tenant_id = tenant;
    payload.body = "Slow-but-alive notification payload";
    payload.idempotency_key = "slow-idem-" + tag;

    const std::string dedup_key = idempotency_a.BuildDedupKey(payload);
    idempotency_a.DeleteKeyForTesting(dedup_key);
    ASSERT_TRUE(RedisStreamConsumer::PublishPayload(admin_pool, stream_key, payload, true).has_value());

    std::mutex mu;
    std::condition_variable cv;
    bool a_entered_send = false;
    bool release_a = false;

    std::atomic<int> a_deliveries{0};
    std::atomic<int> b_deliveries{0};
    std::atomic<bool> a_in_send{false};
    std::atomic<bool> b_sent_while_a_blocked{false};

    class BlockingProvider : public NotificationProvider {
    public:
        BlockingProvider(std::function<bool(const NotificationPayload&)> fn)
            : fn_(std::move(fn)) {}
        bool Send(const NotificationPayload& msg) override { return fn_(msg); }
    private:
        std::function<bool(const NotificationPayload&)> fn_;
    };

    auto provider_a = std::make_shared<BlockingProvider>([&](const NotificationPayload&) {
        a_deliveries.fetch_add(1);
        a_in_send.store(true);
        {
            std::lock_guard<std::mutex> lock(mu);
            a_entered_send = true;
        }
        cv.notify_all();

        std::unique_lock<std::mutex> lock(mu);
        cv.wait_for(lock, block_duration, [&] { return release_a; });

        a_in_send.store(false);
        return true;
    });

    auto provider_b = std::make_shared<BlockingProvider>([&](const NotificationPayload&) {
        b_deliveries.fetch_add(1);
        if (a_in_send.load()) {
            b_sent_while_a_blocked.store(true);
        }
        return true;
    });

    ShardedRateLimiter limiter_a(1000.0, 1.0);
    limiter_a.SetTenantQuota(tenant, 1000.0, 1000.0);
    WorkerPoolConfig wp_cfg_a;
    wp_cfg_a.idempotency_engine = &idempotency_a;
    wp_cfg_a.confirm_ttl = gw_cfg.confirm_ttl;
    wp_cfg_a.dlq_redis_host = "127.0.0.1";
    wp_cfg_a.dlq_redis_port = 6379;
    wp_cfg_a.dlq_stream_key = dlq_stream;
    WorkerPool pool_a(1, provider_a, wp_cfg_a);
    pool_a.Start();
    NotificationGateway gateway_a(gw_cfg, idempotency_a, limiter_a, pool_a);

    RedisStreamConsumerConfig cfg_a;
    cfg_a.stream_key = stream_key;
    cfg_a.group_name = group_name;
    cfg_a.consumer_name = "consumer-a";
    cfg_a.start_id = "0";
    cfg_a.read_count = 1;
    cfg_a.block_ms = std::chrono::milliseconds(25);
    cfg_a.min_idle_ms = std::chrono::milliseconds(5000);
    cfg_a.reclaim_interval = std::chrono::milliseconds(5000);
    RedisStreamConsumer consumer_a(cfg_a, gateway_a, idempotency_a, pool_a);
    ASSERT_TRUE(consumer_a.EnsureConsumerGroup());
    consumer_a.Start();

    // Wait until Consumer A enters Send.
    {
        std::unique_lock<std::mutex> lock(mu);
        ASSERT_TRUE(cv.wait_for(lock, 5s, [&] { return a_entered_send; }))
            << "Consumer A never entered provider Send";
    }

    // Start Consumer B with a short min_idle_ms (400ms) in the same group.
    ShardedRateLimiter limiter_b(1000.0, 1.0);
    limiter_b.SetTenantQuota(tenant, 1000.0, 1000.0);
    WorkerPoolConfig wp_cfg_b;
    wp_cfg_b.idempotency_engine = &idempotency_b;
    wp_cfg_b.confirm_ttl = gw_cfg.confirm_ttl;
    wp_cfg_b.dlq_redis_host = "127.0.0.1";
    wp_cfg_b.dlq_redis_port = 6379;
    wp_cfg_b.dlq_stream_key = dlq_stream;
    WorkerPool pool_b(1, provider_b, wp_cfg_b);
    pool_b.Start();
    NotificationGateway gateway_b(gw_cfg, idempotency_b, limiter_b, pool_b);

    RedisStreamConsumerConfig cfg_b;
    cfg_b.stream_key = stream_key;
    cfg_b.group_name = group_name;
    cfg_b.consumer_name = "consumer-b";
    cfg_b.start_id = "0";
    cfg_b.read_count = 1;
    cfg_b.block_ms = std::chrono::milliseconds(25);
    cfg_b.min_idle_ms = std::chrono::milliseconds(400);
    cfg_b.reclaim_interval = std::chrono::milliseconds(100);
    RedisStreamConsumer consumer_b(cfg_b, gateway_b, idempotency_b, pool_b);
    consumer_b.Start();

    // Let A block for the full duration while B repeatedly attempts XAUTOCLAIM.
    std::this_thread::sleep_for(block_duration + 500ms);

    {
        std::lock_guard<std::mutex> lock(mu);
        release_a = true;
    }
    cv.notify_all();

    // Give B a moment to reclaim/ack any deferred entry once A confirms "done".
    std::this_thread::sleep_for(1000ms);

    consumer_a.Stop();
    consumer_b.Stop();
    pool_a.Stop();
    pool_b.Stop();

    const auto final_val = idempotency_a.GetValueForTesting(dedup_key);
    const auto final_pending = RedisStreamConsumer::GetPendingCount(admin_pool, stream_key, group_name);
    const uint64_t deferred_after = MetricsEngine::Instance().GetReclaimDeferredTotal();

    // Cleanup Redis keys.
    idempotency_a.DeleteKeyForTesting(dedup_key);
    DeleteRedisKey(admin_pool, stream_key);
    DeleteRedisKey(admin_pool, dlq_stream);

    // On main (before Step 6): b_sent_while_a_blocked == true, total deliveries == 2 (RED).
    // After Step 6 (lease-based reclaim): b_sent_while_a_blocked == false, total deliveries == 1 (GREEN).
    EXPECT_FALSE(b_sent_while_a_blocked.load())
        << "Consumer B sent while Consumer A was still blocked in Send";
    EXPECT_EQ(a_deliveries.load() + b_deliveries.load(), 1)
        << "a=" << a_deliveries.load() << " b=" << b_deliveries.load();
    EXPECT_GT(deferred_after, deferred_before)
        << "Expected Consumer B to defer at least one reclaimed RESERVED entry";
    EXPECT_EQ(final_val, std::optional<std::string>("done"));
    ASSERT_TRUE(final_pending.has_value());
    EXPECT_EQ(*final_pending, 0u);
}
