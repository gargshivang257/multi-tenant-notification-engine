#include <gtest/gtest.h>
#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "providers/CircuitBreaker.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/DlqManager.hpp"
#include "worker/WorkerPool.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

class StubProvider : public NotificationProvider {
public:
    explicit StubProvider(int fail_first_n = 0)
        : fail_first_n_(fail_first_n) {}

    std::string Name() const override { return "stub_provider"; }

    bool Send(const NotificationPayload&) override {
        int attempt = calls_.fetch_add(1, std::memory_order_relaxed) + 1;
        if (always_fail_.load(std::memory_order_relaxed)) {
            return false;
        }
        return attempt > fail_first_n_;
    }

    void SetAlwaysFail(bool fail) {
        always_fail_.store(fail, std::memory_order_relaxed);
    }

    int CallCount() const {
        return calls_.load(std::memory_order_relaxed);
    }

private:
    int fail_first_n_;
    std::atomic<bool> always_fail_{false};
    std::atomic<int> calls_{0};
};

NotificationPayload MakePayload(const std::string& id,
                                const std::string& tenant = "tenant-alpha",
                                int32_t retry_count = 0) {
    return NotificationPayload{
        id,
        tenant,
        "+15555550123",
        "SMS",
        "Standard notification message",
        retry_count,
        std::chrono::steady_clock::now()
    };
}

class Sprint3Test : public ::testing::Test {
protected:
    void SetUp() override {
        MetricsEngine::Instance().ResetForTesting();
    }
};

} // namespace

TEST_F(Sprint3Test, CircuitBreakerStateTransitionsAndMetric) {
    CircuitBreakerConfig cfg;
    cfg.failure_threshold = 3;
    cfg.open_duration = std::chrono::milliseconds(40);
    cfg.half_open_max_probes = 2;

    CircuitBreaker cb("twilio", "SMS", cfg);
    EXPECT_EQ(cb.GetState(), CircuitState::CLOSED);
    EXPECT_EQ(MetricsEngine::Instance().GetCircuitBreakerState("twilio", "SMS"), 0);

    // 2 failures stay CLOSED
    EXPECT_TRUE(cb.AllowRequest());
    cb.RecordFailure();
    EXPECT_TRUE(cb.AllowRequest());
    cb.RecordFailure();
    EXPECT_EQ(cb.GetState(), CircuitState::CLOSED);

    // 3rd failure trips CLOSED -> OPEN
    EXPECT_TRUE(cb.AllowRequest());
    cb.RecordFailure();
    EXPECT_EQ(cb.GetState(), CircuitState::OPEN);
    EXPECT_EQ(MetricsEngine::Instance().GetCircuitBreakerState("twilio", "SMS"), 1);
    EXPECT_FALSE(cb.AllowRequest());

    // Wait for open_duration to transition OPEN -> HALF_OPEN
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    EXPECT_TRUE(cb.AllowRequest());
    EXPECT_EQ(cb.GetState(), CircuitState::HALF_OPEN);
    EXPECT_EQ(MetricsEngine::Instance().GetCircuitBreakerState("twilio", "SMS"), 2);

    // Second probe allowed, third rejected while probes are pending
    EXPECT_TRUE(cb.AllowRequest());
    EXPECT_FALSE(cb.AllowRequest());

    // Both probes succeed -> HALF_OPEN -> CLOSED
    cb.RecordSuccess();
    EXPECT_EQ(cb.GetState(), CircuitState::HALF_OPEN);
    cb.RecordSuccess();
    EXPECT_EQ(cb.GetState(), CircuitState::CLOSED);
    EXPECT_EQ(MetricsEngine::Instance().GetCircuitBreakerState("twilio", "SMS"), 0);

    std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
    EXPECT_NE(prom.find("circuit_breaker_state{provider=\"twilio\",channel=\"SMS\"} 0"), std::string::npos);
}

TEST_F(Sprint3Test, CircuitBreakerHalfOpenProbeFailureReopens) {
    CircuitBreakerConfig cfg;
    cfg.failure_threshold = 1;
    cfg.open_duration = std::chrono::milliseconds(20);
    cfg.half_open_max_probes = 2;

    CircuitBreaker cb("sendgrid", "EMAIL", cfg);
    cb.RecordFailure();
    EXPECT_EQ(cb.GetState(), CircuitState::OPEN);

    std::this_thread::sleep_for(std::chrono::milliseconds(35));
    EXPECT_TRUE(cb.AllowRequest());
    EXPECT_EQ(cb.GetState(), CircuitState::HALF_OPEN);

    cb.RecordFailure();
    EXPECT_EQ(cb.GetState(), CircuitState::OPEN);
    EXPECT_EQ(MetricsEngine::Instance().GetCircuitBreakerState("sendgrid", "EMAIL"), 1);
}

TEST_F(Sprint3Test, DlqManagerRoutingSanitizationAndDraining) {
    DlqManager dlq;
    dlq.RouteToDeadLetter(MakePayload("msg-1", "tenant-a", 3),
                          ErrorCategory::TRANSIENT_HTTP_5XX,
                          "503 Service Unavailable");
    dlq.RouteToDeadLetter(MakePayload("msg-2", "tenant-a", 1),
                          ErrorCategory::INVALID_PAYLOAD,
                          "Malformed recipient");
    dlq.RouteToDeadLetter(MakePayload("msg-3", "tenant-b", 2),
                          ErrorCategory::PROVIDER_DOWN,
                          "Circuit open");

    EXPECT_EQ(dlq.GetTotalRoutedCount(), 3u);
    EXPECT_EQ(dlq.GetPendingFallbackCount(), 3u);
    EXPECT_EQ(MetricsEngine::Instance().GetDlqCount("tenant-a", "TRANSIENT_HTTP_5XX"), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetDlqCount("tenant-a", "INVALID_PAYLOAD"), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetDlqCount("tenant-b", "PROVIDER_DOWN"), 1u);

    auto batch1 = dlq.DrainDlq(2);
    ASSERT_EQ(batch1.size(), 2u);
    EXPECT_EQ(batch1[0].payload.message_id, "msg-1");
    EXPECT_NE(batch1[0].sanitized_json.find("\"failed_message_id\": \"msg-1\""), std::string::npos);
    EXPECT_NE(batch1[0].sanitized_json.find("\"error_category\": \"TRANSIENT_HTTP_5XX\""), std::string::npos);
    EXPECT_EQ(batch1[1].payload.message_id, "msg-2");
    EXPECT_EQ(dlq.GetPendingFallbackCount(), 1u);

    auto batch2 = dlq.DrainDlq(5);
    ASSERT_EQ(batch2.size(), 1u);
    EXPECT_EQ(batch2[0].payload.message_id, "msg-3");
    EXPECT_EQ(dlq.GetPendingFallbackCount(), 0u);

    std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
    EXPECT_NE(prom.find("dlq_messages_total{tenant=\"tenant-a\",error_category=\"TRANSIENT_HTTP_5XX\"} 1"),
              std::string::npos);
}

TEST_F(Sprint3Test, WorkerPoolPoisonPillDetectionSkipsProviderSend) {
    auto provider = std::make_shared<StubProvider>(0);

    WorkerPoolConfig cfg;
    cfg.max_retries = 3;
    WorkerPool pool(2, provider, cfg);
    pool.Start();

    // retry_count == 3 >= max_retries (3) -> poison pill
    EXPECT_TRUE(pool.InjectDirectTestPayload(MakePayload("poison-1", "tenant-poison", 3), true));

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (pool.GetDlqManager().GetPendingFallbackCount() < 1 &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    pool.Stop();

    EXPECT_EQ(provider->CallCount(), 0);
    EXPECT_EQ(pool.GetDlqManager().GetPendingFallbackCount(), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetDlqCount("tenant-poison", "INVALID_PAYLOAD"), 1u);
}

TEST_F(Sprint3Test, WorkerPoolNonBlockingRetryAndExhaustionToDlq) {
    auto provider = std::make_shared<StubProvider>();
    provider->SetAlwaysFail(true);

    WorkerPoolConfig cfg;
    cfg.max_retries = 3;
    cfg.retry_base_ms = 5.0;
    cfg.retry_max_ms = 15.0;
    cfg.circuit_breaker.failure_threshold = 100; // Keep circuit closed to test retry exhaustion

    WorkerPool pool(2, provider, cfg);
    pool.Start();

    EXPECT_TRUE(pool.InjectDirectTestPayload(MakePayload("retry-fail-1", "tenant-retry", 0), true));

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (pool.GetDlqManager().GetPendingFallbackCount() < 1 &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    pool.Stop();

    // Attempts: retry_count 0 -> fail (1), 1 -> fail (2), 2 -> fail (3, reaches max_retries -> DLQ)
    EXPECT_EQ(provider->CallCount(), 3);
    EXPECT_EQ(pool.GetDlqManager().GetPendingFallbackCount(), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetDlqCount("tenant-retry", "TRANSIENT_HTTP_5XX"), 1u);
}

TEST_F(Sprint3Test, WorkerPoolBackpressureDropsAt80PercentCapacity) {
    auto provider = std::make_shared<StubProvider>(0);

    WorkerPoolConfig cfg;
    cfg.deque_capacity = 8; // 2 threads * 8 = 16 total capacity; 80% = 12.8 -> >12 triggers drop
    WorkerPool pool(2, provider, cfg);
    // Do not start workers so queued payloads accumulate in local_caches_

    size_t accepted = 0;
    size_t rejected = 0;
    for (int i = 0; i < 20; ++i) {
        bool ok = pool.InjectDirectTestPayload(MakePayload("bp-" + std::to_string(i), "tenant-bp"), true);
        if (ok) {
            ++accepted;
        } else {
            ++rejected;
        }
    }

    EXPECT_GT(accepted, 0u);
    EXPECT_LE(accepted, 13u);
    EXPECT_GT(rejected, 0u);
    EXPECT_EQ(MetricsEngine::Instance().GetBackpressureDrops("tenant-bp"), rejected);

    std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
    EXPECT_NE(prom.find("backpressure_drops_total{tenant=\"tenant-bp\"}"), std::string::npos);
}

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

class NamedControllableProvider : public NotificationProvider {
public:
    explicit NamedControllableProvider(std::string name, bool start_failing = false)
        : name_(std::move(name)), failing_(start_failing) {}

    std::string Name() const override { return name_; }

    bool Send(const NotificationPayload&) override {
        calls_.fetch_add(1, std::memory_order_relaxed);
        const bool should_fail = failing_.load(std::memory_order_acquire);
        if (!should_fail) {
            std::lock_guard<std::mutex> lock(cv_mutex_);
            ++delivered_count_;
            cv_.notify_all();
        } else {
            std::lock_guard<std::mutex> lock(cv_mutex_);
            cv_.notify_all();
        }
        return !should_fail;
    }

    void SetFailing(bool fail) {
        failing_.store(fail, std::memory_order_release);
    }

    size_t DeliveredCount() const {
        std::lock_guard<std::mutex> lock(cv_mutex_);
        return delivered_count_;
    }

    int CallCount() const {
        return calls_.load(std::memory_order_relaxed);
    }

    bool WaitForDeliveries(size_t target, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(cv_mutex_);
        return cv_.wait_for(lock, timeout, [&]() { return delivered_count_ >= target; });
    }

    bool WaitForCalls(int target, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(cv_mutex_);
        return cv_.wait_for(lock, timeout, [&]() {
            return calls_.load(std::memory_order_relaxed) >= target;
        });
    }

private:
    std::string name_;
    std::atomic<bool> failing_{false};
    std::atomic<int> calls_{0};
    mutable std::mutex cv_mutex_;
    std::condition_variable cv_;
    size_t delivered_count_{0};
};

} // namespace

TEST_F(Sprint3Test, ProviderAOutageDeferralRecoveryAndProviderBIsolation) {
    ScopedLogSuppressor log_guard;

    auto provider_a = std::make_shared<NamedControllableProvider>("provider_a", true);
    auto provider_b = std::make_shared<NamedControllableProvider>("provider_b", false);

    WorkerPoolConfig cfg;
    cfg.max_retries = 3;
    cfg.retry_base_ms = 15.0;
    cfg.retry_max_ms = 35.0;
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.circuit_breaker.failure_threshold = 2;
    cfg.circuit_breaker.open_duration = std::chrono::milliseconds(80);
    cfg.circuit_breaker.half_open_max_probes = 2;

    WorkerPool pool(4, provider_a, cfg);
    pool.RegisterProvider("provider_a", provider_a);
    pool.RegisterProvider("provider_b", provider_b);
    pool.Start();

    auto cb_a = pool.GetCircuitBreakerRegistry().GetOrCreate("provider_a", "SMS");
    auto cb_b = pool.GetCircuitBreakerRegistry().GetOrCreate("provider_b", "SMS");

    // Enqueue Tenant A messages while Provider A is suffering an outage.
    for (int i = 0; i < 10; ++i) {
        auto payload = MakePayload("outage-a-" + std::to_string(i), "tenant-a");
        payload.provider_name = "provider_a";
        payload.enqueued_at = std::chrono::steady_clock::now();
        ASSERT_TRUE(pool.InjectDirectTestPayload(std::move(payload), true));
    }

    // Wait until Provider A's circuit breaker trips OPEN.
    const auto open_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < open_deadline &&
           cb_a->GetState() != CircuitState::OPEN) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_EQ(cb_a->GetState(), CircuitState::OPEN);
    EXPECT_EQ(cb_b->GetState(), CircuitState::CLOSED);

    // While Provider A is OPEN, Tenant B (using Provider B) experiences immediate delivery and zero isolation leak.
    const auto b_start = std::chrono::steady_clock::now();
    for (int i = 0; i < 10; ++i) {
        auto payload = MakePayload("healthy-b-" + std::to_string(i), "tenant-b");
        payload.provider_name = "provider_b";
        payload.enqueued_at = std::chrono::steady_clock::now();
        ASSERT_TRUE(pool.InjectDirectTestPayload(std::move(payload), false));
    }
    ASSERT_TRUE(provider_b->WaitForDeliveries(10, std::chrono::seconds(2)));
    const auto b_elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - b_start);
    EXPECT_LT(b_elapsed.count(), 1000);
    EXPECT_EQ(cb_b->GetState(), CircuitState::CLOSED);

    // Keep Provider A down briefly so Tenant A messages hit CB-open deferrals without exhausting max_retries.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Recover Provider A within max_message_age.
    provider_a->SetFailing(false);
    ASSERT_TRUE(provider_a->WaitForDeliveries(10, std::chrono::seconds(8)));

    EXPECT_EQ(provider_a->DeliveredCount(), 10u);
    EXPECT_EQ(provider_b->DeliveredCount(), 10u);
    EXPECT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 0u);
    EXPECT_EQ(cb_a->GetState(), CircuitState::CLOSED);
    EXPECT_EQ(cb_b->GetState(), CircuitState::CLOSED);

    pool.Stop();
}

TEST_F(Sprint3Test, MaxMessageAgeExpiryRoutesToDlqBeforeMaxAttempts) {
    ScopedLogSuppressor log_guard;

    auto provider = std::make_shared<NamedControllableProvider>("age_provider", true);

    WorkerPoolConfig cfg;
    cfg.max_retries = 10; // High attempt limit so max_message_age triggers first
    cfg.retry_base_ms = 25.0;
    cfg.retry_max_ms = 30.0;
    cfg.max_message_age = std::chrono::milliseconds(70);
    cfg.circuit_breaker.failure_threshold = 100; // Keep CB closed

    WorkerPool pool(2, provider, cfg);
    pool.Start();

    auto payload = MakePayload("age-expire-1", "tenant-age");
    payload.enqueued_at = std::chrono::steady_clock::now();
    ASSERT_TRUE(pool.InjectDirectTestPayload(std::move(payload), true));

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline &&
           pool.GetDlqManager().GetTotalRoutedCount() == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    pool.Stop();

    ASSERT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 1u);
    auto entries = pool.GetDlqManager().ReadPersistedEntries();
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_LT(entries[0].attempt_count, cfg.max_retries);
    EXPECT_GE(entries[0].attempt_count, 1);
    EXPECT_EQ(entries[0].error_detail, "Message exceeded max_message_age");
}

TEST_F(Sprint3Test, GracefulShutdownDeadLettersFutureDelayedItemsAndConfirmsDedup) {
    ScopedLogSuppressor log_guard;

    IdempotencyEngine idempotency(
        std::chrono::seconds(30), "127.0.0.1", 6379, RedisFallbackPolicy::FailOpenLRU);

    auto provider = std::make_shared<NamedControllableProvider>("shutdown_delay_provider", true);

    WorkerPoolConfig cfg;
    cfg.max_retries = 5;
    cfg.retry_base_ms = 5000.0; // Schedule first retry 5s in the future
    cfg.retry_max_ms = 5000.0;
    cfg.max_message_age = std::chrono::seconds(30);
    cfg.circuit_breaker.failure_threshold = 100;
    cfg.idempotency_engine = &idempotency;
    cfg.confirm_ttl = std::chrono::seconds(86400);

    auto payload = MakePayload("shutdown-delay-1", "tenant-shutdown-delay");
    payload.idempotency_key = "step6-shutdown-delay-key";
    payload.dedup_key = idempotency.BuildDedupKey(payload);
    payload.enqueued_at = std::chrono::steady_clock::now();

    idempotency.DeleteKeyForTesting(payload.dedup_key);
    ASSERT_EQ(idempotency.Reserve(payload.dedup_key, payload.tenant_id, payload.dedup_token),
              ReserveResult::RESERVED_VALUE);

    {
        WorkerPool pool(2, provider, cfg);
        pool.Start();
        ASSERT_TRUE(pool.InjectDirectTestPayload(payload, true));

        // Wait for the initial send failure so the payload enters delay_heap_ with a ~5s due_time.
        ASSERT_TRUE(provider->WaitForCalls(1, std::chrono::seconds(2)));
        std::this_thread::sleep_for(std::chrono::milliseconds(30));

        // Immediate graceful shutdown must stop & drain delay scheduler first,
        // dead-lettering the future delayed item and confirming its dedup key as terminal ("done").
        pool.GracefulShutdown(std::chrono::seconds(0));

        EXPECT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 1u);
        auto entries = pool.GetDlqManager().ReadPersistedEntries();
        ASSERT_EQ(entries.size(), 1u);
        EXPECT_EQ(entries[0].payload.tenant_id, "tenant-shutdown-delay");
        EXPECT_EQ(entries[0].payload.idempotency_key, "step6-shutdown-delay-key");
    }

    if (idempotency.IsRedisHealthy()) {
        auto val = idempotency.GetValueForTesting(payload.dedup_key);
        ASSERT_TRUE(val.has_value());
        EXPECT_EQ(*val, "done");
    } else {
        EXPECT_EQ(idempotency.Reserve(payload.dedup_key, payload.tenant_id), ReserveResult::DUPLICATE_VALUE);
    }

    idempotency.DeleteKeyForTesting(payload.dedup_key);
}

namespace {

class ThrowingProvider : public NotificationProvider {
public:
    std::string Name() const override { return "throwing_provider"; }

    bool Send(const NotificationPayload&) override {
        calls_.fetch_add(1, std::memory_order_relaxed);
        if (always_throw_.load(std::memory_order_acquire)) {
            {
                std::lock_guard<std::mutex> lock(cv_mutex_);
                cv_.notify_all();
            }
            throw std::runtime_error("simulated provider failure");
        }

        int rem = throw_remaining_.load(std::memory_order_acquire);
        while (rem > 0 && !throw_remaining_.compare_exchange_weak(
                              rem, rem - 1, std::memory_order_acq_rel)) {
        }
        if (rem > 0) {
            {
                std::lock_guard<std::mutex> lock(cv_mutex_);
                cv_.notify_all();
            }
            throw 42;
        }

        {
            std::lock_guard<std::mutex> lock(cv_mutex_);
            ++delivered_count_;
            cv_.notify_all();
        }
        return true;
    }

    void SetAlwaysThrow(bool always_throw) {
        always_throw_.store(always_throw, std::memory_order_release);
    }

    void SetThrowRemaining(int count) {
        throw_remaining_.store(count, std::memory_order_release);
    }

    int CallCount() const {
        return calls_.load(std::memory_order_relaxed);
    }

    size_t DeliveredCount() const {
        std::lock_guard<std::mutex> lock(cv_mutex_);
        return delivered_count_;
    }

    bool WaitForCalls(int target, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(cv_mutex_);
        return cv_.wait_for(lock, timeout, [&]() {
            return calls_.load(std::memory_order_relaxed) >= target;
        });
    }

    bool WaitForDeliveries(size_t target, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(cv_mutex_);
        return cv_.wait_for(lock, timeout, [&]() {
            return delivered_count_ >= target;
        });
    }

private:
    std::atomic<bool> always_throw_{false};
    std::atomic<int> throw_remaining_{0};
    std::atomic<int> calls_{0};
    mutable std::mutex cv_mutex_;
    std::condition_variable cv_;
    size_t delivered_count_{0};
};

} // namespace

TEST_F(Sprint3Test, ThrowingProviderRecordsFailureAndDoesNotCrashOrWedgeHalfOpen) {
    ScopedLogSuppressor log_guard;

    auto provider = std::make_shared<ThrowingProvider>();
    provider->SetAlwaysThrow(true);

    WorkerPoolConfig cfg;
    cfg.max_retries = 2;
    cfg.retry_base_ms = 5.0;
    cfg.retry_max_ms = 10.0;
    cfg.max_message_age = std::chrono::seconds(10);
    cfg.circuit_breaker.failure_threshold = 2;
    cfg.circuit_breaker.open_duration = std::chrono::milliseconds(50);
    cfg.circuit_breaker.half_open_max_probes = 1;

    // Single worker verifies the surviving thread continues processing after exceptions.
    WorkerPool pool(1, provider, cfg);
    pool.Start();

    auto cb = pool.GetCircuitBreakerRegistry().GetOrCreate(provider->Name(), "SMS");

    // 1. std::exception throws must not crash the worker, must record failures on the breaker
    //    (tripping CLOSED -> OPEN), and must route to DLQ after max_retries.
    ASSERT_TRUE(pool.InjectDirectTestPayload(MakePayload("throw-dlq-1", "tenant-throw"), true));

    const auto dlq_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < dlq_deadline &&
           pool.GetDlqManager().GetTotalRoutedCount() < 1) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    ASSERT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 1u);
    EXPECT_EQ(provider->CallCount(), 2);
    EXPECT_EQ(cb->GetState(), CircuitState::OPEN);
    EXPECT_EQ(MetricsEngine::Instance().GetDlqCount("tenant-throw", "TRANSIENT_HTTP_5XX"), 1u);

    // 2. After OPEN duration expires, a HALF_OPEN probe throwing a non-std::exception must
    //    reopen the breaker rather than leaving half_open_probes_in_flight wedged at 1/1.
    //    Once the provider recovers, the retried payload must probe HALF_OPEN -> CLOSED and deliver.
    std::this_thread::sleep_for(cfg.circuit_breaker.open_duration + std::chrono::milliseconds(40));
    provider->SetThrowRemaining(1);
    provider->SetAlwaysThrow(false);

    ASSERT_TRUE(pool.InjectDirectTestPayload(MakePayload("throw-recover-2", "tenant-throw"), true));
    ASSERT_TRUE(provider->WaitForCalls(3, std::chrono::seconds(3)));
    ASSERT_TRUE(provider->WaitForDeliveries(1, std::chrono::seconds(5)));

    pool.GracefulShutdown(std::chrono::seconds(3));

    EXPECT_EQ(provider->CallCount(), 4);
    EXPECT_EQ(provider->DeliveredCount(), 1u);
    EXPECT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 1u);
    EXPECT_EQ(cb->GetState(), CircuitState::CLOSED);
    EXPECT_EQ(pool.GetTotalQueueDepth(), 0u);
}
