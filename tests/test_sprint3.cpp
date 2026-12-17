#include <gtest/gtest.h>
#include "gateway/MetricsEngine.hpp"
#include "providers/CircuitBreaker.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/DlqManager.hpp"
#include "worker/WorkerPool.hpp"

#include <atomic>
#include <chrono>
#include <memory>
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
