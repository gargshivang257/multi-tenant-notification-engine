#include <gtest/gtest.h>
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "providers/MockProvider.hpp"
#include "worker/WorkerPool.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <memory>
#include <numeric>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

class ScopedMetricsLogSuppressor {
public:
    ScopedMetricsLogSuppressor() : prev_(SafeLogger::Instance().IsEnabled()) {
        SafeLogger::Instance().SetEnabled(false);
    }
    ~ScopedMetricsLogSuppressor() {
        SafeLogger::Instance().SetEnabled(prev_);
    }
private:
    bool prev_;
};

NotificationPayload MakeTelemetryPayload(const std::string& id,
                                           const std::string& tenant = "tenant-telemetry") {
    return NotificationPayload{
        id,
        tenant,
        "+15555550100",
        "SMS",
        "Telemetry test notification body",
        0,
        std::chrono::steady_clock::now()
    };
}

} // namespace

class MetricsTest : public ::testing::Test {
protected:
    void SetUp() override {
        MetricsEngine::Instance().ResetForTesting();
    }
};

TEST_F(MetricsTest, ConcurrentLatencyAccumulationNoLostUpdates) {
    constexpr int kThreads = 8;
    constexpr int kSamplesPerThread = 2500;
    constexpr double kLatencyPerSample = 0.001; // 1 ms

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < kSamplesPerThread; ++i) {
                MetricsEngine::Instance().RecordDeliveryLatency(kLatencyPerSample);
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }

    uint64_t expected_samples = static_cast<uint64_t>(kThreads) * kSamplesPerThread;
    double expected_total = static_cast<double>(expected_samples) * kLatencyPerSample;

    EXPECT_EQ(MetricsEngine::Instance().GetLatencySampleCount(), expected_samples);
    EXPECT_NEAR(MetricsEngine::Instance().GetTotalDeliveryLatency(), expected_total, 1e-6);
    EXPECT_NEAR(MetricsEngine::Instance().GetAverageDeliveryLatency(), kLatencyPerSample, 1e-9);
}

TEST_F(MetricsTest, DynamicUnknownTenantIsolation) {
    MetricsEngine::Instance().IncrementIngestionCount("tenant-alpha", 200);
    MetricsEngine::Instance().IncrementIngestionCount("tenant-unknown-xyz", 200);
    MetricsEngine::Instance().IncrementIngestionCount("tenant-unknown-xyz", 429);
    MetricsEngine::Instance().IncrementIngestionCount("tenant-custom-99", 503);

    EXPECT_EQ(MetricsEngine::Instance().GetIngestionCount("tenant-alpha", 200), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetIngestionCount("tenant-alpha", 429), 0u);
    EXPECT_EQ(MetricsEngine::Instance().GetIngestionCount("tenant-unknown-xyz", 200), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetIngestionCount("tenant-unknown-xyz", 429), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetIngestionCount("tenant-custom-99", 503), 1u);
    EXPECT_EQ(MetricsEngine::Instance().GetRedisDownCount(), 1u);

    std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
    EXPECT_NE(prom.find("tenant=\"tenant-unknown-xyz\""), std::string::npos);
    EXPECT_NE(prom.find("tenant=\"tenant-custom-99\""), std::string::npos);
    EXPECT_NE(prom.find("notification_idempotency_redis_down_total 1"), std::string::npos);
}

TEST_F(MetricsTest, ConcurrentDynamicTenantsRespectMaxCap) {
    constexpr int kThreads = 4;
    constexpr int kTenantsPerThread = 400; // 1600 > MAX_TENANTS (1024)

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([t]() {
            for (int i = 0; i < kTenantsPerThread; ++i) {
                std::string tenant = "dyn-tenant-" + std::to_string(t) + "-" + std::to_string(i);
                MetricsEngine::Instance().IncrementIngestionCount(tenant, 200);
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }

    EXPECT_LE(MetricsEngine::Instance().GetTenantCount(), MetricsEngine::MAX_TENANTS);
}

TEST_F(MetricsTest, QueueDepthGaugeRisesOnPushAndReturnsToZeroAfterDrainAndDelivery) {
    ScopedMetricsLogSuppressor log_guard;

    // 1. Verify queue_depth rises on push and returns to 0 after delivery.
    {
        auto provider = std::make_shared<MockProvider>(false, 0.0, 0.0);
        WorkerPoolConfig cfg;
        cfg.deque_capacity = 32;
        WorkerPool pool(2, provider, cfg);

        EXPECT_EQ(MetricsEngine::Instance().GetQueueDepth(), 0);
        EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find("queue_depth 0"),
                  std::string::npos);

        for (int i = 0; i < 5; ++i) {
            ASSERT_TRUE(pool.EnqueuePayload(MakeTelemetryPayload("qd-deliv-" + std::to_string(i)), true));
        }
        EXPECT_EQ(MetricsEngine::Instance().GetQueueDepth(), 5);
        EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find("queue_depth 5"),
                  std::string::npos);

        pool.Start();
        pool.GracefulShutdown(std::chrono::seconds(3));

        EXPECT_EQ(provider->GetProcessedCount(), 5u);
        EXPECT_EQ(MetricsEngine::Instance().GetQueueDepth(), 0);
        EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find("queue_depth 0"),
                  std::string::npos);
    }

    // 2. Verify queue_depth returns to 0 after shutdown drain (without starting workers).
    {
        auto provider = std::make_shared<MockProvider>(false, 0.0, 0.0);
        WorkerPoolConfig cfg;
        cfg.deque_capacity = 32;
        WorkerPool pool(2, provider, cfg);

        for (int i = 0; i < 4; ++i) {
            ASSERT_TRUE(pool.EnqueuePayload(MakeTelemetryPayload("qd-drain-" + std::to_string(i)), true));
        }
        EXPECT_EQ(MetricsEngine::Instance().GetQueueDepth(), 4);

        pool.GracefulShutdown(std::chrono::seconds(0));
        EXPECT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 4u);
        EXPECT_EQ(MetricsEngine::Instance().GetQueueDepth(), 0);
        EXPECT_NE(MetricsEngine::Instance().GeneratePrometheusFormat().find("queue_depth 0"),
                  std::string::npos);
    }
}

TEST_F(MetricsTest, DispatchLatencyHistogramRecordsRealNonZeroBucketsCountAndSum) {
    ScopedMetricsLogSuppressor log_guard;

    auto provider = std::make_shared<MockProvider>(false, 8.0, 2.0); // [6ms, 10ms]
    WorkerPoolConfig cfg;
    cfg.deque_capacity = 32;
    WorkerPool pool(2, provider, cfg);
    pool.Start();

    constexpr int kMessages = 5;
    for (int i = 0; i < kMessages; ++i) {
        ASSERT_TRUE(pool.EnqueuePayload(MakeTelemetryPayload("hist-" + std::to_string(i)), true));
    }

    pool.GracefulShutdown(std::chrono::seconds(5));

    ASSERT_EQ(provider->GetProcessedCount(), static_cast<uint64_t>(kMessages));
    ASSERT_EQ(MetricsEngine::Instance().GetLatencySampleCount(), static_cast<uint64_t>(kMessages));
    EXPECT_GT(MetricsEngine::Instance().GetTotalDeliveryLatency(), 0.025);

    const std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
    EXPECT_NE(prom.find("# TYPE notification_delivery_latency_seconds histogram"), std::string::npos);
    EXPECT_NE(prom.find("notification_delivery_latency_seconds_count 5"), std::string::npos);
    EXPECT_NE(prom.find("notification_delivery_latency_seconds_bucket{le=\"+Inf\"} 5"), std::string::npos);
    EXPECT_NE(prom.find("notification_delivery_latency_seconds_bucket{le=\"0.001\"} 0"), std::string::npos);

    std::istringstream iss(prom);
    std::string line;
    uint64_t prev_bucket_count = 0;
    size_t bucket_lines = 0;
    double parsed_sum = 0.0;
    bool found_sum = false;
    while (std::getline(iss, line)) {
        if (line.rfind("notification_delivery_latency_seconds_bucket{", 0) == 0) {
            const auto pos = line.rfind(' ');
            ASSERT_NE(pos, std::string::npos);
            const uint64_t count = std::stoull(line.substr(pos + 1));
            EXPECT_GE(count, prev_bucket_count);
            prev_bucket_count = count;
            ++bucket_lines;
        } else if (line.rfind("notification_delivery_latency_seconds_sum ", 0) == 0) {
            parsed_sum = std::stod(line.substr(std::string("notification_delivery_latency_seconds_sum ").size()));
            found_sum = true;
        }
    }
    EXPECT_EQ(bucket_lines, MetricsEngine::LATENCY_BUCKET_BOUNDS.size() + 1);
    EXPECT_EQ(prev_bucket_count, static_cast<uint64_t>(kMessages));
    EXPECT_TRUE(found_sum);
    EXPECT_GT(parsed_sum, 0.025);
}

TEST_F(MetricsTest, MockProviderLatencyDistributionRespectsConfiguredJitter) {
    ScopedMetricsLogSuppressor log_guard;

    // Default 0ms latency should execute immediately without sleeping.
    MockProvider fast_provider;
    const auto fast_start = std::chrono::steady_clock::now();
    for (int i = 0; i < 20; ++i) {
        EXPECT_TRUE(fast_provider.Send(MakeTelemetryPayload("fast-" + std::to_string(i))));
    }
    const auto fast_ms = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - fast_start).count();
    EXPECT_EQ(fast_provider.GetProcessedCount(), 20u);
    EXPECT_LT(fast_ms, 200.0);

    // Configured 12ms +/- 6ms jittered sleep -> samples in [6ms, 18ms].
    MockProvider jitter_provider(false, 12.0, 6.0);
    std::vector<double> samples_ms;
    constexpr int kSamples = 15;
    samples_ms.reserve(kSamples);

    for (int i = 0; i < kSamples; ++i) {
        const auto t0 = std::chrono::steady_clock::now();
        EXPECT_TRUE(jitter_provider.Send(MakeTelemetryPayload("jitter-" + std::to_string(i))));
        const double elapsed_ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - t0).count();
        samples_ms.push_back(elapsed_ms);
        EXPECT_GE(elapsed_ms, 5.5);
    }

    const auto [min_it, max_it] = std::minmax_element(samples_ms.begin(), samples_ms.end());
    const double sum_ms = std::accumulate(samples_ms.begin(), samples_ms.end(), 0.0);
    const double avg_ms = sum_ms / static_cast<double>(samples_ms.size());

    EXPECT_GT(*max_it - *min_it, 1.0);
    EXPECT_GE(avg_ms, 6.0);
    EXPECT_LE(avg_ms, 30.0);
}

TEST_F(MetricsTest, IdempotencyOwnershipLostCounterExposedInPrometheusAndReset) {
    EXPECT_EQ(MetricsEngine::Instance().GetIdempotencyOwnershipLostCount(), 0u);
    MetricsEngine::Instance().IncrementIdempotencyOwnershipLost();
    MetricsEngine::Instance().IncrementIdempotencyOwnershipLost();
    EXPECT_EQ(MetricsEngine::Instance().GetIdempotencyOwnershipLostCount(), 2u);

    const std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
    EXPECT_NE(prom.find("# HELP notification_idempotency_ownership_lost_total "), std::string::npos);
    EXPECT_NE(prom.find("# TYPE notification_idempotency_ownership_lost_total counter"), std::string::npos);
    EXPECT_NE(prom.find("notification_idempotency_ownership_lost_total 2"), std::string::npos);

    MetricsEngine::Instance().ResetForTesting();
    EXPECT_EQ(MetricsEngine::Instance().GetIdempotencyOwnershipLostCount(), 0u);
}
