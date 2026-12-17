#ifndef MOCK_PROVIDER_HPP
#define MOCK_PROVIDER_HPP

#include "providers/NotificationProvider.hpp"
#include <atomic>
#include <cstdint>
#include <string>

struct MockProviderConfig {
    bool simulate_network_failure{false};
    double mean_latency_ms{0.0};
    double jitter_ms{0.0};
};

class MockProvider : public NotificationProvider {
public:
    explicit MockProvider(bool simulate_network_failure = false,
                          double mean_latency_ms = 0.0,
                          double jitter_ms = 0.0)
        : fail_mode_(simulate_network_failure),
          mean_latency_ms_(mean_latency_ms),
          jitter_ms_(jitter_ms) {}

    explicit MockProvider(MockProviderConfig config)
        : fail_mode_(config.simulate_network_failure),
          mean_latency_ms_(config.mean_latency_ms),
          jitter_ms_(config.jitter_ms) {}

    ~MockProvider() override = default;

    std::string Name() const override { return "mock_provider"; }
    bool Send(const NotificationPayload& payload) override;

    uint64_t GetProcessedCount() const {
        return total_attempts_processed_.load(std::memory_order_relaxed);
    }

    void SetFailMode(bool fail) {
        fail_mode_.store(fail, std::memory_order_relaxed);
    }

    void SetLatencyDistribution(double mean_latency_ms, double jitter_ms) {
        mean_latency_ms_.store(mean_latency_ms, std::memory_order_relaxed);
        jitter_ms_.store(jitter_ms, std::memory_order_relaxed);
    }

private:
    std::atomic<bool> fail_mode_;
    std::atomic<double> mean_latency_ms_{0.0};
    std::atomic<double> jitter_ms_{0.0};
    std::atomic<uint64_t> total_attempts_processed_{0};
};

#endif
