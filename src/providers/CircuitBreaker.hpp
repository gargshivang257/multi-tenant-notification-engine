#ifndef CIRCUIT_BREAKER_HPP
#define CIRCUIT_BREAKER_HPP

#include <chrono>
#include <cstddef>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>

enum class CircuitState : int {
    CLOSED = 0,
    OPEN = 1,
    HALF_OPEN = 2
};

struct CircuitBreakerConfig {
    size_t failure_threshold{5};
    std::chrono::milliseconds open_duration{std::chrono::seconds(30)};
    size_t half_open_max_probes{3};
};

class CircuitBreaker {
public:
    CircuitBreaker(std::string provider,
                   std::string channel,
                   CircuitBreakerConfig config = {});

    bool AllowRequest();
    void RecordSuccess();
    void RecordFailure();

    CircuitState GetState() const;
    size_t GetConsecutiveFailures() const;
    std::chrono::milliseconds TimeUntilHalfOpen() const;

    const std::string& Provider() const noexcept { return provider_; }
    const std::string& Channel() const noexcept { return channel_; }

private:
    void EmitStateMetric(CircuitState state) const;

    std::string provider_;
    std::string channel_;
    CircuitBreakerConfig config_;

    mutable std::mutex mutex_;
    CircuitState state_{CircuitState::CLOSED};
    size_t consecutive_failures_{0};
    size_t half_open_probes_in_flight_{0};
    size_t half_open_successes_{0};
    std::chrono::steady_clock::time_point opened_at_{};
};

class CircuitBreakerRegistry {
public:
    explicit CircuitBreakerRegistry(CircuitBreakerConfig default_config = {})
        : default_config_(default_config) {}

    std::shared_ptr<CircuitBreaker> GetOrCreate(std::string_view provider, std::string_view channel);

private:
    CircuitBreakerConfig default_config_;
    mutable std::shared_mutex mutex_;
    std::unordered_map<std::string, std::shared_ptr<CircuitBreaker>> breakers_;
};

#endif
