#include "providers/CircuitBreaker.hpp"
#include "gateway/MetricsEngine.hpp"

CircuitBreaker::CircuitBreaker(std::string provider,
                               std::string channel,
                               CircuitBreakerConfig config)
    : provider_(std::move(provider)),
      channel_(std::move(channel)),
      config_(config) {
    if (config_.failure_threshold == 0) {
        config_.failure_threshold = 1;
    }
    if (config_.half_open_max_probes == 0) {
        config_.half_open_max_probes = 1;
    }
    EmitStateMetric(CircuitState::CLOSED);
}

bool CircuitBreaker::AllowRequest() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == CircuitState::CLOSED) {
        return true;
    }

    if (state_ == CircuitState::OPEN) {
        auto elapsed = std::chrono::steady_clock::now() - opened_at_;
        if (elapsed >= config_.open_duration) {
            state_ = CircuitState::HALF_OPEN;
            half_open_probes_in_flight_ = 1;
            half_open_successes_ = 0;
            EmitStateMetric(CircuitState::HALF_OPEN);
            return true;
        }
        return false;
    }

    // HALF_OPEN: allow up to half_open_max_probes total probes (in-flight + succeeded)
    if ((half_open_probes_in_flight_ + half_open_successes_) < config_.half_open_max_probes) {
        ++half_open_probes_in_flight_;
        return true;
    }
    return false;
}

void CircuitBreaker::RecordSuccess() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == CircuitState::CLOSED) {
        consecutive_failures_ = 0;
        return;
    }

    if (state_ == CircuitState::HALF_OPEN) {
        if (half_open_probes_in_flight_ > 0) {
            --half_open_probes_in_flight_;
        }
        ++half_open_successes_;
        if (half_open_successes_ >= config_.half_open_max_probes) {
            state_ = CircuitState::CLOSED;
            consecutive_failures_ = 0;
            half_open_probes_in_flight_ = 0;
            half_open_successes_ = 0;
            EmitStateMetric(CircuitState::CLOSED);
        }
    }
}

void CircuitBreaker::RecordFailure() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == CircuitState::CLOSED) {
        ++consecutive_failures_;
        if (consecutive_failures_ >= config_.failure_threshold) {
            state_ = CircuitState::OPEN;
            opened_at_ = std::chrono::steady_clock::now();
            EmitStateMetric(CircuitState::OPEN);
        }
        return;
    }

    if (state_ == CircuitState::HALF_OPEN) {
        state_ = CircuitState::OPEN;
        opened_at_ = std::chrono::steady_clock::now();
        half_open_probes_in_flight_ = 0;
        half_open_successes_ = 0;
        EmitStateMetric(CircuitState::OPEN);
    }
}

CircuitState CircuitBreaker::GetState() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

size_t CircuitBreaker::GetConsecutiveFailures() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return consecutive_failures_;
}

std::chrono::milliseconds CircuitBreaker::TimeUntilHalfOpen() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != CircuitState::OPEN) {
        return std::chrono::milliseconds(0);
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - opened_at_);
    if (elapsed >= config_.open_duration) {
        return std::chrono::milliseconds(0);
    }
    return config_.open_duration - elapsed;
}

void CircuitBreaker::EmitStateMetric(CircuitState state) const {
    if (!provider_.empty() || !channel_.empty()) {
        MetricsEngine::Instance().SetCircuitBreakerState(
            provider_, channel_, static_cast<int>(state));
    }
}

std::shared_ptr<CircuitBreaker> CircuitBreakerRegistry::GetOrCreate(
    std::string_view provider, std::string_view channel) {
    std::string key;
    key.reserve(provider.size() + 1 + channel.size());
    key.append(provider);
    key.push_back('|');
    key.append(channel);

    {
        std::shared_lock<std::shared_mutex> read_lock(mutex_);
        auto it = breakers_.find(key);
        if (it != breakers_.end()) [[likely]] {
            return it->second;
        }
    }

    std::unique_lock<std::shared_mutex> write_lock(mutex_);
    auto it = breakers_.find(key);
    if (it != breakers_.end()) {
        return it->second;
    }

    auto breaker = std::make_shared<CircuitBreaker>(
        std::string(provider), std::string(channel), default_config_);
    breakers_.emplace(std::move(key), breaker);
    return breaker;
}
