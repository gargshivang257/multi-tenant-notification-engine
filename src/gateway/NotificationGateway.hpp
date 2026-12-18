#ifndef NOTIFICATION_GATEWAY_HPP
#define NOTIFICATION_GATEWAY_HPP

#include <chrono>
#include <functional>
#include <stdexcept>
#include <string>

#include "gateway/IdempotencyEngine.hpp"
#include "gateway/NotificationPayload.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "worker/WorkerPool.hpp"

struct GatewayConfig {
    std::chrono::seconds reserve_ttl{300};
    std::chrono::seconds max_message_age{60};
    std::chrono::seconds max_attempt_timeout{30};
    std::chrono::seconds confirm_ttl{86400};
    std::chrono::seconds lease_max_hold{300};
};

inline void ValidateGatewayConfig(const GatewayConfig& cfg) {
    if (cfg.reserve_ttl <= std::chrono::seconds{0} ||
        cfg.max_message_age < std::chrono::seconds{0} ||
        cfg.max_attempt_timeout < std::chrono::seconds{0} ||
        cfg.confirm_ttl <= std::chrono::seconds{0}) {
        throw std::invalid_argument(
            "Invalid GatewayConfig: TTL and timeout durations must be positive/non-negative");
    }
    if (cfg.reserve_ttl <= cfg.max_message_age + cfg.max_attempt_timeout) {
        throw std::invalid_argument(
            "Invalid GatewayConfig: reserve_ttl must be strictly greater than "
            "max_message_age + max_attempt_timeout");
    }
    if (cfg.lease_max_hold < cfg.max_message_age + cfg.max_attempt_timeout) {
        throw std::invalid_argument(
            "Invalid GatewayConfig: lease_max_hold must be >= "
            "max_message_age + max_attempt_timeout");
    }
}

enum class SubmitStatus {
    ACCEPTED,
    RATE_LIMITED,
    DUPLICATE_VALUE,
    BACKPRESSURE_DROPPED,
    IDEMPOTENCY_UNAVAILABLE
};

class NotificationGateway {
public:
    NotificationGateway(GatewayConfig config,
                        IdempotencyEngine& idempotency,
                        ShardedRateLimiter& rate_limiter,
                        WorkerPool& worker_pool);

    SubmitStatus Submit(NotificationPayload payload, bool is_critical = false);

    // Optional test hook invoked after Reserve succeeds and before EnqueuePayload.
    void SetAfterReserveHookForTesting(std::function<void()> hook) {
        after_reserve_hook_ = std::move(hook);
    }

    const GatewayConfig& Config() const noexcept { return config_; }

private:
    GatewayConfig config_;
    IdempotencyEngine& idempotency_;
    ShardedRateLimiter& rate_limiter_;
    WorkerPool& worker_pool_;
    std::function<void()> after_reserve_hook_;
};

#endif
