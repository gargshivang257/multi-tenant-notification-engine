#include "gateway/NotificationGateway.hpp"
#include "gateway/MetricsEngine.hpp"
#include <utility>

NotificationGateway::NotificationGateway(GatewayConfig config,
                                         IdempotencyEngine& idempotency,
                                         ShardedRateLimiter& rate_limiter,
                                         WorkerPool& worker_pool)
    : config_(config),
      idempotency_(idempotency),
      rate_limiter_(rate_limiter),
      worker_pool_(worker_pool) {
    ValidateGatewayConfig(config_);
    if (idempotency_.LeaseMaxHold() < config_.max_message_age + config_.max_attempt_timeout) {
        throw std::invalid_argument(
            "Invalid GatewayConfig: IdempotencyEngine lease max_hold must be >= "
            "max_message_age + max_attempt_timeout");
    }
}

SubmitStatus NotificationGateway::Submit(NotificationPayload payload, bool is_critical) {
    // 1. Backpressure check
    if (worker_pool_.IsBackpressured()) [[unlikely]] {
        MetricsEngine::Instance().IncrementBackpressureDrops(payload.tenant_id);
        return SubmitStatus::BACKPRESSURE_DROPPED;
    }

    // 2. Per-tenant rate limit (rejected requests do not touch Redis)
    if (!rate_limiter_.AllowRequest(payload.tenant_id)) {
        MetricsEngine::Instance().IncrementIngestionCount(payload.tenant_id, 429);
        return SubmitStatus::RATE_LIMITED;
    }

    // 3. Reserve idempotency key (SET <key> reserved:<token> NX EX <reserve_ttl>)
    const std::string dedup_key = idempotency_.BuildDedupKey(payload);
    payload.dedup_key = dedup_key;
    const ReserveResult reserve_res =
        idempotency_.Reserve(dedup_key, payload.tenant_id, payload.dedup_token);
    if (reserve_res == ReserveResult::DUPLICATE_VALUE) {
        MetricsEngine::Instance().IncrementIngestionCount(payload.tenant_id, 409);
        return SubmitStatus::DUPLICATE_VALUE;
    }
    if (reserve_res == ReserveResult::UNAVAILABLE) {
        return SubmitStatus::IDEMPOTENCY_UNAVAILABLE;
    }

    if (after_reserve_hook_) {
        after_reserve_hook_();
    }

    // 4. Enqueue; on failure immediately release if still owner so retries are not blocked
    const std::string tenant_id = payload.tenant_id;
    const std::string dedup_token = payload.dedup_token;
    if (!worker_pool_.EnqueuePayload(std::move(payload), is_critical)) [[unlikely]] {
        idempotency_.ReleaseIfOwner(dedup_key, dedup_token);
        return SubmitStatus::BACKPRESSURE_DROPPED;
    }

    MetricsEngine::Instance().IncrementIngestionCount(tenant_id, 200);
    return SubmitStatus::ACCEPTED;
}
