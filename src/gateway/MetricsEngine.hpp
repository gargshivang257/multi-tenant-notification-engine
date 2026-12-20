#ifndef METRICS_ENGINE_HPP
#define METRICS_ENGINE_HPP

#include <array>
#include <string>
#include <atomic>
#include <unordered_map>
#include <memory>
#include <shared_mutex>
#include <mutex>
#include <vector>
#include <iostream>
#include <sstream>

class MetricsEngine {
public:
    static constexpr size_t MAX_TENANTS = 1024;
    static constexpr std::array<double, 14> LATENCY_BUCKET_BOUNDS{
        0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05,
        0.1,    0.25,   0.5,   1.0,   2.5,  5.0,   10.0
    };

    struct alignas(64) TenantCounters {
        std::atomic<uint64_t> success{0};
        std::atomic<uint64_t> duplicate{0};
        std::atomic<uint64_t> ratelimit{0};
        std::atomic<uint64_t> failure{0};
        std::atomic<uint64_t> redis_down{0};
        std::atomic<uint64_t> backpressure_drops{0};
    };

    struct CircuitBreakerMetric {
        std::string provider;
        std::string channel;
        std::atomic<int> state{0};
    };

    struct DlqMetric {
        std::string tenant;
        std::string error_category;
        std::atomic<uint64_t> count{0};
    };

    static MetricsEngine& Instance() {
        static MetricsEngine instance;
        return instance;
    }

    void IncrementIngestionCount(const std::string& tenant_id, int status_code) {
        TenantCounters* counters = GetOrCreateTenantCounters(tenant_id);

        if (status_code >= 200 && status_code < 300) [[likely]] {
            counters->success.fetch_add(1, std::memory_order_relaxed);
        } else if (status_code == 409) {
            counters->duplicate.fetch_add(1, std::memory_order_relaxed);
        } else if (status_code == 429) {
            counters->ratelimit.fetch_add(1, std::memory_order_relaxed);
        } else if (status_code == 503) [[unlikely]] {
            counters->redis_down.fetch_add(1, std::memory_order_relaxed);
            redis_down_total_.fetch_add(1, std::memory_order_relaxed);
        } else {
            counters->failure.fetch_add(1, std::memory_order_relaxed);
        }
    }

    void IncrementRedisDownCount(const std::string& tenant_id = "") {
        if (!tenant_id.empty()) {
            TenantCounters* counters = GetOrCreateTenantCounters(tenant_id);
            counters->redis_down.fetch_add(1, std::memory_order_relaxed);
        }
        redis_down_total_.fetch_add(1, std::memory_order_relaxed);
    }

    void IncrementBackpressureDrops(const std::string& tenant_id) {
        TenantCounters* counters = GetOrCreateTenantCounters(tenant_id);
        counters->backpressure_drops.fetch_add(1, std::memory_order_relaxed);
    }

    uint64_t GetBackpressureDrops(const std::string& tenant_id) const {
        std::shared_lock<std::shared_mutex> lock(tenant_mutex_);
        auto it = tenant_metrics_.find(tenant_id);
        if (it == tenant_metrics_.end()) {
            return 0;
        }
        return it->second->backpressure_drops.load(std::memory_order_relaxed);
    }

    void SetCircuitBreakerState(const std::string& provider, const std::string& channel, int state) {
        std::string key = provider + "|" + channel;
        {
            std::shared_lock<std::shared_mutex> read_lock(cb_mutex_);
            auto it = circuit_breaker_states_.find(key);
            if (it != circuit_breaker_states_.end()) [[likely]] {
                it->second->state.store(state, std::memory_order_relaxed);
                return;
            }
        }
        std::unique_lock<std::shared_mutex> write_lock(cb_mutex_);
        auto it = circuit_breaker_states_.find(key);
        if (it != circuit_breaker_states_.end()) {
            it->second->state.store(state, std::memory_order_relaxed);
            return;
        }
        auto metric = std::make_unique<CircuitBreakerMetric>();
        metric->provider = provider;
        metric->channel = channel;
        metric->state.store(state, std::memory_order_relaxed);
        circuit_breaker_states_.emplace(std::move(key), std::move(metric));
    }

    int GetCircuitBreakerState(const std::string& provider, const std::string& channel) const {
        std::string key = provider + "|" + channel;
        std::shared_lock<std::shared_mutex> lock(cb_mutex_);
        auto it = circuit_breaker_states_.find(key);
        if (it == circuit_breaker_states_.end()) {
            return 0;
        }
        return it->second->state.load(std::memory_order_relaxed);
    }

    void IncrementDlqCount(const std::string& tenant_id, const std::string& error_category) {
        std::string key = tenant_id + "|" + error_category;
        {
            std::shared_lock<std::shared_mutex> read_lock(dlq_mutex_);
            auto it = dlq_metrics_.find(key);
            if (it != dlq_metrics_.end()) [[likely]] {
                it->second->count.fetch_add(1, std::memory_order_relaxed);
                return;
            }
        }
        std::unique_lock<std::shared_mutex> write_lock(dlq_mutex_);
        auto it = dlq_metrics_.find(key);
        if (it != dlq_metrics_.end()) {
            it->second->count.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        auto metric = std::make_unique<DlqMetric>();
        metric->tenant = tenant_id;
        metric->error_category = error_category;
        metric->count.store(1, std::memory_order_relaxed);
        dlq_metrics_.emplace(std::move(key), std::move(metric));
    }

    uint64_t GetDlqCount(const std::string& tenant_id, const std::string& error_category) const {
        std::string key = tenant_id + "|" + error_category;
        std::shared_lock<std::shared_mutex> lock(dlq_mutex_);
        auto it = dlq_metrics_.find(key);
        if (it == dlq_metrics_.end()) {
            return 0;
        }
        return it->second->count.load(std::memory_order_relaxed);
    }

    void IncrementDlqEncryptFailures() noexcept {
        dlq_encrypt_failures_total_.fetch_add(1, std::memory_order_relaxed);
    }
    uint64_t GetDlqEncryptFailuresTotal() const noexcept {
        return dlq_encrypt_failures_total_.load(std::memory_order_relaxed);
    }

    void IncrementDlqRecordTruncated() noexcept {
        dlq_record_truncated_total_.fetch_add(1, std::memory_order_relaxed);
    }
    uint64_t GetDlqRecordTruncatedTotal() const noexcept {
        return dlq_record_truncated_total_.load(std::memory_order_relaxed);
    }

    void UpdateQueueDepth(int64_t current_depth) {
        queue_depth_.store(current_depth, std::memory_order_relaxed);
    }

    void IncrementQueueDepth() {
        queue_depth_.fetch_add(1, std::memory_order_relaxed);
    }

    void DecrementQueueDepth() {
        queue_depth_.fetch_sub(1, std::memory_order_relaxed);
    }

    int64_t GetQueueDepth() const {
        return queue_depth_.load(std::memory_order_relaxed);
    }

    void RecordDeliveryLatency(double seconds) {
        if (seconds < 0.0) {
            seconds = 0.0;
        }
        size_t bucket_idx = LATENCY_BUCKET_BOUNDS.size();
        for (size_t i = 0; i < LATENCY_BUCKET_BOUNDS.size(); ++i) {
            if (seconds <= LATENCY_BUCKET_BOUNDS[i]) {
                bucket_idx = i;
                break;
            }
        }
        latency_buckets_[bucket_idx].fetch_add(1, std::memory_order_relaxed);

        double current_total = total_latency_accumulated_.load(std::memory_order_relaxed);
        while (!total_latency_accumulated_.compare_exchange_weak(
            current_total, current_total + seconds,
            std::memory_order_relaxed, std::memory_order_relaxed)) {
        }
        latency_sample_count_.fetch_add(1, std::memory_order_relaxed);
    }

    uint64_t GetIngestionCount(const std::string& tenant_id, int status_code) const {
        std::shared_lock<std::shared_mutex> lock(tenant_mutex_);
        auto it = tenant_metrics_.find(tenant_id);
        if (it == tenant_metrics_.end()) {
            return 0;
        }
        const auto& c = *it->second;
        if (status_code >= 200 && status_code < 300) return c.success.load(std::memory_order_relaxed);
        if (status_code == 409) return c.duplicate.load(std::memory_order_relaxed);
        if (status_code == 429) return c.ratelimit.load(std::memory_order_relaxed);
        if (status_code == 503) return c.redis_down.load(std::memory_order_relaxed);
        return c.failure.load(std::memory_order_relaxed);
    }

    uint64_t GetRedisDownCount() const {
        return redis_down_total_.load(std::memory_order_relaxed);
    }

    void IncrementIdempotencyOwnershipLost() noexcept {
        idempotency_ownership_lost_total_.fetch_add(1, std::memory_order_relaxed);
    }

    uint64_t GetIdempotencyOwnershipLostCount() const noexcept {
        return idempotency_ownership_lost_total_.load(std::memory_order_relaxed);
    }

    void SetRedisFallbackActive(bool active) noexcept {
        redis_fallback_active_.store(active ? 1 : 0, std::memory_order_relaxed);
    }

    int GetRedisFallbackActive() const noexcept {
        return redis_fallback_active_.load(std::memory_order_relaxed);
    }

    void RecordLeaseRenewal(uint64_t count = 1) noexcept {
        lease_renewals_total_.fetch_add(count, std::memory_order_relaxed);
    }
    uint64_t GetLeaseRenewalsTotal() const noexcept {
        return lease_renewals_total_.load(std::memory_order_relaxed);
    }

    void RecordLeaseLost(uint64_t count = 1) noexcept {
        lease_lost_total_.fetch_add(count, std::memory_order_relaxed);
    }
    uint64_t GetLeaseLostTotal() const noexcept {
        return lease_lost_total_.load(std::memory_order_relaxed);
    }

    void RecordReclaimDeferred(uint64_t count = 1) noexcept {
        reclaim_deferred_total_.fetch_add(count, std::memory_order_relaxed);
    }
    uint64_t GetReclaimDeferredTotal() const noexcept {
        return reclaim_deferred_total_.load(std::memory_order_relaxed);
    }

    uint64_t GetLatencySampleCount() const {
        return latency_sample_count_.load(std::memory_order_relaxed);
    }

    double GetTotalDeliveryLatency() const {
        return total_latency_accumulated_.load(std::memory_order_relaxed);
    }

    double GetAverageDeliveryLatency() const {
        uint64_t samples = latency_sample_count_.load(std::memory_order_relaxed);
        return (samples > 0) ? (total_latency_accumulated_.load(std::memory_order_relaxed) / static_cast<double>(samples)) : 0.0;
    }

    size_t GetTenantCount() const {
        std::shared_lock<std::shared_mutex> lock(tenant_mutex_);
        return tenant_metrics_.size();
    }

    void ResetForTesting() {
        {
            std::unique_lock<std::shared_mutex> lock(tenant_mutex_);
            tenant_metrics_.clear();
            overflow_counters_.success.store(0, std::memory_order_relaxed);
            overflow_counters_.duplicate.store(0, std::memory_order_relaxed);
            overflow_counters_.ratelimit.store(0, std::memory_order_relaxed);
            overflow_counters_.failure.store(0, std::memory_order_relaxed);
            overflow_counters_.redis_down.store(0, std::memory_order_relaxed);
            overflow_counters_.backpressure_drops.store(0, std::memory_order_relaxed);
        }
        {
            std::unique_lock<std::shared_mutex> lock(cb_mutex_);
            circuit_breaker_states_.clear();
        }
        {
            std::unique_lock<std::shared_mutex> lock(dlq_mutex_);
            dlq_metrics_.clear();
        }
        queue_depth_.store(0, std::memory_order_relaxed);
        total_latency_accumulated_.store(0.0, std::memory_order_relaxed);
        latency_sample_count_.store(0, std::memory_order_relaxed);
        for (auto& bucket : latency_buckets_) {
            bucket.store(0, std::memory_order_relaxed);
        }
        redis_down_total_.store(0, std::memory_order_relaxed);
        idempotency_ownership_lost_total_.store(0, std::memory_order_relaxed);
        redis_fallback_active_.store(0, std::memory_order_relaxed);
        lease_renewals_total_.store(0, std::memory_order_relaxed);
        lease_lost_total_.store(0, std::memory_order_relaxed);
        reclaim_deferred_total_.store(0, std::memory_order_relaxed);
        dlq_encrypt_failures_total_.store(0, std::memory_order_relaxed);
        dlq_record_truncated_total_.store(0, std::memory_order_relaxed);
    }

    void DumpMetricsReport() {
        std::cout << "\n=== PRODUCTION METRICS MATRIX SYSTEM REPORT ===\n";
        std::cout << "queue_depth: " << queue_depth_.load() << "\n";
        std::cout << "notification_idempotency_redis_down_total: " << redis_down_total_.load() << "\n";
        std::cout << "notification_idempotency_ownership_lost_total: "
                  << idempotency_ownership_lost_total_.load() << "\n";
        std::cout << "redis_fallback_active: " << redis_fallback_active_.load() << "\n";

        {
            std::shared_lock<std::shared_mutex> lock(tenant_mutex_);
            for (const auto& [tenant, counters] : tenant_metrics_) {
                std::cout << "notification_ingestion_rate_total{tenant=\"" << tenant
                          << "\", status=\"2xx\"}: " << counters->success.load() << "\n";
                std::cout << "notification_ingestion_rate_total{tenant=\"" << tenant
                          << "\", status=\"409\"}: " << counters->duplicate.load() << "\n";
                std::cout << "notification_ingestion_rate_total{tenant=\"" << tenant
                          << "\", status=\"429\"}: " << counters->ratelimit.load() << "\n";
                std::cout << "notification_ingestion_rate_total{tenant=\"" << tenant
                          << "\", status=\"503\"}: " << counters->redis_down.load() << "\n";
                std::cout << "notification_ingestion_rate_total{tenant=\"" << tenant
                          << "\", status=\"5xx\"}: " << counters->failure.load() << "\n";
            }
        }

        std::cout << "dlq_encrypt_failures_total: "
                  << dlq_encrypt_failures_total_.load(std::memory_order_relaxed) << "\n";
        std::cout << "dlq_record_truncated_total: "
                  << dlq_record_truncated_total_.load(std::memory_order_relaxed) << "\n";

        double avg_latency = GetAverageDeliveryLatency();
        std::cout << "notification_delivery_latency_seconds (average): " << avg_latency << "s\n";
        std::cout << "================================================\n\n";
    }

    std::string GeneratePrometheusFormat() {
        std::stringstream ss;

        ss << "# HELP queue_depth Current number of queued messages in engine worker pools.\n"
           << "# TYPE queue_depth gauge\n"
           << "queue_depth " << queue_depth_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP notification_delivery_latency_seconds Dispatch latency from enqueue to provider completion in seconds.\n"
           << "# TYPE notification_delivery_latency_seconds histogram\n";

        uint64_t cumulative_count = 0;
        for (size_t i = 0; i < LATENCY_BUCKET_BOUNDS.size(); ++i) {
            cumulative_count += latency_buckets_[i].load(std::memory_order_relaxed);
            ss << "notification_delivery_latency_seconds_bucket{le=\"" << LATENCY_BUCKET_BOUNDS[i] << "\"} "
               << cumulative_count << "\n";
        }
        cumulative_count += latency_buckets_[LATENCY_BUCKET_BOUNDS.size()].load(std::memory_order_relaxed);
        ss << "notification_delivery_latency_seconds_bucket{le=\"+Inf\"} " << cumulative_count << "\n"
           << "notification_delivery_latency_seconds_sum "
           << total_latency_accumulated_.load(std::memory_order_relaxed) << "\n"
           << "notification_delivery_latency_seconds_count " << cumulative_count << "\n\n";

        ss << "# HELP notification_idempotency_redis_down_total Total requests rejected or fallen back due to Redis unavailability.\n"
           << "# TYPE notification_idempotency_redis_down_total counter\n"
           << "notification_idempotency_redis_down_total " << redis_down_total_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP notification_idempotency_ownership_lost_total Total idempotency confirmations where reservation ownership was lost after TTL expiry.\n"
           << "# TYPE notification_idempotency_ownership_lost_total counter\n"
           << "notification_idempotency_ownership_lost_total "
           << idempotency_ownership_lost_total_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP redis_fallback_active Whether Redis idempotency is currently degraded/in fallback mode (1=active, 0=healthy).\n"
           << "# TYPE redis_fallback_active gauge\n"
           << "redis_fallback_active " << redis_fallback_active_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP notification_lease_renewals_total Total batched lease renewal EVAL commands issued.\n"
           << "# TYPE notification_lease_renewals_total counter\n"
           << "notification_lease_renewals_total " << lease_renewals_total_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP notification_lease_lost_total Total in-flight leases detected as lost during renewal.\n"
           << "# TYPE notification_lease_lost_total counter\n"
           << "notification_lease_lost_total " << lease_lost_total_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP notification_reclaim_deferred_total Total reclaimed stream entries deferred because owner lease is still active.\n"
           << "# TYPE notification_reclaim_deferred_total counter\n"
           << "notification_reclaim_deferred_total " << reclaim_deferred_total_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP notification_ingestion_rate_total Cumulative count of notification events processed.\n"
           << "# TYPE notification_ingestion_rate_total counter\n";

        {
            std::shared_lock<std::shared_mutex> lock(tenant_mutex_);
            for (const auto& [tenant, counters] : tenant_metrics_) {
                ss << "notification_ingestion_rate_total{tenant=\"" << tenant << "\",status=\"200\"} "
                   << counters->success.load(std::memory_order_relaxed) << "\n";
                ss << "notification_ingestion_rate_total{tenant=\"" << tenant << "\",status=\"409\"} "
                   << counters->duplicate.load(std::memory_order_relaxed) << "\n";
                ss << "notification_ingestion_rate_total{tenant=\"" << tenant << "\",status=\"429\"} "
                   << counters->ratelimit.load(std::memory_order_relaxed) << "\n";
                ss << "notification_ingestion_rate_total{tenant=\"" << tenant << "\",status=\"503\"} "
                   << counters->redis_down.load(std::memory_order_relaxed) << "\n";
                ss << "notification_ingestion_rate_total{tenant=\"" << tenant << "\",status=\"500\"} "
                   << counters->failure.load(std::memory_order_relaxed) << "\n";
            }

            ss << "\n# HELP backpressure_drops_total Total payloads shed due to worker queue backpressure.\n"
               << "# TYPE backpressure_drops_total counter\n";
            for (const auto& [tenant, counters] : tenant_metrics_) {
                ss << "backpressure_drops_total{tenant=\"" << tenant << "\"} "
                   << counters->backpressure_drops.load(std::memory_order_relaxed) << "\n";
            }
        }

        {
            std::shared_lock<std::shared_mutex> lock(cb_mutex_);
            ss << "\n# HELP circuit_breaker_state Current circuit breaker state (0=CLOSED, 1=OPEN, 2=HALF_OPEN).\n"
               << "# TYPE circuit_breaker_state gauge\n";
            for (const auto& [key, metric] : circuit_breaker_states_) {
                ss << "circuit_breaker_state{provider=\"" << metric->provider
                   << "\",channel=\"" << metric->channel << "\"} "
                   << metric->state.load(std::memory_order_relaxed) << "\n";
            }
        }

        {
            std::shared_lock<std::shared_mutex> lock(dlq_mutex_);
            ss << "\n# HELP dlq_messages_total Total messages routed to the dead-letter queue.\n"
               << "# TYPE dlq_messages_total counter\n";
            for (const auto& [key, metric] : dlq_metrics_) {
                ss << "dlq_messages_total{tenant=\"" << metric->tenant
                   << "\",error_category=\"" << metric->error_category << "\"} "
                   << metric->count.load(std::memory_order_relaxed) << "\n";
            }
        }

        ss << "\n# HELP dlq_encrypt_failures_total Total DLQ encryption failures that fell back to redacted mode.\n"
           << "# TYPE dlq_encrypt_failures_total counter\n"
           << "dlq_encrypt_failures_total "
           << dlq_encrypt_failures_total_.load(std::memory_order_relaxed) << "\n\n";

        ss << "# HELP dlq_record_truncated_total Total DLQ records with one or more fields truncated to enforce size caps.\n"
           << "# TYPE dlq_record_truncated_total counter\n"
           << "dlq_record_truncated_total "
           << dlq_record_truncated_total_.load(std::memory_order_relaxed) << "\n";

        return ss.str();
    }

private:
    MetricsEngine() = default;

    TenantCounters* GetOrCreateTenantCounters(const std::string& tenant_id) {
        {
            std::shared_lock<std::shared_mutex> read_lock(tenant_mutex_);
            auto it = tenant_metrics_.find(tenant_id);
            if (it != tenant_metrics_.end()) [[likely]] {
                return it->second.get();
            }
        }

        std::unique_lock<std::shared_mutex> write_lock(tenant_mutex_);
        auto it = tenant_metrics_.find(tenant_id);
        if (it != tenant_metrics_.end()) {
            return it->second.get();
        }
        if (tenant_metrics_.size() >= MAX_TENANTS) {
            return &overflow_counters_;
        }
        auto [inserted_it, _] = tenant_metrics_.emplace(tenant_id, std::make_unique<TenantCounters>());
        return inserted_it->second.get();
    }

    mutable std::shared_mutex tenant_mutex_;
    std::unordered_map<std::string, std::unique_ptr<TenantCounters>> tenant_metrics_;
    TenantCounters overflow_counters_;

    mutable std::shared_mutex cb_mutex_;
    std::unordered_map<std::string, std::unique_ptr<CircuitBreakerMetric>> circuit_breaker_states_;

    mutable std::shared_mutex dlq_mutex_;
    std::unordered_map<std::string, std::unique_ptr<DlqMetric>> dlq_metrics_;

    std::atomic<int64_t> queue_depth_{0};
    std::atomic<double> total_latency_accumulated_{0.0};
    std::atomic<uint64_t> latency_sample_count_{0};
    std::array<std::atomic<uint64_t>, LATENCY_BUCKET_BOUNDS.size() + 1> latency_buckets_{};
    std::atomic<uint64_t> redis_down_total_{0};
    std::atomic<uint64_t> idempotency_ownership_lost_total_{0};
    std::atomic<int> redis_fallback_active_{0};
    std::atomic<uint64_t> lease_renewals_total_{0};
    std::atomic<uint64_t> lease_lost_total_{0};
    std::atomic<uint64_t> reclaim_deferred_total_{0};
    std::atomic<uint64_t> dlq_encrypt_failures_total_{0};
    std::atomic<uint64_t> dlq_record_truncated_total_{0};
};

#endif 