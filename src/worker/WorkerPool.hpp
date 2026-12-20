#ifndef WORKER_POOL_HPP
#define WORKER_POOL_HPP

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <queue>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "gateway/IdempotencyEngine.hpp"
#include "gateway/NotificationPayload.hpp"
#include "providers/CircuitBreaker.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/DlqManager.hpp"
#include "worker/WorkQueue.hpp"

struct WorkerPoolConfig {
    int32_t max_retries{3};
    double retry_base_ms{10.0};
    double retry_max_ms{250.0};
    std::chrono::milliseconds max_message_age{std::chrono::minutes(15)};
    CircuitBreakerConfig circuit_breaker{};
    std::string dlq_fallback_path{};
    std::string dlq_redis_host{};
    int dlq_redis_port{0};
    std::string dlq_stream_key{"dlq:notifications"};
    dlq_record::DlqBodyMode dlq_body_mode{dlq_record::DlqBodyMode::REDACTED};
    int64_t dlq_retention_seconds{86400};
    std::shared_ptr<const DlqCrypto> dlq_crypto{nullptr};
    std::function<int64_t()> dlq_now_s{DefaultDlqNowSeconds};
    size_t deque_capacity{1024};
    IdempotencyEngine* idempotency_engine{nullptr};
    std::chrono::seconds confirm_ttl{86400};
};

class WorkerPool {
public:
    static constexpr int32_t MAX_RETRIES = 3;

    explicit WorkerPool(size_t total_threads,
                        std::shared_ptr<NotificationProvider> provider = nullptr,
                        WorkerPoolConfig config = {});
    ~WorkerPool();

    void RegisterProvider(const std::string& name, std::shared_ptr<NotificationProvider> provider);

    void Start();
    void Stop();
    void GracefulShutdown(std::chrono::seconds drain_timeout);

    bool EnqueuePayload(NotificationPayload payload, bool is_critical);

    bool InjectDirectTestPayload(NotificationPayload payload, bool is_critical) {
        return EnqueuePayload(std::move(payload), is_critical);
    }

    // Replay API: bypasses ingress deduplication and injects directly into worker queues.
    bool EnqueueReplayPayload(NotificationPayload payload, bool is_critical = true);
    size_t ReplayDlq(size_t max_batch = 0);

    DlqManager& GetDlqManager() { return *dlq_manager_; }
    CircuitBreakerRegistry& GetCircuitBreakerRegistry() { return *cb_registry_; }
    size_t GetTotalQueueDepth() const noexcept {
        return total_queue_depth_.load(std::memory_order_relaxed);
    }
    size_t GetTotalCapacity() const noexcept { return total_capacity_; }
    bool IsBackpressured() const noexcept {
        if (!accepting_.load(std::memory_order_acquire)) {
            return true;
        }
        const size_t current_depth = total_queue_depth_.load(std::memory_order_relaxed);
        return (current_depth * 10 > total_capacity_ * 8);
    }

private:
    struct DelayedItem {
        std::chrono::steady_clock::time_point due_time;
        NotificationPayload payload;

        bool operator>(const DelayedItem& other) const noexcept {
            return due_time > other.due_time;
        }
    };

    void WorkerLoop(size_t worker_id);
    void DelaySchedulerLoop();
    std::shared_ptr<NotificationProvider> ResolveProvider(const NotificationPayload& payload) const;
    void ProcessPayload(const NotificationPayload& payload, size_t worker_id);
    void DeadLetterAndConfirm(const NotificationPayload& payload,
                              ErrorCategory category,
                              const std::string& error_detail);
    void AbandonOrDeadLetterOnShutdown(const NotificationPayload& payload);
    bool ConfirmTerminal(const NotificationPayload& payload);
    void ScheduleDelayed(NotificationPayload payload, std::chrono::milliseconds delay);
    bool PushToAnyQueueAndNotify(NotificationPayload payload, size_t preferred_start);
    bool AllLocalQueuesEmpty() const;
    bool DelayHeapEmpty();
    void StopAndDrainDelayScheduler();
    void DrainRemainingToDlq();

    size_t total_threads_;
    size_t critical_count_;
    size_t dynamic_count_;
    size_t total_capacity_{0};
    std::shared_ptr<NotificationProvider> provider_;
    mutable std::shared_mutex providers_mutex_;
    std::unordered_map<std::string, std::shared_ptr<NotificationProvider>> providers_;
    WorkerPoolConfig config_;

    std::unique_ptr<CircuitBreakerRegistry> cb_registry_;
    std::unique_ptr<DlqManager> dlq_manager_;

    std::atomic<bool> accepting_{true};
    std::atomic<size_t> in_flight_count_{0};
    std::atomic<size_t> total_queue_depth_{0};
    std::atomic<size_t> enqueue_rr_{0};

    std::vector<std::jthread> workers_;
    std::jthread delay_scheduler_;

    // Worker wakeup state: strictly never acquire cv_mutex_ while holding any queue mutex.
    std::mutex cv_mutex_;
    std::condition_variable cv_;
    size_t pending_{0};
    bool stop_{false};

    // Non-blocking delay heap: guarded by delay_mutex_ / delay_cv_.
    std::mutex delay_mutex_;
    std::condition_variable delay_cv_;
    bool delay_stop_{false};
    std::priority_queue<DelayedItem,
                        std::vector<DelayedItem>,
                        std::greater<DelayedItem>> delay_heap_;

    std::vector<std::unique_ptr<BoundedWorkQueue<NotificationPayload>>> local_queues_;
};

#endif
