#ifndef WORKER_POOL_HPP
#define WORKER_POOL_HPP

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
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
    CircuitBreakerConfig circuit_breaker{};
    std::string dlq_fallback_path{};
    std::string dlq_redis_host{};
    int dlq_redis_port{0};
    std::string dlq_stream_key{"dlq:notifications"};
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
    struct DelayedRetryItem {
        std::chrono::steady_clock::time_point ready_at;
        NotificationPayload payload;

        bool operator>(const DelayedRetryItem& other) const noexcept {
            return ready_at > other.ready_at;
        }
    };

    void WorkerLoop(size_t worker_id);
    void RetrySchedulerLoop();
    void ProcessPayload(const NotificationPayload& payload, size_t worker_id);
    void ConfirmTerminal(const NotificationPayload& payload);
    void ScheduleRetry(NotificationPayload payload, std::chrono::milliseconds delay);
    bool PushToAnyQueueAndNotify(NotificationPayload payload, size_t preferred_start);
    bool AllLocalQueuesEmpty() const;
    bool RetryQueuesEmpty();
    void DrainRemainingToDlq();

    size_t total_threads_;
    size_t critical_count_;
    size_t dynamic_count_;
    size_t total_capacity_{0};
    std::shared_ptr<NotificationProvider> provider_;
    WorkerPoolConfig config_;

    std::unique_ptr<CircuitBreakerRegistry> cb_registry_;
    std::unique_ptr<DlqManager> dlq_manager_;

    std::atomic<bool> accepting_{true};
    std::atomic<size_t> in_flight_count_{0};
    std::atomic<size_t> total_queue_depth_{0};
    std::atomic<size_t> enqueue_rr_{0};

    std::vector<std::jthread> workers_;
    std::jthread retry_scheduler_;

    // Worker wakeup state: strictly never acquire cv_mutex_ while holding any queue mutex.
    std::mutex cv_mutex_;
    std::condition_variable cv_;
    size_t pending_{0};
    bool stop_{false};

    std::mutex retry_mutex_;
    std::condition_variable retry_cv_;
    bool retry_stop_{false};
    std::priority_queue<DelayedRetryItem,
                        std::vector<DelayedRetryItem>,
                        std::greater<DelayedRetryItem>> retry_queue_;

    std::vector<std::unique_ptr<BoundedWorkQueue<NotificationPayload>>> local_queues_;
};

#endif
