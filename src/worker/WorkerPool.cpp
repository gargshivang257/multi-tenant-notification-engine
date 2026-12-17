#include "worker/WorkerPool.hpp"
#include <charconv>
#include <chrono>
#include <iostream>
#include <mutex>
#include <optional>
#include <string_view>
#include <utility>
#include "agent/RoutingAgent.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "providers/MockProvider.hpp"
#include "worker/RetryJitter.hpp"

namespace {

inline void AppendNumber(std::string& dst, size_t value) {
    char buf[32];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value);
    if (ec == std::errc{}) {
        dst.append(buf, static_cast<size_t>(ptr - buf));
    }
}

} // namespace

WorkerPool::WorkerPool(size_t total_threads,
                       std::shared_ptr<NotificationProvider> provider,
                       WorkerPoolConfig config)
    : total_threads_(total_threads == 0 ? 1 : total_threads),
      provider_(provider ? std::move(provider) : std::make_shared<MockProvider>(false)),
      config_(std::move(config)) {

    critical_count_ = static_cast<size_t>(static_cast<double>(total_threads_) * 0.70);
    if (critical_count_ == 0) critical_count_ = 1;
    dynamic_count_ = total_threads_ - critical_count_;

    cb_registry_ = std::make_unique<CircuitBreakerRegistry>(config_.circuit_breaker);
    DlqConfig dlq_cfg;
    dlq_cfg.redis_host = config_.dlq_redis_host;
    dlq_cfg.redis_port = config_.dlq_redis_port;
    dlq_cfg.stream_key = config_.dlq_stream_key;
    dlq_cfg.fallback_file_path = config_.dlq_fallback_path;
    dlq_manager_ = std::make_unique<DlqManager>(std::move(dlq_cfg));

    local_queues_.reserve(total_threads_);
    for (size_t i = 0; i < total_threads_; ++i) {
        auto q = std::make_unique<BoundedWorkQueue<NotificationPayload>>(config_.deque_capacity);
        total_capacity_ += q->Capacity();
        local_queues_.push_back(std::move(q));
    }
}

WorkerPool::~WorkerPool() {
    Stop();
}

void WorkerPool::Start() {
    if (!workers_.empty()) {
        return;
    }

    accepting_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(cv_mutex_);
        stop_ = false;
    }
    {
        std::lock_guard<std::mutex> retry_lk(retry_mutex_);
        retry_stop_ = false;
    }

    workers_.reserve(total_threads_);
    for (size_t worker_id = 0; worker_id < total_threads_; ++worker_id) {
        workers_.emplace_back([this, worker_id]() {
            WorkerLoop(worker_id);
        });
    }

    retry_scheduler_ = std::jthread([this]() {
        RetrySchedulerLoop();
    });

    std::cout << "[WORKER POOL] Initialized Work-Stealing Pool. Critical: " << critical_count_
              << " | Dynamic Stealing: " << dynamic_count_ << "\n";
}

void WorkerPool::Stop() {
    accepting_.store(false, std::memory_order_release);

    const bool had_threads = !workers_.empty() || retry_scheduler_.joinable();
    {
        std::lock_guard<std::mutex> lk(cv_mutex_);
        stop_ = true;
    }
    cv_.notify_all();

    {
        std::lock_guard<std::mutex> retry_lk(retry_mutex_);
        retry_stop_ = true;
    }
    retry_cv_.notify_all();

    if (had_threads) {
        std::cout << "[WORKER POOL] Signaling all execution loops for defensive teardown...\n";
    }
    if (retry_scheduler_.joinable()) {
        retry_scheduler_.join();
    }
    workers_.clear();
}

bool WorkerPool::AllLocalQueuesEmpty() const {
    for (const auto& q : local_queues_) {
        if (!q->Empty()) {
            return false;
        }
    }
    return true;
}

bool WorkerPool::RetryQueuesEmpty() {
    std::lock_guard<std::mutex> lock(retry_mutex_);
    return retry_queue_.empty();
}

void WorkerPool::ConfirmTerminal(const NotificationPayload& payload) {
    if (config_.idempotency_engine != nullptr && !payload.dedup_key.empty()) {
        config_.idempotency_engine->Confirm(payload.dedup_key, config_.confirm_ttl);
    }
}

void WorkerPool::DrainRemainingToDlq() {
    size_t drained_local = 0;
    for (auto& q : local_queues_) {
        while (auto payload = q->TryPop()) {
            total_queue_depth_.fetch_sub(1, std::memory_order_relaxed);
            ++drained_local;
            dlq_manager_->RouteToDeadLetter(
                *payload, ErrorCategory::TRANSIENT_HTTP_5XX, "shutdown_drain");
            ConfirmTerminal(*payload);
        }
    }

    if (drained_local > 0) {
        std::lock_guard<std::mutex> lk(cv_mutex_);
        pending_ = (pending_ >= drained_local) ? (pending_ - drained_local) : 0;
    }

    std::deque<NotificationPayload> remaining_retries;
    {
        std::lock_guard<std::mutex> lock(retry_mutex_);
        while (!retry_queue_.empty()) {
            remaining_retries.push_back(
                std::move(const_cast<DelayedRetryItem&>(retry_queue_.top()).payload));
            retry_queue_.pop();
        }
    }

    for (const auto& payload : remaining_retries) {
        dlq_manager_->RouteToDeadLetter(
            payload, ErrorCategory::TRANSIENT_HTTP_5XX, "shutdown_drain");
        ConfirmTerminal(payload);
    }
}

void WorkerPool::GracefulShutdown(std::chrono::seconds drain_timeout) {
    accepting_.store(false, std::memory_order_release);

    if (!workers_.empty() || retry_scheduler_.joinable()) {
        const auto deadline = std::chrono::steady_clock::now() + drain_timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            if (AllLocalQueuesEmpty() &&
                in_flight_count_.load(std::memory_order_acquire) == 0 &&
                RetryQueuesEmpty()) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    Stop();
    DrainRemainingToDlq();
}

bool WorkerPool::EnqueuePayload(NotificationPayload payload, bool is_critical) {
    if (!accepting_.load(std::memory_order_acquire)) [[unlikely]] {
        return false;
    }

    // Backpressure check: shed load if total queue depth exceeds 80% capacity
    size_t current_depth = total_queue_depth_.load(std::memory_order_relaxed);
    if (current_depth * 10 > total_capacity_ * 8) [[unlikely]] {
        MetricsEngine::Instance().IncrementBackpressureDrops(payload.tenant_id);
        return false;
    }

    size_t rr = enqueue_rr_.fetch_add(1, std::memory_order_relaxed);
    size_t target_worker = 0;
    if (is_critical || dynamic_count_ == 0) {
        target_worker = rr % critical_count_;
    } else {
        target_worker = critical_count_ + (rr % dynamic_count_);
    }

    std::string tenant_id = payload.tenant_id;
    // Producer path: push under worker.mutex, release it, then update pending_ under cv_mutex_.
    if (!local_queues_[target_worker]->TryPush(std::move(payload))) [[unlikely]] {
        MetricsEngine::Instance().IncrementBackpressureDrops(tenant_id);
        return false;
    }

    total_queue_depth_.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk(cv_mutex_);
        ++pending_;
    }
    cv_.notify_one();
    return true;
}

bool WorkerPool::PushToAnyQueueAndNotify(NotificationPayload payload, size_t preferred_start) {
    for (size_t offset = 0; offset < total_threads_; ++offset) {
        size_t target = (preferred_start + offset) % total_threads_;
        if (local_queues_[target]->TryPush(payload)) {
            total_queue_depth_.fetch_add(1, std::memory_order_relaxed);
            {
                std::lock_guard<std::mutex> lk(cv_mutex_);
                ++pending_;
            }
            cv_.notify_one();
            return true;
        }
    }
    return false;
}

bool WorkerPool::EnqueueReplayPayload(NotificationPayload payload, bool is_critical) {
    if (!accepting_.load(std::memory_order_acquire)) [[unlikely]] {
        return false;
    }

    payload.retry_count = 0;
    payload.enqueued_at = std::chrono::steady_clock::now();
    if (config_.idempotency_engine != nullptr && payload.dedup_key.empty() &&
        !payload.idempotency_key.empty()) {
        payload.dedup_key = config_.idempotency_engine->BuildDedupKey(payload);
    }

    const size_t preferred = is_critical || dynamic_count_ == 0
                                 ? (enqueue_rr_.fetch_add(1, std::memory_order_relaxed) % critical_count_)
                                 : (critical_count_ +
                                    (enqueue_rr_.fetch_add(1, std::memory_order_relaxed) % dynamic_count_));
    return PushToAnyQueueAndNotify(std::move(payload), preferred);
}

size_t WorkerPool::ReplayDlq(size_t max_batch) {
    auto entries = dlq_manager_->ReadPersistedEntries(max_batch);
    if (entries.empty()) {
        return 0;
    }

    std::vector<DlqRecord> replayed;
    replayed.reserve(entries.size());
    for (auto& rec : entries) {
        NotificationPayload replay_payload = rec.payload;
        if (EnqueueReplayPayload(std::move(replay_payload), true)) {
            replayed.push_back(std::move(rec));
        } else {
            break;
        }
    }

    if (!replayed.empty()) {
        dlq_manager_->AcknowledgeReplayed(replayed);
    }
    return replayed.size();
}

void WorkerPool::ScheduleRetry(NotificationPayload payload, std::chrono::milliseconds delay) {
    auto ready_at = std::chrono::steady_clock::now() + delay;
    {
        std::lock_guard<std::mutex> lock(retry_mutex_);
        retry_queue_.push(DelayedRetryItem{ready_at, std::move(payload)});
    }
    retry_cv_.notify_one();
}

void WorkerPool::RetrySchedulerLoop() {
    size_t rr = 0;
    while (true) {
        std::vector<NotificationPayload> ready_batch;
        {
            std::unique_lock<std::mutex> lock(retry_mutex_);
            if (retry_queue_.empty()) {
                retry_cv_.wait(lock, [this]() {
                    return retry_stop_ || !retry_queue_.empty();
                });
                if (retry_stop_) {
                    break;
                }
                continue;
            }

            auto next_ready = retry_queue_.top().ready_at;
            auto now = std::chrono::steady_clock::now();
            if (now < next_ready) {
                retry_cv_.wait_until(lock, next_ready, [this, next_ready]() {
                    return retry_stop_ ||
                           (!retry_queue_.empty() && retry_queue_.top().ready_at < next_ready);
                });
                if (retry_stop_) {
                    break;
                }
                now = std::chrono::steady_clock::now();
            }

            while (!retry_queue_.empty() && retry_queue_.top().ready_at <= now) {
                ready_batch.push_back(
                    std::move(const_cast<DelayedRetryItem&>(retry_queue_.top()).payload));
                retry_queue_.pop();
            }

            if (!ready_batch.empty()) {
                in_flight_count_.fetch_add(ready_batch.size(), std::memory_order_acq_rel);
            }
        }

        if (!ready_batch.empty()) {
            const size_t batch_size = ready_batch.size();
            for (auto& payload : ready_batch) {
                if (!PushToAnyQueueAndNotify(payload, rr++)) {
                    dlq_manager_->RouteToDeadLetter(
                        payload, ErrorCategory::TRANSIENT_HTTP_5XX, "retry_queue_full");
                    ConfirmTerminal(payload);
                }
            }
            in_flight_count_.fetch_sub(batch_size, std::memory_order_release);
        }
    }
}

void WorkerPool::ProcessPayload(const NotificationPayload& payload, size_t worker_id) {
    // [3.8] Poison-pill check before attempting delivery
    if (payload.retry_count >= config_.max_retries) [[unlikely]] {
        dlq_manager_->RouteToDeadLetter(
            payload,
            ErrorCategory::INVALID_PAYLOAD,
            "Poison pill detected: retry_count >= MAX_RETRIES");
        ConfirmTerminal(payload);
        return;
    }

    constexpr double mock_current_sms_latency = 0.142;
    std::string_view dynamic_route = RoutingAgent::Instance().DetermineOptimalRoute(payload, mock_current_sms_latency);

    // [3.2] Per-provider/channel circuit breaker guard
    auto breaker = cb_registry_->GetOrCreate(provider_->Name(), dynamic_route);
    if (!breaker->AllowRequest()) [[unlikely]] {
        dlq_manager_->RouteToDeadLetter(
            payload,
            ErrorCategory::PROVIDER_DOWN,
            "Circuit breaker OPEN for route " + std::string(dynamic_route));
        ConfirmTerminal(payload);
        return;
    }

    // [3.4] Attempt delivery via NotificationProvider
    bool delivered = provider_->Send(payload);
    if (delivered) [[likely]] {
        breaker->RecordSuccess();
        ConfirmTerminal(payload);

        if (SafeLogger::Instance().IsEnabled()) {
            thread_local std::string log_buf;
            log_buf.clear();
            log_buf.append("[WORKER #");
            AppendNumber(log_buf, worker_id);
            log_buf.append("][");
            log_buf.append(payload.tenant_id);
            log_buf.append("] Routed message: ");
            log_buf.append(payload.message_id);
            log_buf.append(" via Optimized Channel: -> [");
            log_buf.append(dynamic_route);
            log_buf.push_back(']');

            SafeLogger::Instance().LogLine(log_buf);
        }
        return;
    }

    breaker->RecordFailure();

    NotificationPayload retry_payload = payload;
    retry_payload.retry_count += 1;

    if (retry_payload.retry_count >= config_.max_retries) {
        dlq_manager_->RouteToDeadLetter(
            retry_payload,
            ErrorCategory::TRANSIENT_HTTP_5XX,
            "Delivery failed and retries exhausted");
        ConfirmTerminal(retry_payload);
        return;
    }

    auto delay = RetryJitter::CalculateWait(
        retry_payload.retry_count, config_.retry_base_ms, config_.retry_max_ms);
    ScheduleRetry(std::move(retry_payload), delay);
}

void WorkerPool::WorkerLoop(size_t worker_id) {
    while (true) {
        {
            std::unique_lock<std::mutex> lk(cv_mutex_);
            cv_.wait(lk, [this]() { return stop_ || pending_ > 0; });
            if (stop_ || pending_ == 0) {
                return;
            }
            --pending_;
        }

        // Claimed one pending item; scan own queue then victims' queues (pop_back).
        std::optional<NotificationPayload> payload;
        while (true) {
            payload = local_queues_[worker_id]->TryPop();
            if (payload) {
                break;
            }

            for (size_t offset = 1; offset < total_threads_; ++offset) {
                size_t victim_id = (worker_id + offset) % total_threads_;
                payload = local_queues_[victim_id]->TrySteal();
                if (payload) {
                    break;
                }
            }

            if (payload) {
                break;
            }

            {
                std::lock_guard<std::mutex> lk(cv_mutex_);
                if (stop_) {
                    return;
                }
            }
            std::this_thread::yield();
        }

        total_queue_depth_.fetch_sub(1, std::memory_order_relaxed);
        in_flight_count_.fetch_add(1, std::memory_order_acq_rel);
        ProcessPayload(*payload, worker_id);
        in_flight_count_.fetch_sub(1, std::memory_order_release);
    }
}
