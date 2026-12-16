#include "worker/WorkerPool.hpp"
#include <charconv>
#include <chrono>
#include <iostream>
#include <mutex>
#include <string_view>
#include <utility>
#include "agent/RoutingAgent.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "providers/MockProvider.hpp"
#include "queue/RabbitClient.hpp"
#include "worker/RetryJitter.hpp"

namespace {

inline void AppendNumber(std::string& dst, size_t value) {
    char buf[32];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value);
    if (ec == std::errc{}) {
        dst.append(buf, static_cast<size_t>(ptr - buf));
    }
}

inline void AppendSignedNumber(std::string& dst, long long value) {
    char buf[32];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), value);
    if (ec == std::errc{}) {
        dst.append(buf, static_cast<size_t>(ptr - buf));
    }
}

} // namespace

WorkerPool::WorkerPool(size_t total_threads,
                       RabbitClient& rabbit_client,
                       std::shared_ptr<NotificationProvider> provider,
                       WorkerPoolConfig config)
    : total_threads_(total_threads == 0 ? 1 : total_threads),
      client_(rabbit_client),
      provider_(provider ? std::move(provider) : std::make_shared<MockProvider>(false)),
      config_(std::move(config)) {

    critical_count_ = static_cast<size_t>(static_cast<double>(total_threads_) * 0.70);
    if (critical_count_ == 0) critical_count_ = 1;
    dynamic_count_ = total_threads_ - critical_count_;

    cb_registry_ = std::make_unique<CircuitBreakerRegistry>(config_.circuit_breaker);
    dlq_manager_ = std::make_unique<DlqManager>(&client_, config_.dlq_fallback_path);

    local_caches_.reserve(total_threads_);
    local_queue_mutexes_.reserve(total_threads_);
    for (size_t i = 0; i < total_threads_; ++i) {
        auto deque = std::make_unique<LockFreeDeque>(config_.deque_capacity);
        total_capacity_ += deque->Capacity();
        local_caches_.push_back(std::move(deque));
        local_queue_mutexes_.push_back(std::make_unique<PaddedMutex>());
    }
}

WorkerPool::~WorkerPool() {
    Stop();
}

void WorkerPool::Start() {
    accepting_.store(true, std::memory_order_release);
    if (running_.exchange(true)) {
        return;
    }

    workers_.reserve(total_threads_);
    size_t worker_id = 0;

    for (size_t i = 0; i < critical_count_; ++i) {
        workers_.emplace_back([this, worker_id](std::stop_token st) {
            CriticalWorkerLoop(st, worker_id);
        });
        worker_id++;
    }

    for (size_t i = 0; i < dynamic_count_; ++i) {
        workers_.emplace_back([this, worker_id](std::stop_token st) {
            DynamicWorkerLoop(st, worker_id);
        });
        worker_id++;
    }

    retry_scheduler_ = std::jthread([this](std::stop_token st) {
        RetrySchedulerLoop(st);
    });

    std::cout << "[WORKER POOL] Initialized Atomic Work-Stealing Pool. Critical: " << critical_count_
              << " | Dynamic Stealing: " << dynamic_count_ << "\n";
}

void WorkerPool::Stop() {
    accepting_.store(false, std::memory_order_release);
    if (running_.exchange(false)) {
        std::cout << "[WORKER POOL] Signaling all execution loops for defensive teardown...\n";
        for (auto& worker : workers_) {
            worker.request_stop();
        }
        if (retry_scheduler_.joinable()) {
            retry_scheduler_.request_stop();
        }
        cv_.notify_all();
        retry_cv_.notify_all();
        if (retry_scheduler_.joinable()) {
            retry_scheduler_.join();
        }
        workers_.clear();
    }
}

bool WorkerPool::AllLocalCachesEmpty() const noexcept {
    for (const auto& deque : local_caches_) {
        if (!deque->Empty()) {
            return false;
        }
    }
    return true;
}

bool WorkerPool::RetryQueuesEmpty() {
    std::lock_guard<std::mutex> lock(retry_mutex_);
    return retry_queue_.empty() && ready_retry_queue_.empty();
}

void WorkerPool::DrainRemainingToDlq() {
    for (size_t i = 0; i < local_caches_.size(); ++i) {
        while (true) {
            std::optional<NotificationPayload> payload;
            {
                std::lock_guard<std::mutex> lock(local_queue_mutexes_[i]->mutex);
                payload = local_caches_[i]->PopBack();
            }
            if (!payload) {
                break;
            }
            total_queue_depth_.fetch_sub(1, std::memory_order_relaxed);
            dlq_manager_->RouteToDeadLetter(
                *payload, ErrorCategory::TRANSIENT_HTTP_5XX, "shutdown_drain");
        }
    }

    std::deque<NotificationPayload> remaining_retries;
    {
        std::lock_guard<std::mutex> lock(retry_mutex_);
        while (!ready_retry_queue_.empty()) {
            remaining_retries.push_back(std::move(ready_retry_queue_.front()));
            ready_retry_queue_.pop_front();
        }
        has_ready_retries_.store(false, std::memory_order_release);

        while (!retry_queue_.empty()) {
            remaining_retries.push_back(
                std::move(const_cast<DelayedRetryItem&>(retry_queue_.top()).payload));
            retry_queue_.pop();
        }
    }

    for (const auto& payload : remaining_retries) {
        dlq_manager_->RouteToDeadLetter(
            payload, ErrorCategory::TRANSIENT_HTTP_5XX, "shutdown_drain");
    }
}

void WorkerPool::GracefulShutdown(std::chrono::seconds drain_timeout) {
    accepting_.store(false, std::memory_order_release);

    if (running_.load(std::memory_order_acquire)) {
        cv_.notify_all();
        retry_cv_.notify_all();

        const auto deadline = std::chrono::steady_clock::now() + drain_timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            if (AllLocalCachesEmpty() &&
                in_flight_count_.load(std::memory_order_acquire) == 0 &&
                RetryQueuesEmpty()) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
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
    bool pushed = false;
    {
        std::lock_guard<std::mutex> lock(local_queue_mutexes_[target_worker]->mutex);
        pushed = local_caches_[target_worker]->PushBack(std::move(payload));
    }
    if (!pushed) [[unlikely]] {
        MetricsEngine::Instance().IncrementBackpressureDrops(tenant_id);
        return false;
    }

    total_queue_depth_.fetch_add(1, std::memory_order_relaxed);
    cv_.notify_one();
    return true;
}

void WorkerPool::ScheduleRetry(NotificationPayload payload, std::chrono::milliseconds delay) {
    auto ready_at = std::chrono::steady_clock::now() + delay;
    {
        std::lock_guard<std::mutex> lock(retry_mutex_);
        retry_queue_.push(DelayedRetryItem{ready_at, std::move(payload)});
    }
    retry_cv_.notify_one();
}

std::optional<NotificationPayload> WorkerPool::PopReadyRetry() {
    if (!has_ready_retries_.load(std::memory_order_acquire)) [[likely]] {
        return std::nullopt;
    }

    std::lock_guard<std::mutex> lock(retry_mutex_);
    if (ready_retry_queue_.empty()) {
        has_ready_retries_.store(false, std::memory_order_release);
        return std::nullopt;
    }
    NotificationPayload payload = std::move(ready_retry_queue_.front());
    ready_retry_queue_.pop_front();
    if (ready_retry_queue_.empty()) {
        has_ready_retries_.store(false, std::memory_order_release);
    }
    return payload;
}

void WorkerPool::RetrySchedulerLoop(std::stop_token stop_token) {
    while (!stop_token.stop_requested()) {
        std::unique_lock<std::mutex> lock(retry_mutex_);
        if (retry_queue_.empty()) {
            retry_cv_.wait(lock, stop_token, [this]() {
                return !retry_queue_.empty() || !running_.load(std::memory_order_relaxed);
            });
            if (stop_token.stop_requested()) {
                break;
            }
            continue;
        }

        auto next_ready = retry_queue_.top().ready_at;
        auto now = std::chrono::steady_clock::now();
        if (now < next_ready) {
            retry_cv_.wait_until(lock, stop_token, next_ready, [this, next_ready]() {
                return !running_.load(std::memory_order_relaxed) ||
                       (!retry_queue_.empty() && retry_queue_.top().ready_at < next_ready);
            });
            if (stop_token.stop_requested()) {
                break;
            }
            now = std::chrono::steady_clock::now();
        }

        bool moved_any = false;
        while (!retry_queue_.empty() && retry_queue_.top().ready_at <= now) {
            ready_retry_queue_.push_back(std::move(const_cast<DelayedRetryItem&>(retry_queue_.top()).payload));
            retry_queue_.pop();
            moved_any = true;
        }

        if (moved_any) {
            has_ready_retries_.store(true, std::memory_order_release);
            lock.unlock();
            cv_.notify_all();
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
        return;
    }

    // [3.4] Attempt delivery via NotificationProvider
    bool delivered = provider_->Send(payload);
    if (delivered) [[likely]] {
        breaker->RecordSuccess();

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
        return;
    }

    auto delay = RetryJitter::CalculateWait(
        retry_payload.retry_count, config_.retry_base_ms, config_.retry_max_ms);
    ScheduleRetry(std::move(retry_payload), delay);
}

void WorkerPool::CriticalWorkerLoop(std::stop_token stop_token, size_t worker_id) {
    while (!stop_token.stop_requested()) {
        std::optional<NotificationPayload> payload;
        {
            std::lock_guard<std::mutex> lock(local_queue_mutexes_[worker_id]->mutex);
            payload = local_caches_[worker_id]->PopBack();
        }
        if (payload) {
            total_queue_depth_.fetch_sub(1, std::memory_order_relaxed);
        }

        if (!payload) {
            payload = PopReadyRetry();
        }

        if (!payload && accepting_.load(std::memory_order_relaxed)) {
            auto network_payload = client_.ConsumeMessage("critical-priority");
            if (network_payload) [[likely]] {
                payload = std::move(*network_payload);
                payload->enqueued_at = std::chrono::steady_clock::now();
            }
        }

        if (payload) [[likely]] {
            in_flight_count_.fetch_add(1, std::memory_order_acq_rel);
            ProcessPayload(*payload, worker_id);
            in_flight_count_.fetch_sub(1, std::memory_order_release);
        } else {
            std::unique_lock<std::mutex> lock(pool_mutex_);
            cv_.wait_for(lock, stop_token, std::chrono::milliseconds(5), [this]() {
                return !running_.load() || has_ready_retries_.load(std::memory_order_acquire);
            });
        }
    }
}

void WorkerPool::DynamicWorkerLoop(std::stop_token stop_token, size_t worker_id) {
    thread_local std::string steal_log_buf;

    while (!stop_token.stop_requested()) {
        std::optional<NotificationPayload> payload;
        {
            std::lock_guard<std::mutex> lock(local_queue_mutexes_[worker_id]->mutex);
            payload = local_caches_[worker_id]->PopBack();
        }
        if (payload) {
            total_queue_depth_.fetch_sub(1, std::memory_order_relaxed);
        }

        if (!payload) {
            payload = PopReadyRetry();
        }

        if (!payload) {
            auto now = std::chrono::steady_clock::now();
            bool stole_any = false;

            for (size_t victim_id = 0; victim_id < critical_count_; ++victim_id) {
                auto oldest_ts = local_caches_[victim_id]->PeekFrontTimestamp();

                if (oldest_ts) {
                    auto delta_t = std::chrono::duration_cast<std::chrono::milliseconds>(now - *oldest_ts).count();

                    if (delta_t > 10) [[unlikely]] {
                        payload = local_caches_[victim_id]->StealFront();

                        if (payload) [[likely]] {
                            total_queue_depth_.fetch_sub(1, std::memory_order_relaxed);
                            if (SafeLogger::Instance().IsEnabled()) {
                                steal_log_buf.clear();
                                steal_log_buf.append("[ATOMIC SCHEDULER] Dynamic Thread #");
                                AppendNumber(steal_log_buf, worker_id);
                                steal_log_buf.append(" STOLE aged message ");
                                steal_log_buf.append(payload->message_id);
                                steal_log_buf.append(" (Latency: ");
                                AppendSignedNumber(steal_log_buf, delta_t);
                                steal_log_buf.append("ms) from Thread #");
                                AppendNumber(steal_log_buf, victim_id);
                                SafeLogger::Instance().LogLine(steal_log_buf);
                            }
                            stole_any = true;
                            break;
                        }
                    }
                }
            }

            if (!stole_any) {
                payload = std::nullopt;
            }
        }

        if (!payload && accepting_.load(std::memory_order_relaxed)) {
            auto network_payload = client_.ConsumeMessage("default-priority");
            if (network_payload) [[likely]] {
                payload = std::move(*network_payload);
                payload->enqueued_at = std::chrono::steady_clock::now();
            }
        }

        if (payload) [[likely]] {
            in_flight_count_.fetch_add(1, std::memory_order_acq_rel);
            ProcessPayload(*payload, worker_id);
            in_flight_count_.fetch_sub(1, std::memory_order_release);
        } else {
            std::unique_lock<std::mutex> lock(pool_mutex_);
            cv_.wait_for(lock, stop_token, std::chrono::milliseconds(10), [this]() {
                return !running_.load() || has_ready_retries_.load(std::memory_order_acquire);
            });
        }
    }
}
