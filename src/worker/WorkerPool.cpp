#include "worker/WorkerPool.hpp"
#include <algorithm>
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
    dlq_cfg.body_mode = config_.dlq_body_mode;
    dlq_cfg.retention_seconds = config_.dlq_retention_seconds;
    dlq_cfg.crypto = config_.dlq_crypto;
    if (config_.dlq_now_s) {
        dlq_cfg.now_s = config_.dlq_now_s;
    }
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

void WorkerPool::RegisterProvider(const std::string& name,
                                  std::shared_ptr<NotificationProvider> provider) {
    if (!provider || name.empty()) {
        return;
    }
    std::unique_lock<std::shared_mutex> lock(providers_mutex_);
    providers_[name] = std::move(provider);
}

std::shared_ptr<NotificationProvider> WorkerPool::ResolveProvider(
    const NotificationPayload& payload) const {
    if (!payload.provider_name.empty()) {
        std::shared_lock<std::shared_mutex> lock(providers_mutex_);
        auto it = providers_.find(payload.provider_name);
        if (it != providers_.end()) {
            return it->second;
        }
    }
    return provider_;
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
        std::lock_guard<std::mutex> delay_lk(delay_mutex_);
        delay_stop_ = false;
    }

    workers_.reserve(total_threads_);
    for (size_t worker_id = 0; worker_id < total_threads_; ++worker_id) {
        workers_.emplace_back([this, worker_id]() {
            WorkerLoop(worker_id);
        });
    }

    delay_scheduler_ = std::jthread([this]() {
        DelaySchedulerLoop();
    });

    std::cout << "[WORKER POOL] Initialized Work-Stealing Pool. Critical: " << critical_count_
              << " | Dynamic Stealing: " << dynamic_count_ << "\n";
}

void WorkerPool::StopAndDrainDelayScheduler() {
    // Step 1 of strict shutdown order: stop and join the delay scheduler first.
    {
        std::lock_guard<std::mutex> delay_lk(delay_mutex_);
        delay_stop_ = true;
    }
    delay_cv_.notify_one();

    if (delay_scheduler_.joinable()) {
        delay_scheduler_.join();
    }

    std::vector<NotificationPayload> due_now;
    std::vector<NotificationPayload> future_items;
    const auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(delay_mutex_);
        while (!delay_heap_.empty()) {
            auto& top = const_cast<DelayedItem&>(delay_heap_.top());
            if (top.due_time <= now) {
                due_now.push_back(std::move(top.payload));
            } else {
                future_items.push_back(std::move(top.payload));
            }
            delay_heap_.pop();
        }
    }

    // Push already-due items into the worker pool; on shutdown failure, leave stream entries
    // unacked in PEL or dead-letter + confirm non-stream items.
    size_t rr = 0;
    for (auto& payload : due_now) {
        if (!PushToAnyQueueAndNotify(payload, rr++)) {
            AbandonOrDeadLetterOnShutdown(payload);
        }
    }

    // Handle remaining future delayed items on shutdown.
    for (const auto& payload : future_items) {
        AbandonOrDeadLetterOnShutdown(payload);
    }
}

void WorkerPool::Stop() {
    accepting_.store(false, std::memory_order_release);

    const bool had_threads = !workers_.empty() || delay_scheduler_.joinable();

    // Critical shutdown order:
    // 1. Stop & drain delay scheduler first (push due items, DLQ + confirm future items).
    StopAndDrainDelayScheduler();

    // 2. Set stop_ = true under cv_mutex_, notify_all(), and join workers.
    {
        std::lock_guard<std::mutex> lk(cv_mutex_);
        stop_ = true;
    }
    cv_.notify_all();

    if (had_threads) {
        std::cout << "[WORKER POOL] Signaling all execution loops for defensive teardown...\n";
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

bool WorkerPool::DelayHeapEmpty() {
    std::lock_guard<std::mutex> lock(delay_mutex_);
    return delay_heap_.empty();
}

bool WorkerPool::ConfirmTerminal(const NotificationPayload& payload) {
    if (config_.idempotency_engine != nullptr && !payload.dedup_key.empty()) {
        const ConfirmResult res = config_.idempotency_engine->ConfirmIfOwner(
            payload.dedup_key, payload.dedup_token, config_.confirm_ttl);
        if (res == ConfirmResult::OWNERSHIP_LOST) {
            MetricsEngine::Instance().IncrementIdempotencyOwnershipLost();
            return true;
        }
        return res != ConfirmResult::UNAVAILABLE;
    }
    return true;
}

void WorkerPool::DeadLetterAndConfirm(const NotificationPayload& payload,
                                      ErrorCategory category,
                                      const std::string& error_detail) {
    const DlqPersistResult persist_res =
        dlq_manager_->RouteToDeadLetterDetailed(payload, category, error_detail);
    if (payload.leave_pending_on_shutdown && persist_res == DlqPersistResult::MEMORY_ONLY) {
        // Not persisted to a durable DLQ sink: keep stream PEL entry unacked for reclaim.
        if (config_.idempotency_engine != nullptr && !payload.dedup_key.empty()) {
            config_.idempotency_engine->ReleaseIfOwner(payload.dedup_key, payload.dedup_token);
        }
        return;
    }
    if (ConfirmTerminal(payload) && payload.on_terminal) {
        payload.on_terminal(true);
    }
}

void WorkerPool::AbandonOrDeadLetterOnShutdown(const NotificationPayload& payload) {
    if (payload.leave_pending_on_shutdown) {
        // Stream-backed entry unfinished during shutdown: leave unacked in PEL for another instance.
        if (config_.idempotency_engine != nullptr && !payload.dedup_key.empty()) {
            config_.idempotency_engine->ReleaseIfOwner(payload.dedup_key, payload.dedup_token);
        }
        return;
    }
    DeadLetterAndConfirm(
        payload, ErrorCategory::TRANSIENT_HTTP_5XX, "shutdown_drain");
}

void WorkerPool::DrainRemainingToDlq() {
    size_t drained_local = 0;
    for (auto& q : local_queues_) {
        while (auto payload = q->TryPop()) {
            total_queue_depth_.fetch_sub(1, std::memory_order_relaxed);
            MetricsEngine::Instance().DecrementQueueDepth();
            ++drained_local;
            AbandonOrDeadLetterOnShutdown(*payload);
        }
    }

    if (drained_local > 0) {
        std::lock_guard<std::mutex> lk(cv_mutex_);
        pending_ = (pending_ >= drained_local) ? (pending_ - drained_local) : 0;
    }
}

void WorkerPool::GracefulShutdown(std::chrono::seconds drain_timeout) {
    accepting_.store(false, std::memory_order_release);

    if (!workers_.empty() || delay_scheduler_.joinable()) {
        const auto deadline = std::chrono::steady_clock::now() + drain_timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            if (AllLocalQueuesEmpty() &&
                in_flight_count_.load(std::memory_order_acquire) == 0 &&
                DelayHeapEmpty()) {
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

    const auto enqueue_now = std::chrono::steady_clock::now();
    if (payload.enqueued_at == std::chrono::steady_clock::time_point{}) {
        payload.enqueued_at = enqueue_now;
    }
    payload.dispatch_enqueued_at = enqueue_now;

    std::string tenant_id = payload.tenant_id;
    // Producer path: push under worker.mutex, release it, then update pending_ under cv_mutex_.
    if (!local_queues_[target_worker]->TryPush(std::move(payload))) [[unlikely]] {
        MetricsEngine::Instance().IncrementBackpressureDrops(tenant_id);
        return false;
    }

    total_queue_depth_.fetch_add(1, std::memory_order_relaxed);
    MetricsEngine::Instance().IncrementQueueDepth();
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
            MetricsEngine::Instance().IncrementQueueDepth();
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
    const auto enqueue_now = std::chrono::steady_clock::now();
    payload.enqueued_at = enqueue_now;
    payload.dispatch_enqueued_at = enqueue_now;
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
        // Step 4 bisectability guard (replaced by DecodeForReplay in Step 5):
        // fail closed on any v1 record so we never replay a redacted/placeholder body.
        if (rec.sanitized_json.find("\"v\"") != std::string::npos) {
            continue;
        }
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

void WorkerPool::ScheduleDelayed(NotificationPayload payload, std::chrono::milliseconds delay) {
    const auto due_time = std::chrono::steady_clock::now() + std::max(std::chrono::milliseconds(1), delay);
    bool is_new_earliest = false;
    bool stopping = false;
    {
        std::lock_guard<std::mutex> lock(delay_mutex_);
        if (delay_stop_) {
            stopping = true;
        } else {
            is_new_earliest = delay_heap_.empty() || (due_time < delay_heap_.top().due_time);
            delay_heap_.push(DelayedItem{due_time, std::move(payload)});
        }
    }

    if (stopping) {
        AbandonOrDeadLetterOnShutdown(payload);
        return;
    }

    if (is_new_earliest) {
        delay_cv_.notify_one();
    }
}

void WorkerPool::DelaySchedulerLoop() {
    size_t rr = 0;
    while (true) {
        std::vector<NotificationPayload> due_batch;
        {
            std::unique_lock<std::mutex> lk(delay_mutex_);
            if (delay_heap_.empty()) {
                delay_cv_.wait(lk, [this]() {
                    return delay_stop_ || !delay_heap_.empty();
                });
                if (delay_stop_) {
                    break;
                }
                continue;
            }

            const auto next_due = delay_heap_.top().due_time;
            auto now = std::chrono::steady_clock::now();
            if (now < next_due) {
                delay_cv_.wait_until(lk, next_due, [this, next_due]() {
                    return delay_stop_ ||
                           (!delay_heap_.empty() && delay_heap_.top().due_time < next_due);
                });
                if (delay_stop_) {
                    break;
                }
                now = std::chrono::steady_clock::now();
            }

            while (!delay_heap_.empty() && delay_heap_.top().due_time <= now) {
                due_batch.push_back(
                    std::move(const_cast<DelayedItem&>(delay_heap_.top()).payload));
                delay_heap_.pop();
            }

            if (!due_batch.empty()) {
                in_flight_count_.fetch_add(due_batch.size(), std::memory_order_acq_rel);
            }
        }

        if (!due_batch.empty()) {
            const size_t batch_size = due_batch.size();
            for (auto& payload : due_batch) {
                if (!PushToAnyQueueAndNotify(payload, rr++)) {
                    const auto age = std::chrono::steady_clock::now() - payload.enqueued_at;
                    if (age >= config_.max_message_age) {
                        DeadLetterAndConfirm(
                            payload, ErrorCategory::TRANSIENT_HTTP_5XX, "max_message_age_exceeded");
                    } else {
                        ScheduleDelayed(std::move(payload), std::chrono::milliseconds(5));
                    }
                }
            }
            in_flight_count_.fetch_sub(batch_size, std::memory_order_release);
        }
    }
}

void WorkerPool::ProcessPayload(const NotificationPayload& payload, size_t worker_id) {
    const auto now = std::chrono::steady_clock::now();

    // Terminal check 1: message age >= max_message_age
    if ((now - payload.enqueued_at) >= config_.max_message_age) [[unlikely]] {
        DeadLetterAndConfirm(
            payload,
            ErrorCategory::TRANSIENT_HTTP_5XX,
            "Message exceeded max_message_age");
        return;
    }

    // Terminal check 2: attempt_count >= max_attempts
    if (payload.retry_count >= config_.max_retries) [[unlikely]] {
        DeadLetterAndConfirm(
            payload,
            ErrorCategory::INVALID_PAYLOAD,
            "Poison pill detected: attempt_count >= max_attempts");
        return;
    }

    const double observed_latency = MetricsEngine::Instance().GetAverageDeliveryLatency();
    std::string_view dynamic_route =
        RoutingAgent::Instance().DetermineOptimalRoute(payload, observed_latency);

    auto target_provider = ResolveProvider(payload);

    // Per-provider/channel circuit breaker guard.
    // Circuit-breaker-open deferrals do NOT increment attempt_count.
    auto breaker = cb_registry_->GetOrCreate(target_provider->Name(), dynamic_route);
    if (!breaker->AllowRequest()) [[unlikely]] {
        auto defer_delay = breaker->TimeUntilHalfOpen();
        if (defer_delay.count() <= 0) {
            defer_delay = std::chrono::milliseconds(
                std::max<long long>(1, static_cast<long long>(config_.retry_base_ms)));
        } else {
            defer_delay += std::chrono::milliseconds(1);
        }
        ScheduleDelayed(payload, defer_delay);
        return;
    }

    // Real downstream send attempt
    bool delivered = false;
    try {
        delivered = target_provider->Send(payload);
    } catch (...) {
        delivered = false;
    }
    if (delivered) [[likely]] {
        const auto enqueue_ts =
            (payload.dispatch_enqueued_at != std::chrono::steady_clock::time_point{})
                ? payload.dispatch_enqueued_at
                : payload.enqueued_at;
        const double dispatch_latency_s =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - enqueue_ts).count();
        MetricsEngine::Instance().RecordDeliveryLatency(dispatch_latency_s);
        breaker->RecordSuccess();
        if (ConfirmTerminal(payload) && payload.on_terminal) {
            payload.on_terminal(true);
        }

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

    // Only real downstream send attempts increment attempt_count (retry_count)
    NotificationPayload retry_payload = payload;
    retry_payload.retry_count += 1;

    // Check message age before retry exhaustion
    if ((std::chrono::steady_clock::now() - retry_payload.enqueued_at) >= config_.max_message_age) {
        DeadLetterAndConfirm(
        retry_payload,
        ErrorCategory::TRANSIENT_HTTP_5XX,
        "Message exceeded max_message_age");
        return;
    }

    if (retry_payload.retry_count >= config_.max_retries) {
        DeadLetterAndConfirm(
        retry_payload,
        ErrorCategory::TRANSIENT_HTTP_5XX,
        "Delivery failed and retries exhausted");
        return;
    }

    auto delay = RetryJitter::CalculateWait(
        retry_payload.retry_count, config_.retry_base_ms, config_.retry_max_ms);
    ScheduleDelayed(std::move(retry_payload), delay);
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
        MetricsEngine::Instance().DecrementQueueDepth();
        in_flight_count_.fetch_add(1, std::memory_order_acq_rel);
        ProcessPayload(*payload, worker_id);
        in_flight_count_.fetch_sub(1, std::memory_order_release);
    }
}
