#include <gtest/gtest.h>
#include "gateway/Logger.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/WorkQueue.hpp"
#include "worker/WorkerPool.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

NotificationPayload MakePayload(const std::string& id,
                                std::chrono::steady_clock::time_point enqueued_at =
                                    std::chrono::steady_clock::now()) {
    return NotificationPayload{
        id,
        "tenant-alpha",
        "user@example.com",
        "SMS",
        "test body",
        0,
        enqueued_at
    };
}

class ExactOnceTrackingProvider : public NotificationProvider {
public:
    std::string Name() const override { return "exact_once_provider"; }

    bool Send(const NotificationPayload& payload) override {
        std::lock_guard<std::mutex> lock(mutex_);
        auto [it, inserted] = delivered_ids_.insert(payload.message_id);
        if (!inserted) {
            duplicate_count_.fetch_add(1, std::memory_order_relaxed);
        }
        return true;
    }

    size_t DeliveredCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_ids_.size();
    }

    int DuplicateCount() const {
        return duplicate_count_.load(std::memory_order_relaxed);
    }

    std::unordered_set<std::string> SnapshotDeliveredIds() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_ids_;
    }

private:
    mutable std::mutex mutex_;
    std::unordered_set<std::string> delivered_ids_;
    std::atomic<int> duplicate_count_{0};
};

class WakeupLatencyProvider : public NotificationProvider {
public:
    std::string Name() const override { return "wakeup_latency_provider"; }

    bool Send(const NotificationPayload&) override {
        const auto popped_at = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            last_send_time_ = popped_at;
            ++completed_;
        }
        cv_.notify_one();
        return true;
    }

    std::chrono::steady_clock::time_point WaitForCount(uint64_t target) {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [&]() { return completed_ >= target; });
        return last_send_time_;
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    uint64_t completed_{0};
    std::chrono::steady_clock::time_point last_send_time_{};
};

class ScopedLogSuppressor {
public:
    ScopedLogSuppressor() : prev_(SafeLogger::Instance().IsEnabled()) {
        SafeLogger::Instance().SetEnabled(false);
    }
    ~ScopedLogSuppressor() {
        SafeLogger::Instance().SetEnabled(prev_);
    }

private:
    bool prev_;
};

} // namespace

TEST(BoundedWorkQueueTest, PushPopStealOrderAndCapacity) {
    BoundedWorkQueue<NotificationPayload> queue(3);
    EXPECT_TRUE(queue.Empty());
    EXPECT_EQ(queue.Capacity(), 3u);
    EXPECT_FALSE(queue.TryPop().has_value());
    EXPECT_FALSE(queue.TrySteal().has_value());

    EXPECT_TRUE(queue.TryPush(MakePayload("1")));
    EXPECT_TRUE(queue.TryPush(MakePayload("2")));
    EXPECT_TRUE(queue.TryPush(MakePayload("3")));
    EXPECT_FALSE(queue.TryPush(MakePayload("4"))); // Bounded capacity enforced
    EXPECT_EQ(queue.Size(), 3u);

    // TrySteal locks the queue and pops from the back (newest = "3")
    auto stolen = queue.TrySteal();
    ASSERT_TRUE(stolen.has_value());
    EXPECT_EQ(stolen->message_id, "3");

    // TryPop moves from the front (oldest = "1")
    auto popped1 = queue.TryPop();
    ASSERT_TRUE(popped1.has_value());
    EXPECT_EQ(popped1->message_id, "1");

    auto popped2 = queue.TryPop();
    ASSERT_TRUE(popped2.has_value());
    EXPECT_EQ(popped2->message_id, "2");

    EXPECT_TRUE(queue.Empty());
    EXPECT_FALSE(queue.TryPop().has_value());
    EXPECT_FALSE(queue.TrySteal().has_value());

    // Push again after draining and verify TryStealIf checks predicate + pops from back
    auto old_ts = std::chrono::steady_clock::now() - std::chrono::milliseconds(50);
    EXPECT_TRUE(queue.TryPush(MakePayload("old-front", old_ts)));
    EXPECT_TRUE(queue.TryPush(MakePayload("new-back")));

    auto not_stolen = queue.TryStealIf([](const NotificationPayload&) { return false; });
    EXPECT_FALSE(not_stolen.has_value());
    EXPECT_EQ(queue.Size(), 2u);

    auto stolen_if = queue.TryStealIf([](const NotificationPayload& front) {
        return front.message_id == "old-front";
    });
    ASSERT_TRUE(stolen_if.has_value());
    EXPECT_EQ(stolen_if->message_id, "new-back");

    auto remaining = queue.TryPop();
    ASSERT_TRUE(remaining.has_value());
    EXPECT_EQ(remaining->message_id, "old-front");
    EXPECT_TRUE(queue.Empty());
}

TEST(BoundedWorkQueueStressTest, ExactOnce4Producers4ConsumersAcross1200Iterations) {
    constexpr size_t kNumQueues = 4;
    constexpr size_t kSmallCapacity = 4;
    constexpr size_t kNumProducers = 4;
    constexpr size_t kNumConsumers = 4;
    constexpr size_t kIterations = 1200;
    constexpr size_t kTasksPerProducer = 8;
    constexpr size_t kTasksPerIter = kNumProducers * kTasksPerProducer;
    constexpr size_t kTotalUniqueTasks = kIterations * kTasksPerIter;

    std::array<std::unique_ptr<BoundedWorkQueue<NotificationPayload>>, kNumQueues> queues;
    for (size_t i = 0; i < kNumQueues; ++i) {
        queues[i] = std::make_unique<BoundedWorkQueue<NotificationPayload>>(kSmallCapacity);
    }

    std::vector<std::atomic<int>> consumed_counts(kTotalUniqueTasks);
    for (auto& c : consumed_counts) {
        c.store(0, std::memory_order_relaxed);
    }

    std::atomic<size_t> iter_consumed{0};
    std::barrier phase_barrier(kNumProducers + kNumConsumers, [&]() noexcept {
        // Reset per-iteration counter on barrier completion when needed is handled
        // explicitly between phases; no-op completion keeps TSAN reasoning trivial.
    });

    std::vector<std::thread> producers;
    std::vector<std::thread> consumers;
    producers.reserve(kNumProducers);
    consumers.reserve(kNumConsumers);

    for (size_t p = 0; p < kNumProducers; ++p) {
        producers.emplace_back([&, p]() {
            for (size_t iter = 0; iter < kIterations; ++iter) {
                phase_barrier.arrive_and_wait();

                const size_t base_id = iter * kTasksPerIter + p * kTasksPerProducer;
                for (size_t t = 0; t < kTasksPerProducer; ++t) {
                    const size_t unique_id = base_id + t;
                    size_t target_q = (p + t + iter) % kNumQueues;
                    NotificationPayload task = MakePayload(std::to_string(unique_id));
                    while (!queues[target_q]->TryPush(task)) {
                        target_q = (target_q + 1) % kNumQueues;
                        std::this_thread::yield();
                    }
                }

                phase_barrier.arrive_and_wait();
            }
        });
    }

    for (size_t c = 0; c < kNumConsumers; ++c) {
        consumers.emplace_back([&, c]() {
            for (size_t iter = 0; iter < kIterations; ++iter) {
                if (c == 0) {
                    iter_consumed.store(0, std::memory_order_relaxed);
                }
                phase_barrier.arrive_and_wait();

                while (iter_consumed.load(std::memory_order_acquire) < kTasksPerIter) {
                    // Own queue first (TryPop), then steal from victim queues (TrySteal -> pop_back)
                    std::optional<NotificationPayload> task = queues[c]->TryPop();
                    if (!task) {
                        for (size_t offset = 1; offset < kNumQueues; ++offset) {
                            size_t victim = (c + offset) % kNumQueues;
                            task = queues[victim]->TrySteal();
                            if (task) {
                                break;
                            }
                        }
                    }

                    if (task) {
                        const size_t id = std::stoull(task->message_id);
                        consumed_counts[id].fetch_add(1, std::memory_order_relaxed);
                        iter_consumed.fetch_add(1, std::memory_order_release);
                    } else {
                        std::this_thread::yield();
                    }
                }

                phase_barrier.arrive_and_wait();
            }
        });
    }

    for (auto& th : producers) {
        th.join();
    }
    for (auto& th : consumers) {
        th.join();
    }

    for (size_t q = 0; q < kNumQueues; ++q) {
        EXPECT_TRUE(queues[q]->Empty());
    }

    for (size_t id = 0; id < kTotalUniqueTasks; ++id) {
        EXPECT_EQ(consumed_counts[id].load(std::memory_order_relaxed), 1)
            << "Task ID " << id << " was not consumed exact-once";
    }
}

TEST(WorkerPoolWorkStealingTest, FourProducersFourWorkersExactOnceSmallCapacity) {
    ScopedLogSuppressor suppress_logs;
    auto provider = std::make_shared<ExactOnceTrackingProvider>();

    WorkerPoolConfig cfg;
    cfg.deque_capacity = 4; // Small capacity per worker queue (total 16)
    WorkerPool pool(4, provider, cfg);
    pool.Start();

    constexpr int kNumProducers = 4;
    constexpr int kTasksPerProducer = 250; // 1,000 unique tasks total
    std::mutex accepted_mutex;
    std::vector<std::string> accepted_ids;
    accepted_ids.reserve(kNumProducers * kTasksPerProducer);

    std::vector<std::thread> producers;
    producers.reserve(kNumProducers);
    for (int p = 0; p < kNumProducers; ++p) {
        producers.emplace_back([&, p]() {
            std::vector<std::string> local_accepted;
            local_accepted.reserve(kTasksPerProducer);
            for (int i = 0; i < kTasksPerProducer; ++i) {
                std::string id = "wp-" + std::to_string(p) + "-" + std::to_string(i);
                auto old_ts = std::chrono::steady_clock::now() - std::chrono::milliseconds(25);
                NotificationPayload payload = MakePayload(id, old_ts);
                while (!pool.EnqueuePayload(payload, true)) {
                    std::this_thread::yield();
                }
                local_accepted.push_back(std::move(id));
            }
            std::lock_guard<std::mutex> lock(accepted_mutex);
            accepted_ids.insert(accepted_ids.end(), local_accepted.begin(), local_accepted.end());
        });
    }

    for (auto& th : producers) {
        th.join();
    }

    pool.GracefulShutdown(std::chrono::seconds(5));

    EXPECT_EQ(provider->DuplicateCount(), 0);
    EXPECT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 0u);
    EXPECT_EQ(provider->DeliveredCount(), accepted_ids.size());

    auto delivered = provider->SnapshotDeliveredIds();
    for (const auto& id : accepted_ids) {
        EXPECT_TRUE(delivered.contains(id)) << "Missing accepted ID: " << id;
    }
}

TEST(WorkerPoolWakeupLatencyTest, IdleSingleWorkerP50Under100Us) {
    ScopedLogSuppressor suppress_logs;
    auto provider = std::make_shared<WakeupLatencyProvider>();

    WorkerPoolConfig cfg;
    cfg.deque_capacity = 64;
    WorkerPool pool(1, provider, cfg);
    pool.Start();

    constexpr uint64_t kWarmup = 20;
    constexpr uint64_t kSamples = 600;

    for (uint64_t i = 0; i < kWarmup; ++i) {
        std::this_thread::sleep_for(std::chrono::microseconds(200));
        ASSERT_TRUE(pool.EnqueuePayload(MakePayload("warmup-" + std::to_string(i)), true));
        provider->WaitForCount(i + 1);
    }

    std::vector<double> latencies_us;
    latencies_us.reserve(kSamples);

    for (uint64_t i = 0; i < kSamples; ++i) {
        // Ensure the single worker has returned to cv_.wait(...) before pushing.
        std::this_thread::sleep_for(std::chrono::microseconds(200));
        const auto t_push = std::chrono::steady_clock::now();
        ASSERT_TRUE(pool.EnqueuePayload(
            MakePayload("wakeup-" + std::to_string(i), t_push), true));
        const auto t_pop = provider->WaitForCount(kWarmup + i + 1);
        const double latency_us =
            std::chrono::duration<double, std::micro>(t_pop - t_push).count();
        latencies_us.push_back(latency_us);
    }

    pool.GracefulShutdown(std::chrono::seconds(5));

    std::sort(latencies_us.begin(), latencies_us.end());
    const auto percentile = [&](double p) -> double {
        const size_t idx = static_cast<size_t>(p * static_cast<double>(latencies_us.size() - 1));
        return latencies_us[idx];
    };

    const double p50_us = percentile(0.50);
    const double p95_us = percentile(0.95);
    const double p99_us = percentile(0.99);

    std::cout << "[WAKEUP LATENCY] samples=" << kSamples
              << " p50=" << p50_us << " us"
              << " p95=" << p95_us << " us"
              << " p99=" << p99_us << " us\n";

#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__) || \
    __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
    constexpr double kMaxP50WakeupLatencyUs = 500.0;
#else
    constexpr double kMaxP50WakeupLatencyUs = 100.0;
#endif
    EXPECT_LT(p50_us, kMaxP50WakeupLatencyUs);
}
