#include <benchmark/benchmark.h>
#include "worker/WorkQueue.hpp"
#include "gateway/NotificationPayload.hpp"
#include <memory>

namespace {

NotificationPayload MakeBenchPayload() {
    return NotificationPayload{
        "msg-bench-0001",
        "tenant-alpha",
        "+15555550123",
        "SMS",
        "Your OTP secure verification login token is 4921",
        0,
        std::chrono::steady_clock::now()
    };
}

} // namespace

static void BM_PushPopQueue(benchmark::State& state) {
    BoundedWorkQueue<NotificationPayload> queue(1024);
    NotificationPayload payload = MakeBenchPayload();

    for (auto _ : state) {
        queue.TryPush(payload);
        auto out = queue.TryPop();
        benchmark::DoNotOptimize(out);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_PushPopQueue);

static void BM_PushPopQueue_Move(benchmark::State& state) {
    BoundedWorkQueue<NotificationPayload> queue(1024);

    for (auto _ : state) {
        NotificationPayload payload = MakeBenchPayload();
        queue.TryPush(std::move(payload));
        auto out = queue.TryPop();
        benchmark::DoNotOptimize(out);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_PushPopQueue_Move);

static void BM_StealContention(benchmark::State& state) {
    static std::unique_ptr<BoundedWorkQueue<NotificationPayload>> shared_queue;
    if (state.thread_index() == 0) {
        shared_queue = std::make_unique<BoundedWorkQueue<NotificationPayload>>(4096);
    }

    NotificationPayload payload = MakeBenchPayload();
    int64_t ops = 0;
    for (auto _ : state) {
        if (state.thread_index() == 0) {
            if (!shared_queue->TryPush(payload)) {
                auto out = shared_queue->TryPop();
                benchmark::DoNotOptimize(out);
            }
        } else {
            auto stolen = shared_queue->TrySteal();
            benchmark::DoNotOptimize(stolen);
        }
        ++ops;
    }
    state.SetItemsProcessed(ops);

    if (state.thread_index() == 0) {
        shared_queue.reset();
    }
}
BENCHMARK(BM_StealContention)->Threads(4);
