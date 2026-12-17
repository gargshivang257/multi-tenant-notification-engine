#include <benchmark/benchmark.h>
#include "gateway/IdempotencyEngine.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "gateway/MetricsEngine.hpp"
#include "worker/WorkQueue.hpp"
#include "agent/RoutingAgent.hpp"

static void BM_Pipeline_E2E(benchmark::State& state) {
    IdempotencyEngine idempotency(std::chrono::seconds(60), "127.0.0.1", 6379);
    idempotency.SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
        return true;
    });
    ShardedRateLimiter rate_limiter(10000000.0, 1.0);
    BoundedWorkQueue<NotificationPayload> queue(1024);

    const std::string tenant = "tenant-alpha";
    const std::string body = "Your OTP secure verification login token is 4921";
    NotificationPayload payload{
        "msg-e2e-1",
        tenant,
        "+15555550123",
        "SMS",
        body,
        0,
        std::chrono::steady_clock::now()
    };

    for (auto _ : state) {
        std::string hash = idempotency.ComputeSha256(body);
        bool unique = idempotency.TryInsert(hash, tenant);
        bool allowed = rate_limiter.AllowRequest(tenant);
        MetricsEngine::Instance().IncrementIngestionCount(tenant, (unique && allowed) ? 200 : 429);

        queue.TryPush(payload);
        auto popped = queue.TryPop();
        if (popped) {
            std::string_view route = RoutingAgent::Instance().DetermineOptimalRoute(*popped, 0.142);
            benchmark::DoNotOptimize(route);
        }
        MetricsEngine::Instance().RecordDeliveryLatency(0.002);
    }
}
BENCHMARK(BM_Pipeline_E2E);
