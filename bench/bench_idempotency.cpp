#include <benchmark/benchmark.h>
#include "gateway/IdempotencyEngine.hpp"
#include <memory>
#include <string>

#include <benchmark/benchmark.h>
#include "gateway/IdempotencyEngine.hpp"
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace {

inline std::string ComputeFnv1a64Hex(std::string_view input) {
    constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
    constexpr uint64_t kFnvPrime = 1099511628211ULL;
    uint64_t hash = kFnvOffsetBasis;
    for (unsigned char c : input) {
        hash ^= static_cast<uint64_t>(c);
        hash *= kFnvPrime;
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<size_t>(i)] = kHex[hash & 0xFULL];
        hash >>= 4;
    }
    return out;
}

} // namespace

static void BM_SHA256_HexEncode(benchmark::State& state) {
    IdempotencyEngine engine(std::chrono::seconds(60), "127.0.0.1", 0);
    const std::string body = "Your OTP secure verification login token is 4921 for tenant-alpha";

    for (auto _ : state) {
        std::string hash = engine.ComputeSha256(body);
        benchmark::DoNotOptimize(hash);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_SHA256_HexEncode);

static void BM_FNV1a64_HexEncode(benchmark::State& state) {
    const std::string body = "Your OTP secure verification login token is 4921 for tenant-alpha";

    for (auto _ : state) {
        std::string hash = ComputeFnv1a64Hex(body);
        benchmark::DoNotOptimize(hash);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_FNV1a64_HexEncode);

static void BM_BuildDedupKey_WithClientKey(benchmark::State& state) {
    IdempotencyEngine engine(std::chrono::seconds(60), "127.0.0.1", 0);
    NotificationPayload payload{
        "msg-1", "tenant-alpha", "+15555550123", "SMS",
        "Your OTP secure verification login token is 4921", 0,
        std::chrono::steady_clock::now(), "idem-key-12345", "otp_tpl"
    };

    for (auto _ : state) {
        std::string key = engine.BuildDedupKey(payload);
        benchmark::DoNotOptimize(key);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_BuildDedupKey_WithClientKey);

static void BM_BuildDedupKey_FallbackSha256(benchmark::State& state) {
    IdempotencyEngine engine(std::chrono::seconds(60), "127.0.0.1", 0);
    NotificationPayload payload{
        "msg-1", "tenant-alpha", "+15555550123", "SMS",
        "Your OTP secure verification login token is 4921", 0,
        std::chrono::steady_clock::now(), "", "otp_tpl"
    };

    for (auto _ : state) {
        std::string key = engine.BuildDedupKey(payload);
        benchmark::DoNotOptimize(key);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_BuildDedupKey_FallbackSha256);

static void BM_TryInsert_Serialized(benchmark::State& state) {
    static std::unique_ptr<IdempotencyEngine> engine;
    if (state.thread_index() == 0) {
        engine = std::make_unique<IdempotencyEngine>(
            std::chrono::seconds(60), "127.0.0.1", 6379,
            RedisFallbackPolicy::LOCAL_LRU, 100000);
        engine->SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
            return true;
        });
    }

    const std::string key = "bench-key-" + std::to_string(state.thread_index());
    for (auto _ : state) {
        bool inserted = engine->TryInsert(key, "tenant-alpha");
        benchmark::DoNotOptimize(inserted);
    }
    state.SetItemsProcessed(state.iterations());

    if (state.thread_index() == 0) {
        engine.reset();
    }
}
BENCHMARK(BM_TryInsert_Serialized)->Threads(1)->Threads(4);
