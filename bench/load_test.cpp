#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/NotificationPayload.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "gateway/TelemetryServer.hpp"
#include "providers/CircuitBreaker.hpp"
#include "providers/MockProvider.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/DlqManager.hpp"
#include "worker/WorkerPool.hpp"

namespace {

enum class ScenarioMode {
    ALL,
    STEADY,
    NOISY,
    CHAOS,
    SOAK,
    FAIRNESS
};

struct LoadTestOptions {
    uint64_t messages{200000};
    size_t producers{4};
    size_t workers{4};
    ScenarioMode scenario{ScenarioMode::ALL};
    uint64_t duration_sec{0};
    uint16_t metrics_port{0};
    std::string redis_host{"127.0.0.1"};
    int redis_port{6379};
    double mean_latency_ms{0.5};
    double jitter_ms{0.25};
};

void PrintUsage(const char* prog_name) {
    std::cout
        << "Usage: " << prog_name << " [options]\n"
        << "  --messages <N>              Total messages per scenario (default: 200000)\n"
        << "  --producers <N>             Producer thread count (default: 4)\n"
        << "  --workers <N>               WorkerPool thread count (default: 4)\n"
        << "  --scenario <all|steady|noisy|chaos|soak|fairness>  Scenario to run (default: all)\n"
        << "  --duration <sec>            Timed mode in seconds (0 = fixed count, default: 0)\n"
        << "  --metrics-port <port>       Start TelemetryServer on port (0 = disabled, default: 0)\n"
        << "  --redis-host <host>         Redis host for soak/fairness (default: 127.0.0.1)\n"
        << "  --redis-port <port>         Redis port for soak/fairness (default: 6379)\n"
        << "  --mean-latency-ms <ms>      MockProvider mean latency in ms for soak (default: 0.5)\n"
        << "  --jitter-ms <ms>            MockProvider jitter in ms for soak (default: 0.25)\n"
        << "  --help                      Show this help message\n";
}

bool ParseUint64(const char* str, uint64_t& out) {
    if (str == nullptr || *str == '\0') {
        return false;
    }
    char* end = nullptr;
    unsigned long long val = std::strtoull(str, &end, 10);
    if (end == str || *end != '\0') {
        return false;
    }
    out = static_cast<uint64_t>(val);
    return true;
}

bool ParseArgs(int argc, char* argv[], LoadTestOptions& opts, bool& show_help) {
    show_help = false;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            show_help = true;
            return true;
        } else if (arg == "--messages" && i + 1 < argc) {
            uint64_t val = 0;
            if (!ParseUint64(argv[++i], val) || val == 0) {
                std::cerr << "Invalid --messages value.\n";
                return false;
            }
            opts.messages = val;
        } else if (arg == "--producers" && i + 1 < argc) {
            uint64_t val = 0;
            if (!ParseUint64(argv[++i], val) || val == 0) {
                std::cerr << "Invalid --producers value.\n";
                return false;
            }
            opts.producers = static_cast<size_t>(val);
        } else if (arg == "--workers" && i + 1 < argc) {
            uint64_t val = 0;
            if (!ParseUint64(argv[++i], val) || val == 0) {
                std::cerr << "Invalid --workers value.\n";
                return false;
            }
            opts.workers = static_cast<size_t>(val);
        } else if (arg == "--scenario" && i + 1 < argc) {
            std::string_view val(argv[++i]);
            if (val == "all") {
                opts.scenario = ScenarioMode::ALL;
            } else if (val == "steady") {
                opts.scenario = ScenarioMode::STEADY;
            } else if (val == "noisy") {
                opts.scenario = ScenarioMode::NOISY;
            } else if (val == "chaos") {
                opts.scenario = ScenarioMode::CHAOS;
            } else if (val == "soak") {
                opts.scenario = ScenarioMode::SOAK;
            } else if (val == "fairness") {
                opts.scenario = ScenarioMode::FAIRNESS;
            } else {
                std::cerr << "Invalid --scenario value: " << val << "\n";
                return false;
            }
        } else if (arg == "--duration" && i + 1 < argc) {
            uint64_t val = 0;
            if (!ParseUint64(argv[++i], val)) {
                std::cerr << "Invalid --duration value.\n";
                return false;
            }
            opts.duration_sec = val;
        } else if (arg == "--metrics-port" && i + 1 < argc) {
            uint64_t val = 0;
            if (!ParseUint64(argv[++i], val) || val > 65535) {
                std::cerr << "Invalid --metrics-port value.\n";
                return false;
            }
            opts.metrics_port = static_cast<uint16_t>(val);
        } else if (arg == "--redis-host" && i + 1 < argc) {
            opts.redis_host = argv[++i];
        } else if (arg == "--redis-port" && i + 1 < argc) {
            uint64_t val = 0;
            if (!ParseUint64(argv[++i], val) || val > 65535) {
                std::cerr << "Invalid --redis-port value.\n";
                return false;
            }
            opts.redis_port = static_cast<int>(val);
        } else if (arg == "--mean-latency-ms" && i + 1 < argc) {
            opts.mean_latency_ms = std::atof(argv[++i]);
        } else if (arg == "--jitter-ms" && i + 1 < argc) {
            opts.jitter_ms = std::atof(argv[++i]);
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            return false;
        }
    }
    return true;
}

class LatencyCollector {
public:
    explicit LatencyCollector(size_t reserve_per_thread = 65536)
        : reserve_per_thread_(reserve_per_thread) {}

    void RecordNs(uint64_t latency_ns) {
        struct ThreadMap {
            std::unordered_map<LatencyCollector*, std::vector<uint64_t>> buffers;
            ~ThreadMap() {
                for (auto& [owner, vec] : buffers) {
                    if (owner != nullptr && !vec.empty()) {
                        owner->FlushThreadSamples(std::move(vec));
                    }
                }
            }
        };
        thread_local ThreadMap tls;

        auto& vec = tls.buffers[this];
        if (vec.capacity() < reserve_per_thread_) {
            vec.reserve(reserve_per_thread_);
        }
        vec.push_back(latency_ns);
    }

    // Must be called only after WorkerPool::GracefulShutdown() has joined all worker threads.
    std::vector<uint64_t> CollectAll() {
        std::lock_guard<std::mutex> lock(mutex_);
        size_t total = 0;
        for (const auto& batch : batches_) {
            total += batch.size();
        }
        std::vector<uint64_t> merged;
        merged.reserve(total);
        for (const auto& batch : batches_) {
            merged.insert(merged.end(), batch.begin(), batch.end());
        }
        batches_.clear();
        return merged;
    }

private:
    void FlushThreadSamples(std::vector<uint64_t>&& samples) {
        std::lock_guard<std::mutex> lock(mutex_);
        batches_.push_back(std::move(samples));
    }

    size_t reserve_per_thread_;
    std::mutex mutex_;
    std::vector<std::vector<uint64_t>> batches_;
};

struct LatencyStats {
    size_t count{0};
    double p50_us{0.0};
    double p95_us{0.0};
    double p99_us{0.0};
    double p999_us{0.0};
    double max_us{0.0};
};

LatencyStats ComputeLatencyStats(std::vector<uint64_t>& samples_ns) {
    LatencyStats stats;
    if (samples_ns.empty()) {
        return stats;
    }
    std::sort(samples_ns.begin(), samples_ns.end());
    stats.count = samples_ns.size();
    auto pct = [&](double q) -> double {
        size_t idx = static_cast<size_t>(q * static_cast<double>(stats.count - 1));
        return static_cast<double>(samples_ns[idx]) / 1000.0;
    };
    stats.p50_us = pct(0.50);
    stats.p95_us = pct(0.95);
    stats.p99_us = pct(0.99);
    stats.p999_us = pct(0.999);
    stats.max_us = static_cast<double>(samples_ns.back()) / 1000.0;
    return stats;
}

class LoadTestProvider : public NotificationProvider {
public:
    LoadTestProvider(LatencyCollector* all_collector,
                     LatencyCollector* tenant_filter_collector = nullptr,
                     std::string filter_tenant = "",
                     bool record_prom_latency = false)
        : all_collector_(all_collector),
          tenant_filter_collector_(tenant_filter_collector),
          filter_tenant_(std::move(filter_tenant)),
          record_prom_latency_(record_prom_latency) {}

    std::string Name() const override { return "mock_provider"; }

    bool Send(const NotificationPayload& payload) override {
        total_attempts_.fetch_add(1, std::memory_order_relaxed);
        if (fail_mode_.load(std::memory_order_relaxed)) {
            return false;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto delta = (now >= payload.enqueued_at)
                               ? std::chrono::duration_cast<std::chrono::nanoseconds>(now - payload.enqueued_at).count()
                               : 0;
        const uint64_t ns = static_cast<uint64_t>(delta);

        if (all_collector_ != nullptr) {
            all_collector_->RecordNs(ns);
        }
        if (tenant_filter_collector_ != nullptr && payload.tenant_id == filter_tenant_) {
            tenant_filter_collector_->RecordNs(ns);
        }
        if (record_prom_latency_) {
            MetricsEngine::Instance().RecordDeliveryLatency(static_cast<double>(ns) / 1e9);
        }

        delivered_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    void SetFailMode(bool fail) noexcept {
        fail_mode_.store(fail, std::memory_order_relaxed);
    }

    uint64_t TotalAttempts() const noexcept {
        return total_attempts_.load(std::memory_order_relaxed);
    }

    uint64_t DeliveredCount() const noexcept {
        return delivered_count_.load(std::memory_order_relaxed);
    }

private:
    std::atomic<bool> fail_mode_{false};
    std::atomic<uint64_t> total_attempts_{0};
    std::atomic<uint64_t> delivered_count_{0};
    LatencyCollector* all_collector_{nullptr};
    LatencyCollector* tenant_filter_collector_{nullptr};
    std::string filter_tenant_;
    bool record_prom_latency_{false};
};

struct ScenarioResult {
    std::string name;
    uint64_t submitted{0};
    uint64_t delivered{0};
    uint64_t rate_limited{0};
    uint64_t deduplicated{0};
    uint64_t backpressure_dropped{0};
    uint64_t dlq_routed{0};
    int64_t lost{0};
    double elapsed_sec{0.0};
    double throughput_msg_sec{0.0};
    LatencyStats latency;
    bool passed{true};
    std::string notes;
};

int64_t ComputeLostCount(uint64_t submitted,
                         uint64_t delivered,
                         uint64_t dlq_routed,
                         uint64_t rate_limited,
                         uint64_t deduplicated,
                         uint64_t backpressure_dropped) {
    const uint64_t accounted = delivered + dlq_routed + rate_limited + deduplicated + backpressure_dropped;
    return static_cast<int64_t>(submitted) - static_cast<int64_t>(accounted);
}

std::string MakeUniqueId(size_t producer_idx, uint64_t seq) {
    return "lt-" + std::to_string(producer_idx) + "-" + std::to_string(seq);
}

// ============================================================================
// Scenario 1: Steady-State Multi-Tenant Throughput
// ============================================================================
ScenarioResult RunSteadyStateScenario(const LoadTestOptions& opts) {
    MetricsEngine::Instance().ResetForTesting();

    const std::vector<std::string> tenants = {
        "tenant_alpha", "tenant_beta", "tenant_gamma", "tenant_delta"
    };

    IdempotencyEngine idempotency(
        std::chrono::seconds(60), "127.0.0.1", 0, RedisFallbackPolicy::LOCAL_LRU, 100000);
    idempotency.SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
        return true;
    });

    ShardedRateLimiter rate_limiter(10000000.0, 1.0);
    for (const auto& t : tenants) {
        rate_limiter.SetTenantQuota(t, 2500000.0, 2500000.0);
    }

    LatencyCollector latencies(std::max<size_t>(1024, opts.messages / std::max<size_t>(1, opts.workers)));
    auto provider = std::make_shared<LoadTestProvider>(
        &latencies, nullptr, "", opts.metrics_port > 0);

    WorkerPoolConfig wp_cfg;
    wp_cfg.deque_capacity = 65536;
    WorkerPool pool(opts.workers, provider, wp_cfg);
    pool.Start();

    std::atomic<uint64_t> submitted{0};
    std::atomic<uint64_t> rate_limited{0};
    std::atomic<uint64_t> deduplicated{0};
    std::atomic<uint64_t> backpressure_dropped{0};

    const auto start_time = std::chrono::steady_clock::now();
    const auto deadline = start_time + std::chrono::seconds(opts.duration_sec);

    {
        std::vector<std::jthread> producer_threads;
        producer_threads.reserve(opts.producers);

        for (size_t p = 0; p < opts.producers; ++p) {
            const uint64_t base_count = opts.messages / opts.producers;
            const uint64_t rem = (p == 0) ? (opts.messages % opts.producers) : 0;
            const uint64_t target_count = base_count + rem;

            producer_threads.emplace_back([&, p, target_count]() {
                uint64_t seq = 0;
                while (true) {
                    if (opts.duration_sec > 0) {
                        if (std::chrono::steady_clock::now() >= deadline) {
                            break;
                        }
                    } else if (seq >= target_count) {
                        break;
                    }

                    const std::string& tenant = tenants[(p + seq) % tenants.size()];
                    const std::string msg_id = MakeUniqueId(p, seq);
                    ++seq;

                    submitted.fetch_add(1, std::memory_order_relaxed);

                    if (!rate_limiter.AllowRequest(tenant)) {
                        MetricsEngine::Instance().IncrementIngestionCount(tenant, 429);
                        rate_limited.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }

                    std::string hash = idempotency.ComputeSha256(msg_id);
                    if (!idempotency.TryInsert(hash, tenant)) {
                        MetricsEngine::Instance().IncrementIngestionCount(tenant, 409);
                        deduplicated.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }

                    MetricsEngine::Instance().IncrementIngestionCount(tenant, 200);

                    NotificationPayload payload{
                        msg_id,
                        tenant,
                        "+15555550100",
                        "SMS",
                        "Steady-state notification payload",
                        0,
                        std::chrono::steady_clock::now()
                    };

                    if (!pool.EnqueuePayload(std::move(payload), (seq % 2) == 0)) {
                        backpressure_dropped.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
        }
    }

    pool.GracefulShutdown(std::chrono::seconds(30));
    const auto end_time = std::chrono::steady_clock::now();

    auto samples = latencies.CollectAll();
    ScenarioResult res;
    res.name = "1. Steady-State";
    res.submitted = submitted.load(std::memory_order_relaxed);
    res.delivered = provider->DeliveredCount();
    res.rate_limited = rate_limited.load(std::memory_order_relaxed);
    res.deduplicated = deduplicated.load(std::memory_order_relaxed);
    res.backpressure_dropped = backpressure_dropped.load(std::memory_order_relaxed);
    res.dlq_routed = pool.GetDlqManager().GetTotalRoutedCount();
    res.lost = ComputeLostCount(
        res.submitted, res.delivered, res.dlq_routed,
        res.rate_limited, res.deduplicated, res.backpressure_dropped);
    res.elapsed_sec = std::chrono::duration<double>(end_time - start_time).count();
    res.throughput_msg_sec = (res.elapsed_sec > 0.0)
                                 ? (static_cast<double>(res.submitted) / res.elapsed_sec)
                                 : 0.0;
    res.latency = ComputeLatencyStats(samples);
    res.passed = (res.lost == 0 && res.delivered > 0);
    return res;
}

// ============================================================================
// Scenario 2: Noisy-Neighbor Isolation
// ============================================================================
ScenarioResult RunNoisyNeighborScenario(const LoadTestOptions& opts) {
    MetricsEngine::Instance().ResetForTesting();

    IdempotencyEngine idempotency(
        std::chrono::seconds(60), "127.0.0.1", 0, RedisFallbackPolicy::LOCAL_LRU, 100000);
    idempotency.SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
        return true;
    });

    ShardedRateLimiter rate_limiter(5000000.0, 1.0);
    rate_limiter.SetTenantQuota("tenant_noisy", 1000.0, 500.0);
    rate_limiter.SetTenantQuota("tenant_good", 1000000.0, 1000000.0);

    LatencyCollector all_latencies(std::max<size_t>(1024, opts.messages / std::max<size_t>(1, opts.workers)));
    LatencyCollector good_latencies(std::max<size_t>(1024, opts.messages / 4));
    auto provider = std::make_shared<LoadTestProvider>(
        &all_latencies, &good_latencies, "tenant_good", opts.metrics_port > 0);

    WorkerPoolConfig wp_cfg;
    wp_cfg.deque_capacity = 65536;
    WorkerPool pool(opts.workers, provider, wp_cfg);
    pool.Start();

    std::atomic<uint64_t> submitted{0};
    std::atomic<uint64_t> rate_limited{0};
    std::atomic<uint64_t> deduplicated{0};
    std::atomic<uint64_t> backpressure_dropped{0};

    std::atomic<uint64_t> noisy_submitted{0};
    std::atomic<uint64_t> noisy_accepted{0};
    std::atomic<uint64_t> noisy_limited{0};

    std::atomic<uint64_t> good_submitted{0};
    std::atomic<uint64_t> good_accepted{0};
    std::atomic<uint64_t> good_limited{0};

    const auto start_time = std::chrono::steady_clock::now();
    const auto deadline = start_time + std::chrono::seconds(opts.duration_sec);

    const size_t total_producers = std::max<size_t>(2, opts.producers);
    const size_t good_producers = 1;
    const size_t noisy_producers = total_producers - good_producers;

    const uint64_t good_total = (opts.messages * 20) / 100; // 20% steady good traffic
    const uint64_t noisy_total = opts.messages - good_total; // 80% noisy blast

    {
        std::vector<std::jthread> producer_threads;
        producer_threads.reserve(total_producers);

        for (size_t p = 0; p < total_producers; ++p) {
            const bool is_good = (p == 0);
            const uint64_t target_count = is_good
                ? good_total
                : (noisy_total / noisy_producers) + ((p == 1) ? (noisy_total % noisy_producers) : 0);

            producer_threads.emplace_back([&, p, is_good, target_count]() {
                const std::string tenant = is_good ? "tenant_good" : "tenant_noisy";
                uint64_t seq = 0;
                while (true) {
                    if (opts.duration_sec > 0) {
                        if (std::chrono::steady_clock::now() >= deadline) {
                            break;
                        }
                    } else if (seq >= target_count) {
                        break;
                    }

                    const std::string msg_id = MakeUniqueId(p, seq);
                    ++seq;

                    submitted.fetch_add(1, std::memory_order_relaxed);
                    if (is_good) {
                        good_submitted.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        noisy_submitted.fetch_add(1, std::memory_order_relaxed);
                    }

                    if (!rate_limiter.AllowRequest(tenant)) {
                        MetricsEngine::Instance().IncrementIngestionCount(tenant, 429);
                        rate_limited.fetch_add(1, std::memory_order_relaxed);
                        if (is_good) {
                            good_limited.fetch_add(1, std::memory_order_relaxed);
                        } else {
                            noisy_limited.fetch_add(1, std::memory_order_relaxed);
                        }
                        continue;
                    }

                    std::string hash = idempotency.ComputeSha256(msg_id);
                    if (!idempotency.TryInsert(hash, tenant)) {
                        MetricsEngine::Instance().IncrementIngestionCount(tenant, 409);
                        deduplicated.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }

                    MetricsEngine::Instance().IncrementIngestionCount(tenant, 200);
                    if (is_good) {
                        good_accepted.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        noisy_accepted.fetch_add(1, std::memory_order_relaxed);
                    }

                    NotificationPayload payload{
                        msg_id,
                        tenant,
                        "+15555550101",
                        "SMS",
                        "Noisy neighbor isolation test",
                        0,
                        std::chrono::steady_clock::now()
                    };

                    if (!pool.EnqueuePayload(std::move(payload), is_good)) {
                        backpressure_dropped.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
        }
    }

    pool.GracefulShutdown(std::chrono::seconds(30));
    const auto end_time = std::chrono::steady_clock::now();

    auto all_samples = all_latencies.CollectAll();
    auto good_samples = good_latencies.CollectAll();
    LatencyStats good_stats = ComputeLatencyStats(good_samples);

    const uint64_t n_sub = noisy_submitted.load(std::memory_order_relaxed);
    const uint64_t n_acc = noisy_accepted.load(std::memory_order_relaxed);
    const uint64_t g_sub = good_submitted.load(std::memory_order_relaxed);
    const uint64_t g_acc = good_accepted.load(std::memory_order_relaxed);

    const double noisy_pct = (n_sub > 0) ? (100.0 * static_cast<double>(n_acc) / static_cast<double>(n_sub)) : 0.0;
    const double good_pct = (g_sub > 0) ? (100.0 * static_cast<double>(g_acc) / static_cast<double>(g_sub)) : 0.0;

    std::ostringstream note;
    note << std::fixed << std::setprecision(2)
         << "tenant_noisy accept=" << n_acc << "/" << n_sub << " (" << noisy_pct << "%)"
         << " | tenant_good accept=" << g_acc << "/" << g_sub << " (" << good_pct << "%)"
         << " | tenant_good p99=" << good_stats.p99_us << " us";

    ScenarioResult res;
    res.name = "2. Noisy-Neighbor";
    res.submitted = submitted.load(std::memory_order_relaxed);
    res.delivered = provider->DeliveredCount();
    res.rate_limited = rate_limited.load(std::memory_order_relaxed);
    res.deduplicated = deduplicated.load(std::memory_order_relaxed);
    res.backpressure_dropped = backpressure_dropped.load(std::memory_order_relaxed);
    res.dlq_routed = pool.GetDlqManager().GetTotalRoutedCount();
    res.lost = ComputeLostCount(
        res.submitted, res.delivered, res.dlq_routed,
        res.rate_limited, res.deduplicated, res.backpressure_dropped);
    res.elapsed_sec = std::chrono::duration<double>(end_time - start_time).count();
    res.throughput_msg_sec = (res.elapsed_sec > 0.0)
                                 ? (static_cast<double>(res.submitted) / res.elapsed_sec)
                                 : 0.0;
    res.latency = ComputeLatencyStats(all_samples);
    res.passed = (res.lost == 0 && good_pct >= 99.0 && noisy_limited.load() > 0);
    res.notes = note.str();
    return res;
}

// ============================================================================
// Scenario 3: Chaos / Fault Injection (Circuit Breaker + Retry + DLQ)
// ============================================================================
ScenarioResult RunChaosScenario(const LoadTestOptions& opts) {
    MetricsEngine::Instance().ResetForTesting();

    IdempotencyEngine idempotency(
        std::chrono::seconds(60), "127.0.0.1", 0, RedisFallbackPolicy::LOCAL_LRU, 100000);
    idempotency.SetRedisHookForTesting([](const std::string&, long long) -> std::optional<bool> {
        return true;
    });

    ShardedRateLimiter rate_limiter(10000000.0, 1.0);
    rate_limiter.SetDefaultQuota(2500000.0, 2500000.0);

    LatencyCollector latencies(std::max<size_t>(1024, opts.messages / std::max<size_t>(1, opts.workers)));
    auto provider = std::make_shared<LoadTestProvider>(
        &latencies, nullptr, "", opts.metrics_port > 0);

    WorkerPoolConfig wp_cfg;
    wp_cfg.max_retries = 3;
    wp_cfg.retry_base_ms = 2.0;
    wp_cfg.retry_max_ms = 10.0;
    wp_cfg.circuit_breaker.failure_threshold = 5;
    wp_cfg.circuit_breaker.open_duration = std::chrono::milliseconds(120);
    wp_cfg.circuit_breaker.half_open_max_probes = 3;
    wp_cfg.deque_capacity = 65536;

    WorkerPool pool(opts.workers, provider, wp_cfg);
    pool.Start();

    auto breaker = pool.GetCircuitBreakerRegistry().GetOrCreate(provider->Name(), "SMS");

    std::atomic<uint64_t> submitted{0};
    std::atomic<uint64_t> rate_limited{0};
    std::atomic<uint64_t> deduplicated{0};
    std::atomic<uint64_t> backpressure_dropped{0};

    const uint64_t total_msgs = opts.messages;
    const uint64_t phase1_end = total_msgs / 4;          // 25% healthy
    const uint64_t phase2_end = (total_msgs * 60) / 100; // 35% outage

    bool saw_open = false;
    bool recovered_closed = false;

    const auto start_time = std::chrono::steady_clock::now();
    const auto duration_total = std::chrono::seconds(opts.duration_sec);
    const auto phase1_deadline = start_time + (duration_total * 30) / 100;
    const auto phase2_deadline = start_time + (duration_total * 65) / 100;
    const auto phase3_deadline = start_time + duration_total;

    auto send_batch = [&](uint64_t batch_count,
                          std::optional<std::chrono::steady_clock::time_point> time_limit,
                          uint64_t id_offset) {
        std::vector<std::jthread> producer_threads;
        producer_threads.reserve(opts.producers);

        for (size_t p = 0; p < opts.producers; ++p) {
            const uint64_t base_count = batch_count / opts.producers;
            const uint64_t rem = (p == 0) ? (batch_count % opts.producers) : 0;
            const uint64_t target_count = base_count + rem;

            producer_threads.emplace_back([&, p, target_count, time_limit, id_offset]() {
                uint64_t seq = 0;
                while (true) {
                    if (time_limit.has_value()) {
                        if (std::chrono::steady_clock::now() >= *time_limit) {
                            break;
                        }
                    } else if (seq >= target_count) {
                        break;
                    }

                    const std::string tenant = "tenant_chaos_" + std::to_string((p + seq) % 4);
                    const std::string msg_id = MakeUniqueId(p, id_offset + seq);
                    ++seq;

                    submitted.fetch_add(1, std::memory_order_relaxed);

                    if (!rate_limiter.AllowRequest(tenant)) {
                        MetricsEngine::Instance().IncrementIngestionCount(tenant, 429);
                        rate_limited.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }

                    std::string hash = idempotency.ComputeSha256(msg_id);
                    if (!idempotency.TryInsert(hash, tenant)) {
                        MetricsEngine::Instance().IncrementIngestionCount(tenant, 409);
                        deduplicated.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }

                    MetricsEngine::Instance().IncrementIngestionCount(tenant, 200);

                    NotificationPayload payload{
                        msg_id,
                        tenant,
                        "+15555550102",
                        "SMS",
                        "Chaos fault-injection notification",
                        0,
                        std::chrono::steady_clock::now()
                    };

                    if (!pool.EnqueuePayload(std::move(payload), true)) {
                        backpressure_dropped.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
        }
    };

    // Phase 1: Healthy baseline
    provider->SetFailMode(false);
    if (opts.duration_sec > 0) {
        send_batch(0, phase1_deadline, 0);
    } else {
        send_batch(phase1_end, std::nullopt, 0);
    }

    // Phase 2: Inject provider outage -> retries fire, CircuitBreaker trips CLOSED -> OPEN, DLQ receives failures
    provider->SetFailMode(true);
    if (opts.duration_sec > 0) {
        send_batch(0, phase2_deadline, 100000000ULL);
    } else {
        send_batch(phase2_end - phase1_end, std::nullopt, phase1_end);
    }

    // Wait briefly (up to 50ms) for workers to observe outage and trip breaker if needed
    for (int i = 0; i < 50; ++i) {
        if (breaker->GetState() == CircuitState::OPEN) {
            saw_open = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    if (breaker->GetState() == CircuitState::OPEN) {
        saw_open = true;
    }

    // Phase 3: Restore provider and wait past open_duration so HALF_OPEN -> CLOSED recovery occurs
    provider->SetFailMode(false);
    std::this_thread::sleep_for(wp_cfg.circuit_breaker.open_duration + std::chrono::milliseconds(30));

    if (opts.duration_sec > 0) {
        send_batch(0, phase3_deadline, 200000000ULL);
    } else {
        send_batch(total_msgs - phase2_end, std::nullopt, phase2_end);
    }

    pool.GracefulShutdown(std::chrono::seconds(30));
    const auto end_time = std::chrono::steady_clock::now();

    recovered_closed = (breaker->GetState() == CircuitState::CLOSED);
    auto samples = latencies.CollectAll();

    const uint64_t dlq_routed = pool.GetDlqManager().GetTotalRoutedCount();
    const uint64_t delivered = provider->DeliveredCount();
    const uint64_t attempts = provider->TotalAttempts();
    const uint64_t retries_triggered = (attempts > delivered) ? (attempts - delivered) : 0;

    std::ostringstream note;
    note << "breaker_tripped_open=" << (saw_open ? "YES" : "NO")
         << " | recovered_closed=" << (recovered_closed ? "YES" : "NO")
         << " | failed_attempts_with_retries=" << retries_triggered
         << " | dlq_routed=" << dlq_routed;

    ScenarioResult res;
    res.name = "3. Chaos/Fault";
    res.submitted = submitted.load(std::memory_order_relaxed);
    res.delivered = delivered;
    res.rate_limited = rate_limited.load(std::memory_order_relaxed);
    res.deduplicated = deduplicated.load(std::memory_order_relaxed);
    res.backpressure_dropped = backpressure_dropped.load(std::memory_order_relaxed);
    res.dlq_routed = dlq_routed;
    res.lost = ComputeLostCount(
        res.submitted, res.delivered, res.dlq_routed,
        res.rate_limited, res.deduplicated, res.backpressure_dropped);
    res.elapsed_sec = std::chrono::duration<double>(end_time - start_time).count();
    res.throughput_msg_sec = (res.elapsed_sec > 0.0)
                                 ? (static_cast<double>(res.submitted) / res.elapsed_sec)
                                 : 0.0;
    res.latency = ComputeLatencyStats(samples);
    res.passed = (res.lost == 0 && saw_open && recovered_closed);
    res.notes = note.str();
    return res;
}

struct RssSample {
    uint64_t vm_rss_kb{0};
    uint64_t vm_hwm_kb{0};
};

RssSample ReadSelfRssKb() {
    RssSample sample;
#ifndef _WIN32
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            sample.vm_rss_kb = std::strtoull(line.c_str() + 6, nullptr, 10);
        } else if (line.rfind("VmHWM:", 0) == 0) {
            sample.vm_hwm_kb = std::strtoull(line.c_str() + 6, nullptr, 10);
        }
    }
#endif
    return sample;
}

class JitterLatencyProvider : public NotificationProvider {
public:
    JitterLatencyProvider(double mean_ms,
                          double jitter_ms,
                          LatencyCollector* all_collector,
                          LatencyCollector* tenant_filter_collector = nullptr,
                          std::string filter_tenant = "")
        : inner_(false, mean_ms, jitter_ms),
          all_collector_(all_collector),
          tenant_filter_collector_(tenant_filter_collector),
          filter_tenant_(std::move(filter_tenant)) {}

    std::string Name() const override { return inner_.Name(); }

    bool Send(const NotificationPayload& payload) override {
        const bool ok = inner_.Send(payload);
        if (!ok) {
            return false;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto enqueue_ts =
            (payload.dispatch_enqueued_at != std::chrono::steady_clock::time_point{})
                ? payload.dispatch_enqueued_at
                : payload.enqueued_at;
        const auto delta = (now >= enqueue_ts)
                               ? std::chrono::duration_cast<std::chrono::nanoseconds>(now - enqueue_ts).count()
                               : 0;
        const uint64_t ns = static_cast<uint64_t>(delta);

        if (all_collector_ != nullptr) {
            all_collector_->RecordNs(ns);
        }
        if (tenant_filter_collector_ != nullptr && payload.tenant_id == filter_tenant_) {
            tenant_filter_collector_->RecordNs(ns);
        }
        delivered_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    uint64_t DeliveredCount() const noexcept {
        return delivered_count_.load(std::memory_order_relaxed);
    }

private:
    MockProvider inner_;
    LatencyCollector* all_collector_{nullptr};
    LatencyCollector* tenant_filter_collector_{nullptr};
    std::string filter_tenant_;
    std::atomic<uint64_t> delivered_count_{0};
};

// ============================================================================
// Scenario 4: Real-Redis End-to-End 60s+ Soak Test
// ============================================================================
ScenarioResult RunSoakScenario(const LoadTestOptions& opts) {
    MetricsEngine::Instance().ResetForTesting();

    const uint64_t soak_seconds = (opts.duration_sec > 0) ? opts.duration_sec : 60;
    const size_t soak_producers = opts.producers;
    const size_t soak_workers = opts.workers;

    GatewayConfig gw_cfg;
    gw_cfg.reserve_ttl = std::chrono::seconds(120);
    gw_cfg.max_message_age = std::chrono::seconds(60);
    gw_cfg.max_attempt_timeout = std::chrono::seconds(30);
    gw_cfg.confirm_ttl = std::chrono::seconds(30);
    ValidateGatewayConfig(gw_cfg);

    IdempotencyEngine idempotency(
        gw_cfg.reserve_ttl, opts.redis_host, opts.redis_port, RedisFallbackPolicy::FailClosed);
    if (!idempotency.IsRedisHealthy()) {
        ScenarioResult fail_res;
        fail_res.name = "4. E2E Soak";
        fail_res.passed = false;
        fail_res.notes = "Real Redis unavailable at " + opts.redis_host + ":" + std::to_string(opts.redis_port);
        return fail_res;
    }

    const std::vector<std::string> tenants = {
        "soak_tenant_a", "soak_tenant_b", "soak_tenant_c", "soak_tenant_d"
    };
    ShardedRateLimiter rate_limiter(100000.0, 1.0);
    for (const auto& t : tenants) {
        rate_limiter.SetTenantQuota(t, 25000.0, 10000.0);
    }

    LatencyCollector latencies(262144);
    auto provider = std::make_shared<JitterLatencyProvider>(
        opts.mean_latency_ms, opts.jitter_ms, &latencies);

    WorkerPoolConfig wp_cfg;
    wp_cfg.deque_capacity = 65536;
    wp_cfg.idempotency_engine = &idempotency;
    wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
    wp_cfg.dlq_redis_host = opts.redis_host;
    wp_cfg.dlq_redis_port = opts.redis_port;
    wp_cfg.dlq_stream_key = "dlq:soak_test";

    WorkerPool pool(soak_workers, provider, wp_cfg);
    pool.Start();

    NotificationGateway gateway(gw_cfg, idempotency, rate_limiter, pool);

    std::atomic<uint64_t> submitted{0};
    std::atomic<uint64_t> accepted{0};
    std::atomic<uint64_t> rate_limited{0};
    std::atomic<uint64_t> deduplicated{0};
    std::atomic<uint64_t> backpressure_dropped{0};
    std::atomic<uint64_t> idemp_unavailable{0};
    std::atomic<bool> stop_producers{false};

    const std::string run_tag = std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count());

    const RssSample initial_rss = ReadSelfRssKb();
    std::vector<std::pair<uint64_t, RssSample>> rss_timeline;
    rss_timeline.emplace_back(0, initial_rss);

    const auto start_time = std::chrono::steady_clock::now();
    const auto deadline = start_time + std::chrono::seconds(soak_seconds);

    std::vector<std::jthread> producer_threads;
    producer_threads.reserve(soak_producers);
    for (size_t p = 0; p < soak_producers; ++p) {
        producer_threads.emplace_back([&, p]() {
            uint64_t seq = 0;
            while (!stop_producers.load(std::memory_order_relaxed) &&
                   std::chrono::steady_clock::now() < deadline) {
                const std::string& tenant = tenants[(p + seq) % tenants.size()];
                const std::string msg_id = "soak-" + run_tag + "-" + std::to_string(p) + "-" + std::to_string(seq);

                NotificationPayload payload{
                    msg_id,
                    tenant,
                    "+15555550155",
                    "SMS",
                    "End-to-end soak test notification",
                    0,
                    std::chrono::steady_clock::now(),
                    msg_id,
                    "soak_tpl"
                };

                submitted.fetch_add(1, std::memory_order_relaxed);
                SubmitStatus st = gateway.Submit(std::move(payload), (seq % 2) == 0);
                ++seq;

                switch (st) {
                    case SubmitStatus::ACCEPTED:
                        accepted.fetch_add(1, std::memory_order_relaxed);
                        break;
                    case SubmitStatus::RATE_LIMITED:
                        rate_limited.fetch_add(1, std::memory_order_relaxed);
                        break;
                    case SubmitStatus::DUPLICATE_VALUE:
                        deduplicated.fetch_add(1, std::memory_order_relaxed);
                        break;
                    case SubmitStatus::BACKPRESSURE_DROPPED:
                        backpressure_dropped.fetch_add(1, std::memory_order_relaxed);
                        std::this_thread::sleep_for(std::chrono::microseconds(200));
                        break;
                    case SubmitStatus::IDEMPOTENCY_UNAVAILABLE:
                        idemp_unavailable.fetch_add(1, std::memory_order_relaxed);
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                        break;
                }
            }
        });
    }

    uint64_t next_sample_sec = 10;
    while (std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        const uint64_t elapsed_s = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - start_time).count());
        if (elapsed_s >= next_sample_sec && next_sample_sec <= soak_seconds) {
            const RssSample s = ReadSelfRssKb();
            rss_timeline.emplace_back(elapsed_s, s);
            std::cout << "[SOAK] t=" << elapsed_s << "s"
                      << " submitted=" << submitted.load(std::memory_order_relaxed)
                      << " delivered=" << provider->DeliveredCount()
                      << " queue_depth=" << MetricsEngine::Instance().GetQueueDepth()
                      << " dlq=" << pool.GetDlqManager().GetTotalRoutedCount()
                      << " redis_fallback_active=" << MetricsEngine::Instance().GetRedisFallbackActive()
                      << " rss_kb=" << s.vm_rss_kb
                      << " hwm_kb=" << s.vm_hwm_kb << "\n";
            next_sample_sec += 10;
        }
    }

    stop_producers.store(true, std::memory_order_release);
    producer_threads.clear();

    pool.GracefulShutdown(std::chrono::seconds(30));
    const auto end_time = std::chrono::steady_clock::now();
    const RssSample final_rss = ReadSelfRssKb();

    auto samples = latencies.CollectAll();
    LatencyStats stats = ComputeLatencyStats(samples);

    const uint64_t sub = submitted.load(std::memory_order_relaxed);
    const uint64_t deliv = provider->DeliveredCount();
    const uint64_t rl = rate_limited.load(std::memory_order_relaxed);
    const uint64_t dup = deduplicated.load(std::memory_order_relaxed);
    const uint64_t bp = backpressure_dropped.load(std::memory_order_relaxed);
    const uint64_t redis_down = idemp_unavailable.load(std::memory_order_relaxed);
    const uint64_t dlq = pool.GetDlqManager().GetTotalRoutedCount();
    const uint64_t fallback_events = MetricsEngine::Instance().GetRedisDownCount();
    const int64_t lost = ComputeLostCount(sub, deliv, dlq, rl, dup, bp + redis_down);
    const double elapsed = std::chrono::duration<double>(end_time - start_time).count();
    const double throughput = (elapsed > 0.0) ? (static_cast<double>(deliv) / elapsed) : 0.0;

    std::cout << "\n=== 60S SOAK TEST RESULTS (Real Redis + Full Pipeline + Jitter) ===\n"
              << "elapsed_sec=" << std::fixed << std::setprecision(3) << elapsed << "\n"
              << "total_submitted=" << sub << "\n"
              << "total_processed=" << deliv << "\n"
              << "sustained_throughput_msg_per_sec=" << std::setprecision(2) << throughput << "\n"
              << "latency_p50_ms=" << std::setprecision(3) << (stats.p50_us / 1000.0)
              << " (" << std::setprecision(1) << stats.p50_us << " us)\n"
              << "latency_p95_ms=" << std::setprecision(3) << (stats.p95_us / 1000.0)
              << " (" << std::setprecision(1) << stats.p95_us << " us)\n"
              << "latency_p99_ms=" << std::setprecision(3) << (stats.p99_us / 1000.0)
              << " (" << std::setprecision(1) << stats.p99_us << " us)\n"
              << "latency_p99_9_ms=" << std::setprecision(3) << (stats.p999_us / 1000.0)
              << " (" << std::setprecision(1) << stats.p999_us << " us)\n"
              << "dlq_count=" << dlq << "\n"
              << "redis_fallback_events=" << fallback_events << "\n"
              << "redis_fallback_active=" << MetricsEngine::Instance().GetRedisFallbackActive() << "\n"
              << "initial_rss_kb=" << initial_rss.vm_rss_kb << "\n"
              << "final_rss_kb=" << final_rss.vm_rss_kb << "\n"
              << "peak_hwm_kb=" << final_rss.vm_hwm_kb << "\n"
              << "lost_count=" << lost << "\n";

    std::ostringstream note;
    note << std::fixed << std::setprecision(1)
         << "dlq=" << dlq
         << " | fallback=" << fallback_events
         << " | peak_rss_kb=" << final_rss.vm_hwm_kb;

    ScenarioResult res;
    res.name = "4. E2E Soak";
    res.submitted = sub;
    res.delivered = deliv;
    res.rate_limited = rl;
    res.deduplicated = dup;
    res.backpressure_dropped = bp;
    res.dlq_routed = dlq;
    res.lost = lost;
    res.elapsed_sec = elapsed;
    res.throughput_msg_sec = throughput;
    res.latency = stats;
    res.passed = (lost == 0 && deliv > 0 && dlq == 0 && fallback_events == 0 && redis_down == 0);
    res.notes = note.str();
    return res;
}

// ============================================================================
// Scenario 5: Noisy-Neighbor Fairness Benchmark (Baseline vs 10x Flood)
// ============================================================================
ScenarioResult RunFairnessScenario(const LoadTestOptions& opts) {
    struct PhaseOutput {
        uint64_t b_submitted{0};
        uint64_t b_accepted{0};
        uint64_t a_submitted{0};
        uint64_t a_accepted{0};
        uint64_t a_rate_limited{0};
        LatencyStats b_stats;
        double elapsed_sec{0.0};
        int64_t lost{0};
        uint64_t dlq{0};
    };

    const uint64_t phase_sec = (opts.duration_sec > 0) ? opts.duration_sec : 5;
    const double quota_tps = 200.0;
    const double steady_b_tps = 120.0;   // Within Tenant B's 200 req/s quota
    const double flood_a_tps = 2000.0;   // 10x Tenant A's 200 req/s rate limit

    auto run_phase = [&](bool enable_noisy_a) -> PhaseOutput {
        MetricsEngine::Instance().ResetForTesting();

        GatewayConfig gw_cfg;
        gw_cfg.reserve_ttl = std::chrono::seconds(120);
        gw_cfg.max_message_age = std::chrono::seconds(60);
        gw_cfg.max_attempt_timeout = std::chrono::seconds(30);
        gw_cfg.confirm_ttl = std::chrono::seconds(30);
        ValidateGatewayConfig(gw_cfg);

        IdempotencyEngine idempotency(
            gw_cfg.reserve_ttl,
            opts.redis_host,
            opts.redis_port,
            opts.redis_port > 0 ? RedisFallbackPolicy::FailClosed : RedisFallbackPolicy::FailOpenLRU);

        ShardedRateLimiter rate_limiter(50000.0, 1.0);
        rate_limiter.SetTenantQuota("fair_tenant_a", quota_tps, quota_tps);
        rate_limiter.SetTenantQuota("fair_tenant_b", quota_tps, quota_tps);

        LatencyCollector all_latencies(16384);
        LatencyCollector b_latencies(8192);
        auto provider = std::make_shared<JitterLatencyProvider>(
            2.0, 0.5, &all_latencies, &b_latencies, "fair_tenant_b");

        WorkerPoolConfig wp_cfg;
        wp_cfg.deque_capacity = 32768;
        wp_cfg.idempotency_engine = &idempotency;
        wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;

        WorkerPool pool(6, provider, wp_cfg);
        pool.Start();

        NotificationGateway gateway(gw_cfg, idempotency, rate_limiter, pool);

        const std::string tag = std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count());

        // Warm up connection pool & worker threads before measuring.
        for (int w = 0; w < 16; ++w) {
            NotificationPayload warmup{
                "warm-" + tag + "-" + std::to_string(w),
                "fair_warmup",
                "+15555550199",
                "SMS",
                "Warmup message",
                0,
                std::chrono::steady_clock::now(),
                "warm-" + tag + "-" + std::to_string(w),
                "fair_tpl"
            };
            gateway.Submit(std::move(warmup), true);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));

        PhaseOutput out;
        std::atomic<uint64_t> b_sub{0}, b_acc{0}, b_dup{0}, b_bp{0};
        std::atomic<uint64_t> a_sub{0}, a_acc{0}, a_rl{0}, a_dup{0}, a_bp{0};

        const auto t_start = std::chrono::steady_clock::now();
        const auto t_end = t_start + std::chrono::seconds(phase_sec);

        {
            std::jthread b_thread([&]() {
                const auto interval = std::chrono::microseconds(
                    static_cast<long long>(1000000.0 / steady_b_tps));
                auto next_tick = t_start;
                uint64_t seq = 0;
                while (true) {
                    next_tick += interval;
                    if (next_tick >= t_end) {
                        break;
                    }
                    std::this_thread::sleep_until(next_tick);
                    const std::string id = "fair-b-" + tag + "-" + std::to_string(seq++);
                    NotificationPayload p{
                        id, "fair_tenant_b", "+15555550188", "SMS",
                        "Steady Tenant B message", 0, std::chrono::steady_clock::now(),
                        id, "fair_tpl"
                    };
                    b_sub.fetch_add(1, std::memory_order_relaxed);
                    SubmitStatus st = gateway.Submit(std::move(p), true);
                    if (st == SubmitStatus::ACCEPTED) {
                        b_acc.fetch_add(1, std::memory_order_relaxed);
                    } else if (st == SubmitStatus::DUPLICATE_VALUE) {
                        b_dup.fetch_add(1, std::memory_order_relaxed);
                    } else if (st == SubmitStatus::BACKPRESSURE_DROPPED) {
                        b_bp.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });

            std::vector<std::jthread> a_threads;
            if (enable_noisy_a) {
                constexpr size_t kFloodThreads = 2;
                const auto interval = std::chrono::microseconds(
                    static_cast<long long>((1000000.0 * kFloodThreads) / flood_a_tps));
                for (size_t f = 0; f < kFloodThreads; ++f) {
                    a_threads.emplace_back([&, f, interval]() {
                        auto next_tick = t_start;
                        uint64_t seq = 0;
                        while (true) {
                            next_tick += interval;
                            if (next_tick >= t_end) {
                                break;
                            }
                            std::this_thread::sleep_until(next_tick);
                            const std::string id = "fair-a-" + tag + "-" + std::to_string(f) + "-" + std::to_string(seq++);
                            NotificationPayload p{
                                id, "fair_tenant_a", "+15555550177", "SMS",
                                "Noisy Tenant A flood message", 0, std::chrono::steady_clock::now(),
                                id, "fair_tpl"
                            };
                            a_sub.fetch_add(1, std::memory_order_relaxed);
                            SubmitStatus st = gateway.Submit(std::move(p), false);
                            if (st == SubmitStatus::ACCEPTED) {
                                a_acc.fetch_add(1, std::memory_order_relaxed);
                            } else if (st == SubmitStatus::RATE_LIMITED) {
                                a_rl.fetch_add(1, std::memory_order_relaxed);
                            } else if (st == SubmitStatus::DUPLICATE_VALUE) {
                                a_dup.fetch_add(1, std::memory_order_relaxed);
                            } else if (st == SubmitStatus::BACKPRESSURE_DROPPED) {
                                a_bp.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                    });
                }
            }
        }

        pool.GracefulShutdown(std::chrono::seconds(15));
        const auto t_done = std::chrono::steady_clock::now();

        auto b_samples = b_latencies.CollectAll();
        out.b_submitted = b_sub.load(std::memory_order_relaxed);
        out.b_accepted = b_acc.load(std::memory_order_relaxed);
        out.a_submitted = a_sub.load(std::memory_order_relaxed);
        out.a_accepted = a_acc.load(std::memory_order_relaxed);
        out.a_rate_limited = a_rl.load(std::memory_order_relaxed);
        out.b_stats = ComputeLatencyStats(b_samples);
        out.elapsed_sec = std::chrono::duration<double>(t_done - t_start).count();
        out.dlq = pool.GetDlqManager().GetTotalRoutedCount();
        const uint64_t total_sub = 16 + out.b_submitted + out.a_submitted;
        out.lost = ComputeLostCount(
            total_sub, provider->DeliveredCount(), out.dlq,
            out.a_rate_limited,
            b_dup.load() + a_dup.load(),
            b_bp.load() + a_bp.load());
        return out;
    };

    const PhaseOutput baseline = run_phase(false);
    const PhaseOutput contended = run_phase(true);

    const double base_b_pct = (baseline.b_submitted > 0)
                                  ? (100.0 * static_cast<double>(baseline.b_accepted) /
                                     static_cast<double>(baseline.b_submitted))
                                  : 0.0;
    const double cont_b_pct = (contended.b_submitted > 0)
                                  ? (100.0 * static_cast<double>(contended.b_accepted) /
                                     static_cast<double>(contended.b_submitted))
                                  : 0.0;
    const double a_pct = (contended.a_submitted > 0)
                             ? (100.0 * static_cast<double>(contended.a_accepted) /
                                static_cast<double>(contended.a_submitted))
                             : 0.0;
    const double p99_ratio = (baseline.b_stats.p99_us > 0.0)
                                 ? (contended.b_stats.p99_us / baseline.b_stats.p99_us)
                                 : 0.0;

    std::cout << "\n=== NOISY-NEIGHBOR FAIRNESS TEST RESULTS ===\n"
              << std::fixed << std::setprecision(2)
              << "baseline_tenant_b_accept=" << baseline.b_accepted
              << "/" << baseline.b_submitted << " (" << base_b_pct << "%)\n"
              << "baseline_tenant_b_p99_ms=" << std::setprecision(3) << (baseline.b_stats.p99_us / 1000.0)
              << " (" << std::setprecision(1) << baseline.b_stats.p99_us << " us)\n"
              << "contended_tenant_a_accept=" << contended.a_accepted << "/" << contended.a_submitted
              << " (" << std::setprecision(2) << a_pct << "%, rate_limited=" << contended.a_rate_limited << ")\n"
              << "contended_tenant_b_accept=" << contended.b_accepted << "/" << contended.b_submitted
              << " (" << cont_b_pct << "%)\n"
              << "contended_tenant_b_p99_ms=" << std::setprecision(3) << (contended.b_stats.p99_us / 1000.0)
              << " (" << std::setprecision(1) << contended.b_stats.p99_us << " us)\n"
              << "tenant_b_p99_ratio=" << std::setprecision(3) << p99_ratio << "x\n";

    std::ostringstream note;
    note << std::fixed << std::setprecision(2)
         << "B_accept=" << cont_b_pct << "%"
         << " | B_p99_base=" << std::setprecision(1) << baseline.b_stats.p99_us << "us"
         << " | B_p99_flood=" << contended.b_stats.p99_us << "us"
         << " (" << std::setprecision(2) << p99_ratio << "x)";

    ScenarioResult res;
    res.name = "5. Fairness (10x)";
    res.submitted = contended.a_submitted + contended.b_submitted;
    res.delivered = contended.a_accepted + contended.b_accepted;
    res.rate_limited = contended.a_rate_limited;
    res.dlq_routed = contended.dlq;
    res.lost = contended.lost;
    res.elapsed_sec = contended.elapsed_sec;
    res.throughput_msg_sec = (contended.elapsed_sec > 0.0)
                                 ? (static_cast<double>(res.delivered) / contended.elapsed_sec)
                                 : 0.0;
    res.latency = contended.b_stats;
    res.passed = (baseline.lost == 0 && contended.lost == 0 &&
                  cont_b_pct > 99.0 &&
                  contended.a_rate_limited > 0 &&
                  contended.b_stats.p99_us <= 2.0 * baseline.b_stats.p99_us);
    res.notes = note.str();
    return res;
}

void PrintSummaryTable(const std::vector<ScenarioResult>& results) {
    std::cout << "\n=== ENGINE LOAD TEST SUMMARY ===\n\n";
    std::cout << "| Scenario | Messages | Throughput (msg/s) | p50 (us) | p95 (us) | p99 (us) | p99.9 (us) | Delivered | Rate-Limited | BP-Dropped | DLQ | Lost |\n";
    std::cout << "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n";

    for (const auto& r : results) {
        std::cout << std::fixed << std::setprecision(1)
                  << "| " << r.name
                  << " | " << r.submitted
                  << " | " << r.throughput_msg_sec
                  << " | " << r.latency.p50_us
                  << " | " << r.latency.p95_us
                  << " | " << r.latency.p99_us
                  << " | " << r.latency.p999_us
                  << " | " << r.delivered
                  << " | " << r.rate_limited
                  << " | " << r.backpressure_dropped
                  << " | " << r.dlq_routed
                  << " | " << r.lost << " |\n";
    }

    std::cout << "\n--- Scenario Details & Accounting Verification ---\n";
    for (const auto& r : results) {
        std::cout << "[" << (r.passed ? "PASS" : "FAIL") << "] " << r.name
                  << " (elapsed=" << std::fixed << std::setprecision(3) << r.elapsed_sec << "s"
                  << ", max=" << std::setprecision(1) << r.latency.max_us << "us"
                  << ", dedup=" << r.deduplicated
                  << ", lost=" << r.lost << ")";
        if (!r.notes.empty()) {
            std::cout << " :: " << r.notes;
        }
        std::cout << "\n";
    }
}

} // namespace

int main(int argc, char* argv[]) {
    LoadTestOptions opts;
    bool show_help = false;
    if (!ParseArgs(argc, argv, opts, show_help)) {
        PrintUsage(argv[0]);
        return 1;
    }
    if (show_help) {
        PrintUsage(argv[0]);
        return 0;
    }

    // Disable per-message stdout logging on the hot path so benchmarks measure engine performance.
    SafeLogger::Instance().SetEnabled(false);

    if (opts.metrics_port > 0) {
        TelemetryServer::Instance().Start(opts.metrics_port);
    }

    std::cout << "Running engine_loadtest: messages=" << opts.messages
              << ", producers=" << opts.producers
              << ", workers=" << opts.workers
              << ", duration=" << opts.duration_sec << "s"
              << ", metrics_port=" << opts.metrics_port << "\n";

    std::vector<ScenarioResult> results;
    if (opts.scenario == ScenarioMode::ALL || opts.scenario == ScenarioMode::STEADY) {
        results.push_back(RunSteadyStateScenario(opts));
    }
    if (opts.scenario == ScenarioMode::ALL || opts.scenario == ScenarioMode::NOISY) {
        results.push_back(RunNoisyNeighborScenario(opts));
    }
    if (opts.scenario == ScenarioMode::ALL || opts.scenario == ScenarioMode::CHAOS) {
        results.push_back(RunChaosScenario(opts));
    }
    if (opts.scenario == ScenarioMode::SOAK) {
        results.push_back(RunSoakScenario(opts));
    }
    if (opts.scenario == ScenarioMode::FAIRNESS) {
        results.push_back(RunFairnessScenario(opts));
    }

    PrintSummaryTable(results);

    if (opts.metrics_port > 0) {
        TelemetryServer::Instance().Stop();
    }

    bool all_passed = true;
    for (const auto& r : results) {
        if (!r.passed) {
            all_passed = false;
        }
    }
    return all_passed ? 0 : 1;
}
