#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "gateway/TelemetryServer.hpp"
#include "providers/MockProvider.hpp"
#include "worker/DlqSanitizer.hpp"
#include "worker/RetryJitter.hpp"
#include "worker/WorkerPool.hpp"

#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {
volatile std::sig_atomic_t g_shutdown_requested = 0;

void SignalHandler(int /*signal*/) {
    g_shutdown_requested = 1;
}
} // namespace

int main(int argc, char* argv[]) {
    std::signal(SIGINT, SignalHandler);
    std::signal(SIGTERM, SignalHandler);

    bool replay_dlq = false;
    std::string redis_host = "127.0.0.1";
    int redis_port = 6379;
    std::string dlq_stream = "dlq:notifications";
    std::string dlq_file;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--replay-dlq") {
            replay_dlq = true;
        } else if (arg == "--redis-host" && i + 1 < argc) {
            redis_host = argv[++i];
        } else if (arg == "--redis-port" && i + 1 < argc) {
            redis_port = std::stoi(argv[++i]);
        } else if (arg == "--dlq-stream" && i + 1 < argc) {
            dlq_stream = argv[++i];
        } else if (arg == "--dlq-file" && i + 1 < argc) {
            dlq_file = argv[++i];
        }
    }

    GatewayConfig gateway_cfg;
    gateway_cfg.reserve_ttl = std::chrono::seconds(300);
    gateway_cfg.max_message_age = std::chrono::seconds(60);
    gateway_cfg.max_attempt_timeout = std::chrono::seconds(30);
    gateway_cfg.confirm_ttl = std::chrono::seconds(86400);
    ValidateGatewayConfig(gateway_cfg);

    IdempotencyEngine idempotency_engine(gateway_cfg.reserve_ttl, redis_host, redis_port);

    WorkerPoolConfig wp_cfg;
    wp_cfg.idempotency_engine = &idempotency_engine;
    wp_cfg.confirm_ttl = gateway_cfg.confirm_ttl;
    wp_cfg.dlq_redis_host = redis_host;
    wp_cfg.dlq_redis_port = redis_port;
    wp_cfg.dlq_stream_key = dlq_stream;
    wp_cfg.dlq_fallback_path = dlq_file;

    if (replay_dlq) {
        WorkerPool replay_pool(4, nullptr, wp_cfg);
        replay_pool.Start();
        const size_t replayed = replay_pool.ReplayDlq();
        SafeLogger::Instance().LogLine(
            "[DLQ REPLAY] Replayed " + std::to_string(replayed) + " persisted DLQ entries.");
        replay_pool.GracefulShutdown(std::chrono::seconds(5));
        return 0;
    }

    SafeLogger::Instance().LogLine("=== STARTING HIGH-THROUGHPUT MULTI-TENANT NOTIFICATION ENGINE CORE RUNTIME ===\n");

    ShardedRateLimiter rate_limiter(100.0, 0.25);
    auto mock_provider = std::make_shared<MockProvider>(false, 5.0, 3.0);
    WorkerPool worker_pool(10, std::move(mock_provider), wp_cfg);
    worker_pool.Start();

    NotificationGateway gateway(gateway_cfg, idempotency_engine, rate_limiter, worker_pool);

    TelemetryServer::Instance().Start(8080);

    SafeLogger::Instance().LogLine("\n[SIMULATION] Spawning high-contention traffic threads hitting the gateway...");
    std::vector<std::thread> traffic_threads;

    for (int t = 0; t < 4; ++t) {
        traffic_threads.emplace_back([&gateway, t]() {
            std::string tenant_id = (t % 2 == 0) ? "tenant-alpha" : "tenant-beta";

            for (int i = 0; i < 20; ++i) {
                std::string raw_body;

                if (i % 3 == 0) {
                    raw_body = "Your OTP secure verification login token is 4921";
                } else if (i % 3 == 1) {
                    raw_body = "URGENT Account Security Breach Notice Action Required";
                } else {
                    raw_body = "Standard promotional marketing bulk spam content chunk";
                }

                NotificationPayload payload{
                    "msg-uuid-" + std::to_string(t) + "-" + std::to_string(i),
                    tenant_id,
                    "recipient@domain.com",
                    "SMS",
                    raw_body,
                    0,
                    std::chrono::steady_clock::now(),
                    "",
                    "default_template"
                };

                gateway.Submit(std::move(payload), (i % 4 == 0));
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        });
    }

    for (auto& th : traffic_threads) {
        if (th.joinable()) th.join();
    }

    SafeLogger::Instance().LogLine("\n[FAULT TOLERANCE TEST] Simulating a message failure to check DLQ serialization...");
    NotificationPayload failing_payload{
        "err-uuid-999", "tenant-gamma", "admin@domain.com", "EMAIL", "Crash test data",
        5, std::chrono::steady_clock::now(), "dlq-demo-999", "alert_tpl"
    };
    std::string serialized_dlq = DlqSanitizer::SerializeSanitized(failing_payload, "INVALID_PAYLOAD", "demo_error");
    SafeLogger::Instance().LogLine("[DLQ OUTPUT SANITIZED SCHEMA]:\n" + serialized_dlq);

    SafeLogger::Instance().LogLine("\n[FAULT TOLERANCE TEST] Calculating thread-isolated jitter intervals...");
    for (int attempt = 1; attempt <= 3; ++attempt) {
        auto wait_time = RetryJitter::CalculateWait(attempt, 100.0, 1000.0);
        SafeLogger::Instance().LogLine("   Attempt #" + std::to_string(attempt) +
                                       " Jittered Backoff Window calculated: " +
                                       std::to_string(wait_time.count()) + "ms");
    }

    MetricsEngine::Instance().DumpMetricsReport();

    SafeLogger::Instance().LogLine("\n[PROMETHEUS TELEMETRY] HTTP Exporter live on http://localhost:8080/metrics");
    SafeLogger::Instance().LogLine("[PROMETHEUS TELEMETRY] Press Ctrl+C (SIGINT/SIGTERM) to gracefully drain and terminate runtime...");
    while (!g_shutdown_requested) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    SafeLogger::Instance().LogLine("\n[TEARDOWN] Gracefully draining in-flight messages and tearing down network interfaces...");
    worker_pool.GracefulShutdown(std::chrono::seconds(5));
    TelemetryServer::Instance().Stop();

    SafeLogger::Instance().LogLine("=== CORE ENGINE RUNTIME TEST EXECUTION SUCCESSFUL ===");
    return 0;
}
