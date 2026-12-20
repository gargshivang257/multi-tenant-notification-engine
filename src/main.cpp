#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "gateway/TelemetryServer.hpp"
#include "providers/MockProvider.hpp"
#include "worker/DlqKeyLoader.hpp"
#include "worker/DlqSanitizer.hpp"
#include "worker/RetryJitter.hpp"
#include "worker/WorkerPool.hpp"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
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

    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--dlq-key" || arg.rfind("--dlq-key=", 0) == 0) {
            std::cerr << "Error: keys must come from env or file; any key passed on the "
                         "command line must be treated as compromised and rotated\n";
            return 1;
        }
    }

    bool replay_dlq = false;
    std::string redis_host = "127.0.0.1";
    int redis_port = 6379;
    std::string dlq_stream = "dlq:notifications";
    std::string dlq_file;
    dlq_record::DlqBodyMode dlq_body_mode = dlq_record::DlqBodyMode::REDACTED;
    int64_t dlq_retention_seconds = 86400;
    bool seen_dlq_body_mode = false;
    bool seen_dlq_retention_hours = false;

    auto extract_flag_value =
        [&](int& idx, std::string_view arg, std::string_view flag_name) -> std::optional<std::string_view> {
        if (arg == flag_name) {
            if (idx + 1 >= argc) {
                return std::nullopt;
            }
            return std::string_view(argv[++idx]);
        }
        if (arg.size() > flag_name.size() &&
            arg.compare(0, flag_name.size(), flag_name) == 0 &&
            arg[flag_name.size()] == '=') {
            return arg.substr(flag_name.size() + 1);
        }
        return std::nullopt;
    };

    auto matches_flag = [](std::string_view arg, std::string_view flag_name) -> bool {
        return arg == flag_name ||
               (arg.size() > flag_name.size() &&
                arg.compare(0, flag_name.size(), flag_name) == 0 &&
                arg[flag_name.size()] == '=');
    };

    try {
        for (int i = 1; i < argc; ++i) {
            std::string_view arg(argv[i]);
            if (arg == "--replay-dlq") {
                replay_dlq = true;
            } else if (arg == "--redis-host" && i + 1 < argc) {
                redis_host = argv[++i];
            } else if (arg == "--redis-port" && i + 1 < argc) {
                redis_port = std::stoi(argv[++i]);
            } else if (matches_flag(arg, "--dlq-stream")) {
                auto val = extract_flag_value(i, arg, "--dlq-stream");
                if (!val.has_value()) {
                    std::cerr << "Error: --dlq-stream requires a value\n";
                    return 1;
                }
                dlq_stream = std::string(*val);
            } else if (matches_flag(arg, "--dlq-file")) {
                auto val = extract_flag_value(i, arg, "--dlq-file");
                if (!val.has_value() || val->empty()) {
                    std::cerr << "Error: --dlq-file requires a non-empty value\n";
                    return 1;
                }
                dlq_file = std::string(*val);
            } else if (matches_flag(arg, "--dlq-body-mode")) {
                if (seen_dlq_body_mode) {
                    std::cerr << "Error: duplicate --dlq-body-mode flag\n";
                    return 1;
                }
                seen_dlq_body_mode = true;
                auto val = extract_flag_value(i, arg, "--dlq-body-mode");
                if (!val.has_value()) {
                    std::cerr << "Error: --dlq-body-mode requires a value (encrypted|redacted)\n";
                    return 1;
                }
                dlq_body_mode = ParseDlqBodyMode(*val);
            } else if (matches_flag(arg, "--dlq-retention-hours")) {
                if (seen_dlq_retention_hours) {
                    std::cerr << "Error: duplicate --dlq-retention-hours flag\n";
                    return 1;
                }
                seen_dlq_retention_hours = true;
                auto val = extract_flag_value(i, arg, "--dlq-retention-hours");
                if (!val.has_value()) {
                    std::cerr << "Error: --dlq-retention-hours requires a value in [1, 2160]\n";
                    return 1;
                }
                dlq_retention_seconds = ParseDlqRetentionHours(*val);
            } else if (arg.rfind("--dlq-", 0) == 0) {
                const std::string_view flag_only = arg.substr(0, arg.find('='));
                std::cerr << "Error: unrecognized DLQ flag: " << flag_only << "\n";
                return 1;
            }
        }
    } catch (const std::exception& ex) {
        std::cerr << "Error: invalid CLI argument: " << ex.what() << "\n";
        return 1;
    }

    auto env_lookup = [](std::string_view name) -> std::optional<std::string> {
        std::string key(name);
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
        const char* val = std::getenv(key.c_str());
#ifdef _MSC_VER
#pragma warning(pop)
#endif
        if (val == nullptr) {
            return std::nullopt;
        }
        return std::string(val);
    };

    std::shared_ptr<const DlqCrypto> dlq_crypto;
    DlqConfig validated_dlq_cfg;
    try {
        dlq_crypto = LoadDlqCryptoFromEnv(dlq_body_mode, env_lookup);
        validated_dlq_cfg.redis_host = redis_host;
        validated_dlq_cfg.redis_port = redis_port;
        validated_dlq_cfg.stream_key = dlq_stream;
        validated_dlq_cfg.fallback_file_path = dlq_file;
        validated_dlq_cfg.body_mode = dlq_body_mode;
        validated_dlq_cfg.retention_seconds = dlq_retention_seconds;
        validated_dlq_cfg.crypto = dlq_crypto;
        ValidateDlqConfig(validated_dlq_cfg);
    } catch (const std::exception& ex) {
        std::cerr << "Error: DLQ configuration failed: " << ex.what() << "\n";
        return 1;
    }

    const DlqConfigStartupReport startup_report =
        BuildDlqConfigStartupReport(validated_dlq_cfg);
    SafeLogger::Instance().LogLine(startup_report.status_line);
    if (startup_report.warning_line.has_value()) {
        SafeLogger::Instance().LogLine(*startup_report.warning_line);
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
    wp_cfg.dlq_body_mode = dlq_body_mode;
    wp_cfg.dlq_retention_seconds = dlq_retention_seconds;
    wp_cfg.dlq_crypto = dlq_crypto;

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
