#include <gtest/gtest.h>
#include "gateway/IdempotencyEngine.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/DlqManager.hpp"
#include "worker/DlqSanitizer.hpp"
#include "worker/WorkerPool.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <csignal>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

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

class ToggleableRecordingProvider : public NotificationProvider {
public:
    std::string Name() const override { return "toggleable_provider"; }

    void SetFail(bool fail) {
        should_fail_.store(fail, std::memory_order_release);
    }

    bool Send(const NotificationPayload& payload) override {
        if (should_fail_.load(std::memory_order_acquire)) {
            return false;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        delivered_.push_back(payload);
        return true;
    }

    std::vector<NotificationPayload> Delivered() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return delivered_;
    }

private:
    std::atomic<bool> should_fail_{false};
    mutable std::mutex mutex_;
    std::vector<NotificationPayload> delivered_;
};

std::string UniqueDlqTag() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
#ifndef _WIN32
    return std::to_string(getpid()) + "-" + std::to_string(now);
#else
    return std::to_string(now);
#endif
}

class DlqPersistenceTest : public ::testing::Test {
protected:
    void SetUp() override {
        MetricsEngine::Instance().ResetForTesting();
    }
};

} // namespace

TEST_F(DlqPersistenceTest, SanitizerMasksPiiAndSecretsAndIncludesRequiredFields) {
    NotificationPayload p{
        "msg-pii-1",
        "tenant-sec",
        "alice@secret-domain.com",
        "EMAIL",
        "Your confidential OTP secret token is 998877",
        2,
        std::chrono::steady_clock::now(),
        "idem-sec-1",
        "otp_email"
    };

    const std::string json =
        DlqSanitizer::SerializeSanitized(p, "TRANSIENT_HTTP_5XX", "503 upstream", 1734400000123LL);

    EXPECT_EQ(json.find("alice@secret-domain.com"), std::string::npos);
    EXPECT_EQ(json.find("998877"), std::string::npos);
    EXPECT_NE(json.find("a***@secret-domain.com"), std::string::npos);
    EXPECT_NE(json.find("\"[REDACTED]\""), std::string::npos);
    EXPECT_NE(json.find("\"tenant_id\": \"tenant-sec\""), std::string::npos);
    EXPECT_NE(json.find("\"idempotency_key\": \"idem-sec-1\""), std::string::npos);
    EXPECT_NE(json.find("\"error\": \"503 upstream\""), std::string::npos);
    EXPECT_NE(json.find("\"attempt_count\": 2"), std::string::npos);
    EXPECT_NE(json.find("\"timestamp\": 1734400000123"), std::string::npos);
}

#ifndef _WIN32
TEST_F(DlqPersistenceTest, RealRedis_ForkKill9PersistsDlqAcrossRestart) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueDlqTag();
    const std::string stream_key = "dlq:test:crash:" + tag;

    {
        DlqManager pre_check(DlqConfig{"127.0.0.1", 6379, stream_key, ""});
        ASSERT_TRUE(pre_check.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";
        pre_check.ClearForTesting();
    }

    int pipefd[2]{-1, -1};
    ASSERT_EQ(pipe(pipefd), 0);

    const pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
        close(pipefd[0]);
        DlqManager child_dlq(DlqConfig{"127.0.0.1", 6379, stream_key, ""});

        NotificationPayload p1{
            "crash-dlq-1", "tenant-a", "+15551234567", "SMS", "OTP 112233",
            3, std::chrono::steady_clock::now(), "key-crash-1", "otp_tpl"
        };
        NotificationPayload p2{
            "crash-dlq-2", "tenant-b", "bob@private.org", "EMAIL", "Reset link secret-xyz",
            2, std::chrono::steady_clock::now(), "key-crash-2", "reset_tpl"
        };
        NotificationPayload p3{
            "crash-dlq-3", "tenant-a", "+15559876543", "SMS", "Alert code 778899",
            1, std::chrono::steady_clock::now(), "key-crash-3", "alert_tpl"
        };

        const bool ok1 = child_dlq.RouteToDeadLetter(p1, ErrorCategory::TRANSIENT_HTTP_5XX, "503 timeout");
        const bool ok2 = child_dlq.RouteToDeadLetter(p2, ErrorCategory::PROVIDER_DOWN, "circuit open");
        const bool ok3 = child_dlq.RouteToDeadLetter(p3, ErrorCategory::INVALID_PAYLOAD, "poison pill");

        const char ready = (ok1 && ok2 && ok3) ? 'D' : 'E';
        const ssize_t written = write(pipefd[1], &ready, 1);
        (void)written;
        close(pipefd[1]);

        while (true) {
            pause();
        }
        _exit(1);
    }

    close(pipefd[1]);
    char child_byte = '\0';
    ASSERT_EQ(read(pipefd[0], &child_byte, 1), 1);
    close(pipefd[0]);
    ASSERT_EQ(child_byte, 'D');

    ASSERT_EQ(kill(pid, SIGKILL), 0);
    int wstatus = 0;
    ASSERT_EQ(waitpid(pid, &wstatus, 0), pid);
    ASSERT_TRUE(WIFSIGNALED(wstatus));
    ASSERT_EQ(WTERMSIG(wstatus), SIGKILL);

    // Restart a fresh DlqManager instance pointing at the same Redis Stream
    DlqManager restarted_dlq(DlqConfig{"127.0.0.1", 6379, stream_key, ""});
    ASSERT_TRUE(restarted_dlq.HasRedisConnection());

    EXPECT_EQ(restarted_dlq.GetPersistedCount(), 3u);
    auto entries = restarted_dlq.ReadPersistedEntries();
    ASSERT_EQ(entries.size(), 3u);

    EXPECT_EQ(entries[0].payload.message_id, "crash-dlq-1");
    EXPECT_EQ(entries[0].payload.tenant_id, "tenant-a");
    EXPECT_EQ(entries[0].payload.idempotency_key, "key-crash-1");
    EXPECT_EQ(entries[0].error_detail, "503 timeout");
    EXPECT_EQ(entries[0].attempt_count, 3);
    EXPECT_GT(entries[0].timestamp_ms, 0);
    EXPECT_NE(entries[0].sanitized_json.find("\"failed_message_id\": \"crash-dlq-1\""), std::string::npos);
    EXPECT_NE(entries[0].sanitized_json.find("***4567"), std::string::npos);
    EXPECT_EQ(entries[0].sanitized_json.find("112233"), std::string::npos);
    EXPECT_EQ(entries[0].sanitized_json.find("15551234567"), std::string::npos);

    EXPECT_EQ(entries[1].payload.message_id, "crash-dlq-2");
    EXPECT_EQ(entries[1].payload.tenant_id, "tenant-b");
    EXPECT_EQ(entries[1].payload.idempotency_key, "key-crash-2");
    EXPECT_EQ(entries[1].error_detail, "circuit open");
    EXPECT_EQ(entries[1].attempt_count, 2);
    EXPECT_NE(entries[1].sanitized_json.find("b***@private.org"), std::string::npos);
    EXPECT_EQ(entries[1].sanitized_json.find("secret-xyz"), std::string::npos);

    EXPECT_EQ(entries[2].payload.message_id, "crash-dlq-3");
    EXPECT_EQ(entries[2].payload.tenant_id, "tenant-a");
    EXPECT_EQ(entries[2].payload.idempotency_key, "key-crash-3");
    EXPECT_EQ(entries[2].error_detail, "poison pill");
    EXPECT_EQ(entries[2].attempt_count, 1);

    restarted_dlq.ClearForTesting();
}

TEST_F(DlqPersistenceTest, JsonlFsync_ForkKill9PersistsDlqAcrossRestart) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueDlqTag();
    const std::string jsonl_path = "/tmp/dlq_crash_test_" + tag + ".jsonl";
    std::remove(jsonl_path.c_str());

    int pipefd[2]{-1, -1};
    ASSERT_EQ(pipe(pipefd), 0);

    const pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
        close(pipefd[0]);
        DlqManager child_dlq(DlqConfig{"", 0, "dlq:notifications", jsonl_path});
        child_dlq.RouteToDeadLetter(
            NotificationPayload{"file-dlq-1", "t-file", "+15550001111", "SMS", "OTP 445566",
                                3, std::chrono::steady_clock::now(), "file-k1", "otp"},
            ErrorCategory::TRANSIENT_HTTP_5XX, "502 bad gateway");
        child_dlq.RouteToDeadLetter(
            NotificationPayload{"file-dlq-2", "t-file", "user@corp.io", "EMAIL", "Secret key abc",
                                1, std::chrono::steady_clock::now(), "file-k2", "alert"},
            ErrorCategory::INVALID_PAYLOAD, "bad format");

        const char ready = 'F';
        const ssize_t written = write(pipefd[1], &ready, 1);
        (void)written;
        close(pipefd[1]);
        while (true) {
            pause();
        }
        _exit(1);
    }

    close(pipefd[1]);
    char child_byte = '\0';
    ASSERT_EQ(read(pipefd[0], &child_byte, 1), 1);
    close(pipefd[0]);
    ASSERT_EQ(child_byte, 'F');

    ASSERT_EQ(kill(pid, SIGKILL), 0);
    int wstatus = 0;
    ASSERT_EQ(waitpid(pid, &wstatus, 0), pid);
    ASSERT_TRUE(WIFSIGNALED(wstatus));
    ASSERT_EQ(WTERMSIG(wstatus), SIGKILL);

    DlqManager restarted_dlq(DlqConfig{"", 0, "dlq:notifications", jsonl_path});
    EXPECT_EQ(restarted_dlq.GetPersistedCount(), 2u);
    auto entries = restarted_dlq.ReadPersistedEntries();
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].payload.message_id, "file-dlq-1");
    EXPECT_EQ(entries[0].payload.idempotency_key, "file-k1");
    EXPECT_EQ(entries[0].error_detail, "502 bad gateway");
    EXPECT_EQ(entries[0].sanitized_json.find("445566"), std::string::npos);

    EXPECT_EQ(entries[1].payload.message_id, "file-dlq-2");
    EXPECT_EQ(entries[1].payload.idempotency_key, "file-k2");
    EXPECT_EQ(entries[1].error_detail, "bad format");
    EXPECT_EQ(entries[1].sanitized_json.find("secret key abc"), std::string::npos);

    std::remove(jsonl_path.c_str());
}
#endif

// Temporarily disabled during Step 4 bisectability guard (ReplayDlq refuses v1 records
// until Step 5 wires DecodeForReplay and encrypted replay config).
TEST_F(DlqPersistenceTest, DISABLED_RealRedis_ReplayBypassesDoneDedupForwardsIdempotencyKeyAndDelivers) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueDlqTag();
    const std::string tenant = "tenant-replay-" + tag;
    const std::string idem_key = "replay-idem-" + tag;
    const std::string stream_key = "dlq:replay:" + tag;

    GatewayConfig gw_cfg;
    gw_cfg.reserve_ttl = std::chrono::seconds(30);
    gw_cfg.max_message_age = std::chrono::seconds(10);
    gw_cfg.max_attempt_timeout = std::chrono::seconds(10);
    gw_cfg.confirm_ttl = std::chrono::seconds(86400);

    IdempotencyEngine idempotency(gw_cfg.reserve_ttl, "127.0.0.1", 6379, RedisFallbackPolicy::FAIL_CLOSED);
    ASSERT_TRUE(idempotency.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";

    NotificationPayload msg{
        "replay-msg-1",
        tenant,
        "+15559990000",
        "SMS",
        "Replay test payload",
        0,
        std::chrono::steady_clock::now(),
        idem_key,
        "alert_tpl"
    };
    const std::string dedup_key = idempotency.BuildDedupKey(msg);
    idempotency.DeleteKeyForTesting(dedup_key);

    ShardedRateLimiter limiter(1000.0, 1.0);
    auto provider = std::make_shared<ToggleableRecordingProvider>();
    provider->SetFail(true); // Force retry exhaustion -> DLQ

    WorkerPoolConfig wp_cfg;
    wp_cfg.max_retries = 2;
    wp_cfg.retry_base_ms = 5.0;
    wp_cfg.retry_max_ms = 10.0;
    wp_cfg.circuit_breaker.failure_threshold = 100;
    wp_cfg.idempotency_engine = &idempotency;
    wp_cfg.confirm_ttl = gw_cfg.confirm_ttl;
    wp_cfg.dlq_redis_host = "127.0.0.1";
    wp_cfg.dlq_redis_port = 6379;
    wp_cfg.dlq_stream_key = stream_key;

    WorkerPool pool(2, provider, wp_cfg);
    pool.GetDlqManager().ClearForTesting();
    pool.Start();

    NotificationGateway gateway(gw_cfg, idempotency, limiter, pool);
    ASSERT_EQ(gateway.Submit(msg, true), SubmitStatus::ACCEPTED);

    // Wait until message is dead-lettered and 24h "done" key is confirmed in Redis
    const auto dlq_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < dlq_deadline) {
        if (pool.GetDlqManager().GetPersistedCount() >= 1u &&
            idempotency.GetValueForTesting(dedup_key) == std::optional<std::string>("done")) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    EXPECT_EQ(pool.GetDlqManager().GetPersistedCount(), 1u);
    EXPECT_EQ(idempotency.GetValueForTesting(dedup_key), std::optional<std::string>("done"));
    EXPECT_TRUE(provider->Delivered().empty());

    // Normal ingress MUST reject duplicate because of the 24h "done" key
    EXPECT_EQ(gateway.Submit(msg, true), SubmitStatus::DUPLICATE_VALUE);

    // Restore provider health and replay from DLQ -> bypasses 24h "done" dedup and delivers
    provider->SetFail(false);
    const size_t replayed = pool.ReplayDlq();
    EXPECT_EQ(replayed, 1u);

    pool.GracefulShutdown(std::chrono::seconds(5));

    const auto delivered = provider->Delivered();
    ASSERT_EQ(delivered.size(), 1u);
    EXPECT_EQ(delivered[0].message_id, "replay-msg-1");
    EXPECT_EQ(delivered[0].tenant_id, tenant);
    EXPECT_EQ(delivered[0].idempotency_key, idem_key);
    EXPECT_EQ(pool.GetDlqManager().GetPersistedCount(), 0u);

    pool.GetDlqManager().ClearForTesting();
    idempotency.DeleteKeyForTesting(dedup_key);
}

TEST_F(DlqPersistenceTest, DISABLED_Replay_DeliversOriginalBodyAndRecipient) {
    ScopedLogSuppressor suppress;
    const std::string tag = UniqueDlqTag();
    const std::filesystem::path jsonl_path =
        std::filesystem::temp_directory_path() / ("dlq_replay_orig_" + tag + ".jsonl");
    std::error_code ec;
    std::filesystem::remove(jsonl_path, ec);

    auto provider = std::make_shared<ToggleableRecordingProvider>();
    provider->SetFail(true); // Force retry exhaustion -> DLQ

    WorkerPoolConfig wp_cfg;
    wp_cfg.max_retries = 2;
    wp_cfg.retry_base_ms = 5.0;
    wp_cfg.retry_max_ms = 10.0;
    wp_cfg.circuit_breaker.failure_threshold = 100;
    wp_cfg.dlq_fallback_path = jsonl_path.string();

    WorkerPool pool(2, provider, wp_cfg);
    pool.GetDlqManager().ClearForTesting();
    pool.Start();

    NotificationPayload msg{
        "replay-orig-1",
        "tenant-otp",
        "+15551234567",
        "SMS",
        "Your OTP is 482910",
        0,
        std::chrono::steady_clock::now(),
        "idem-orig-" + tag,
        "otp_tpl"
    };

    ASSERT_TRUE(pool.EnqueuePayload(msg, true));

    const auto dlq_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < dlq_deadline) {
        if (pool.GetDlqManager().GetPersistedCount() >= 1u) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    ASSERT_EQ(pool.GetDlqManager().GetPersistedCount(), 1u);
    ASSERT_TRUE(provider->Delivered().empty());

    provider->SetFail(false);
    EXPECT_EQ(pool.ReplayDlq(), 1u);

    pool.GracefulShutdown(std::chrono::seconds(5));

    const auto delivered = provider->Delivered();
    ASSERT_EQ(delivered.size(), 1u);
    EXPECT_EQ(delivered[0].message_id, "replay-orig-1");
    EXPECT_EQ(delivered[0].recipient, "+15551234567");
    EXPECT_EQ(delivered[0].body, "Your OTP is 482910");

    std::filesystem::remove(jsonl_path, ec);
}
