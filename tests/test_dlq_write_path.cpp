#include <gtest/gtest.h>
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "providers/NotificationProvider.hpp"
#include "worker/DlqCrypto.hpp"
#include "worker/DlqManager.hpp"
#include "worker/DlqRecord.hpp"
#include "worker/DlqSanitizer.hpp"
#include "worker/WorkerPool.hpp"

#include <hiredis/hiredis.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#include <process.h>
#else
#include <csignal>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

constexpr std::string_view kKeyA =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

constexpr int64_t kFixedNow = 1734400000;

std::string UniqueTag(std::string_view prefix) {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
#ifdef _WIN32
    const int pid = _getpid();
#else
    const int pid = static_cast<int>(::getpid());
#endif
    return std::string(prefix) + "_" + std::to_string(pid) + "_" + std::to_string(now);
}

class TempJsonlFile {
public:
    explicit TempJsonlFile(std::string_view prefix)
        : path_(std::filesystem::temp_directory_path() / (UniqueTag(prefix) + ".jsonl")) {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    ~TempJsonlFile() {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    std::string Path() const { return path_.string(); }

    std::vector<std::string> ReadLines() const {
        std::vector<std::string> lines;
        std::ifstream in(path_);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty()) {
                lines.push_back(std::move(line));
            }
        }
        return lines;
    }

    std::string ReadAll() const {
        std::ifstream in(path_, std::ios::binary);
        std::ostringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

private:
    std::filesystem::path path_;
};

class ScopedLogCapture {
public:
    ScopedLogCapture()
        : prev_enabled_(SafeLogger::Instance().IsEnabled()),
          prev_buf_(std::cout.rdbuf(stream_.rdbuf())) {
        SafeLogger::Instance().SetEnabled(true);
    }

    ~ScopedLogCapture() {
        std::cout.rdbuf(prev_buf_);
        SafeLogger::Instance().SetEnabled(prev_enabled_);
    }

    std::string Captured() const { return stream_.str(); }

private:
    bool prev_enabled_;
    std::ostringstream stream_;
    std::streambuf* prev_buf_;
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

class ToggleableRecordingProvider : public NotificationProvider {
public:
    std::string Name() const override { return "toggleable_dlq_write_provider"; }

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

NotificationPayload MakeTestPayload(std::string id = "msg-w-1",
                                    std::string tenant = "tenant-w",
                                    std::string recipient = "+15551234567",
                                    std::string body = "Your OTP is 482910") {
    NotificationPayload p;
    p.message_id = std::move(id);
    p.tenant_id = std::move(tenant);
    p.recipient = std::move(recipient);
    p.channel = "SMS";
    p.body = std::move(body);
    p.retry_count = 3;
    p.idempotency_key = "idem-w-1";
    p.template_id = "otp_tpl";
    return p;
}

std::string ExtractJsonFieldSimple(const std::string& json, std::string_view key) {
    const std::string pat = "\"" + std::string(key) + "\": \"";
    const size_t pos = json.find(pat);
    if (pos == std::string::npos) {
        return "";
    }
    const size_t start = pos + pat.size();
    const size_t end = json.find('\"', start);
    if (end == std::string::npos) {
        return "";
    }
    return json.substr(start, end - start);
}

class DlqWritePathTest : public ::testing::Test {
protected:
    void SetUp() override {
        MetricsEngine::Instance().ResetForTesting();
    }
};

} // namespace

TEST_F(DlqWritePathTest, PerModeSinkCheck_EncryptedAndRedactedAcrossAllSinks) {
    auto crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k1", std::string(kKeyA)});
    const NotificationPayload payload = MakeTestPayload();

    // 1) Local JSONL + in-memory fallback in ENCRYPTED and REDACTED modes
    for (auto mode : {dlq_record::DlqBodyMode::ENCRYPTED, dlq_record::DlqBodyMode::REDACTED}) {
        TempJsonlFile jsonl(mode == dlq_record::DlqBodyMode::ENCRYPTED ? "enc" : "red");
        ScopedLogCapture log_capture;

        DlqConfig cfg;
        cfg.fallback_file_path = jsonl.Path();
        cfg.body_mode = mode;
        cfg.retention_seconds = 3600;
        cfg.crypto = (mode == dlq_record::DlqBodyMode::ENCRYPTED) ? crypto : nullptr;
        cfg.now_s = []() { return kFixedNow; };

        DlqManager dlq(cfg);
        ASSERT_EQ(
            dlq.RouteToDeadLetterDetailed(
                payload, ErrorCategory::TRANSIENT_HTTP_5XX, "503 upstream"),
            DlqPersistResult::JSONL_FILE);

        const auto lines = jsonl.ReadLines();
        ASSERT_EQ(lines.size(), 1u);
        const std::string& line = lines[0];

        auto drained = dlq.DrainDlq(10);
        ASSERT_EQ(drained.size(), 1u);
        EXPECT_EQ(drained[0].sanitized_json, line);
        EXPECT_TRUE(drained[0].payload.recipient.empty());
        EXPECT_TRUE(drained[0].payload.body.empty());

        const std::string logs = log_capture.Captured();
        EXPECT_EQ(logs.find("+15551234567"), std::string::npos);
        EXPECT_EQ(logs.find("482910"), std::string::npos);

        if (mode == dlq_record::DlqBodyMode::ENCRYPTED) {
            EXPECT_NE(line.find("\"mode\": \"encrypted\""), std::string::npos);
            EXPECT_NE(line.find("\"ct\": \""), std::string::npos);
            const auto dec = dlq_record::DecodeForReplay(line, crypto.get(), kFixedNow);
            ASSERT_EQ(dec.status, dlq_record::DlqDecodeStatus::OK);
            EXPECT_EQ(dec.recipient, "+15551234567");
            EXPECT_EQ(dec.body, "Your OTP is 482910");
        } else {
            EXPECT_NE(line.find("\"mode\": \"redacted\""), std::string::npos);
            EXPECT_EQ(line.find("\"ct\":"), std::string::npos);
            const auto dec = dlq_record::DecodeForReplay(line, crypto.get(), kFixedNow);
            EXPECT_EQ(dec.status, dlq_record::DlqDecodeStatus::LEGACY_OR_REDACTED);
        }
    }

    // 2) Redis Stream sink in ENCRYPTED and REDACTED modes
    for (auto mode : {dlq_record::DlqBodyMode::ENCRYPTED, dlq_record::DlqBodyMode::REDACTED}) {
        const std::string stream_key = UniqueTag("dlq:write:stream");
        DlqConfig cfg;
        cfg.redis_host = "127.0.0.1";
        cfg.redis_port = 6379;
        cfg.stream_key = stream_key;
        cfg.body_mode = mode;
        cfg.retention_seconds = 3600;
        cfg.crypto = (mode == dlq_record::DlqBodyMode::ENCRYPTED) ? crypto : nullptr;
        cfg.now_s = []() { return kFixedNow; };

        DlqManager dlq(cfg);
        ASSERT_TRUE(dlq.HasRedisConnection()) << "Real Redis at 127.0.0.1:6379 is required";
        dlq.ClearForTesting();

        const std::string long_error(2000, 'E');
        ASSERT_EQ(
            dlq.RouteToDeadLetterDetailed(payload, ErrorCategory::PROVIDER_DOWN, long_error),
            DlqPersistResult::REDIS_STREAM);

        const auto entries = dlq.ReadPersistedEntries();
        ASSERT_EQ(entries.size(), 1u);
        EXPECT_EQ(entries[0].payload.message_id, payload.message_id);
        EXPECT_EQ(entries[0].category, ErrorCategory::PROVIDER_DOWN);
        EXPECT_EQ(entries[0].error_detail.size(), dlq_record::kMaxErrorDetailBytes);

        if (mode == dlq_record::DlqBodyMode::ENCRYPTED) {
            EXPECT_NE(entries[0].sanitized_json.find("\"mode\": \"encrypted\""), std::string::npos);
            EXPECT_NE(entries[0].sanitized_json.find("\"ct\": \""), std::string::npos);
            const auto dec =
                dlq_record::DecodeForReplay(entries[0].sanitized_json, crypto.get(), kFixedNow);
            ASSERT_EQ(dec.status, dlq_record::DlqDecodeStatus::OK);
            EXPECT_EQ(dec.recipient, "+15551234567");
            EXPECT_EQ(dec.body, "Your OTP is 482910");
        } else {
            EXPECT_NE(entries[0].sanitized_json.find("\"mode\": \"redacted\""), std::string::npos);
            EXPECT_EQ(entries[0].sanitized_json.find("\"ct\":"), std::string::npos);
        }

        dlq.ClearForTesting();
    }
}

TEST_F(DlqWritePathTest, LeakTest_UniqueNonHexMarkersAbsentInEverySinkAndLog) {
    auto crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k1", std::string(kKeyA)});
    const std::string recipient_marker = "RECIPIENT_LEAK_XYZ_9981@private.example";
    const std::string body_marker = "BODY_OTP_LEAK_ZZ_482910";

    for (auto mode : {dlq_record::DlqBodyMode::ENCRYPTED, dlq_record::DlqBodyMode::REDACTED}) {
        TempJsonlFile jsonl("leak");
        ScopedLogCapture log_capture;

        DlqConfig cfg;
        cfg.fallback_file_path = jsonl.Path();
        cfg.body_mode = mode;
        cfg.retention_seconds = 3600;
        cfg.crypto = (mode == dlq_record::DlqBodyMode::ENCRYPTED) ? crypto : nullptr;
        cfg.now_s = []() { return kFixedNow; };

        DlqManager dlq(cfg);
        for (int i = 0; i < 1000; ++i) {
            const NotificationPayload p = MakeTestPayload(
                "leak-msg-" + std::to_string(i),
                "tenant-leak",
                recipient_marker,
                body_marker + "-" + std::to_string(i));
            ASSERT_EQ(
                dlq.RouteToDeadLetterDetailed(
                    p, ErrorCategory::TRANSIENT_HTTP_5XX, "503 timeout"),
                DlqPersistResult::JSONL_FILE);
        }

        const std::string file_contents = jsonl.ReadAll();
        EXPECT_EQ(file_contents.find("RECIPIENT_LEAK_XYZ_9981"), std::string::npos);
        EXPECT_EQ(file_contents.find("BODY_OTP_LEAK_ZZ_482910"), std::string::npos);

        const auto drained = dlq.DrainDlq(1000);
        ASSERT_EQ(drained.size(), 1000u);
        for (const auto& rec : drained) {
            EXPECT_EQ(rec.sanitized_json.find("RECIPIENT_LEAK_XYZ_9981"), std::string::npos);
            EXPECT_EQ(rec.sanitized_json.find("BODY_OTP_LEAK_ZZ_482910"), std::string::npos);
            EXPECT_TRUE(rec.payload.recipient.empty());
            EXPECT_TRUE(rec.payload.body.empty());
        }

        const std::string logs = log_capture.Captured();
        EXPECT_EQ(logs.find("RECIPIENT_LEAK_XYZ_9981"), std::string::npos);
        EXPECT_EQ(logs.find("BODY_OTP_LEAK_ZZ_482910"), std::string::npos);
    }

    // Also check Redis Stream raw XRANGE output with unique markers
    const std::string stream_key = UniqueTag("dlq:leak:stream");
    DlqConfig redis_cfg;
    redis_cfg.redis_host = "127.0.0.1";
    redis_cfg.redis_port = 6379;
    redis_cfg.stream_key = stream_key;
    redis_cfg.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
    redis_cfg.crypto = crypto;
    redis_cfg.now_s = []() { return kFixedNow; };

    DlqManager redis_dlq(redis_cfg);
    ASSERT_TRUE(redis_dlq.HasRedisConnection());
    redis_dlq.ClearForTesting();
    ASSERT_EQ(
        redis_dlq.RouteToDeadLetterDetailed(
            MakeTestPayload("redis-leak-1", "t-leak", recipient_marker, body_marker),
            ErrorCategory::TRANSIENT_HTTP_5XX,
            "503"),
        DlqPersistResult::REDIS_STREAM);

    redisContext* raw_ctx = redisConnect("127.0.0.1", 6379);
    ASSERT_NE(raw_ctx, nullptr);
    ASSERT_EQ(raw_ctx->err, 0);
    redisReply* reply = static_cast<redisReply*>(
        redisCommand(raw_ctx, "XRANGE %s - +", stream_key.c_str()));
    ASSERT_NE(reply, nullptr);
    ASSERT_EQ(reply->type, REDIS_REPLY_ARRAY);
    ASSERT_EQ(reply->elements, 1u);
    redisReply* fields = reply->element[0]->element[1];
    for (size_t f = 0; f < fields->elements; ++f) {
        const std::string s(fields->element[f]->str, fields->element[f]->len);
        EXPECT_EQ(s.find("RECIPIENT_LEAK_XYZ_9981"), std::string::npos);
        EXPECT_EQ(s.find("BODY_OTP_LEAK_ZZ_482910"), std::string::npos);
    }
    freeReplyObject(reply);
    redisFree(raw_ctx);
    redis_dlq.ClearForTesting();
}

TEST_F(DlqWritePathTest, RedactedModeWithKeyPresent_WritesRedactedRecord) {
    ScopedLogSuppressor suppress;
    TempJsonlFile jsonl("red_with_key");
    auto crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k1", std::string(kKeyA)});

    DlqConfig cfg;
    cfg.fallback_file_path = jsonl.Path();
    cfg.body_mode = dlq_record::DlqBodyMode::REDACTED;
    cfg.crypto = crypto;
    cfg.now_s = []() { return kFixedNow; };

    DlqManager dlq(cfg);
    dlq.RouteToDeadLetterDetailed(
        MakeTestPayload(), ErrorCategory::INVALID_PAYLOAD, "bad input");

    const auto lines = jsonl.ReadLines();
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_NE(lines[0].find("\"mode\": \"redacted\""), std::string::npos);
    EXPECT_EQ(lines[0].find("\"ct\":"), std::string::npos);
}

TEST_F(DlqWritePathTest, EncryptFailureFallback_OversizedBodyWritesRedactedAndIncrementsMetric) {
    ScopedLogSuppressor suppress;
    TempJsonlFile jsonl("enc_fail");
    auto crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k1", std::string(kKeyA)});

    DlqConfig cfg;
    cfg.fallback_file_path = jsonl.Path();
    cfg.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
    cfg.crypto = crypto;
    cfg.now_s = []() { return kFixedNow; };

    DlqManager dlq(cfg);
    const std::string oversized_body(dlq_record::kMaxBodyBytes + 1, 'X');
    const NotificationPayload p = MakeTestPayload(
        "oversized-body-1", "tenant-ov", "+15551234567", oversized_body);

    EXPECT_EQ(
        dlq.RouteToDeadLetterDetailed(p, ErrorCategory::INVALID_PAYLOAD, "too big"),
        DlqPersistResult::JSONL_FILE);

    EXPECT_EQ(MetricsEngine::Instance().GetDlqEncryptFailuresTotal(), 1u);
    const std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
    EXPECT_NE(prom.find("dlq_encrypt_failures_total 1"), std::string::npos);

    const auto lines = jsonl.ReadLines();
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_NE(lines[0].find("\"mode\": \"redacted\""), std::string::npos);
    EXPECT_NE(lines[0].find("\"body\": \"[REDACTED]\""), std::string::npos);
    EXPECT_EQ(lines[0].find("\"ct\":"), std::string::npos);
    EXPECT_EQ(
        dlq_record::DecodeForReplay(lines[0], crypto.get(), kFixedNow).status,
        dlq_record::DlqDecodeStatus::LEGACY_OR_REDACTED);
}

TEST_F(DlqWritePathTest, Truncation_OversizedTenantAndErrorDetailSetsFlagAndIncrementsMetric) {
    ScopedLogSuppressor suppress;

    // Redacted mode: 3 MiB tenant_id + 3 MiB error_detail
    {
        TempJsonlFile jsonl("trunc_red");
        DlqConfig cfg;
        cfg.fallback_file_path = jsonl.Path();
        cfg.body_mode = dlq_record::DlqBodyMode::REDACTED;
        DlqManager dlq(cfg);

        const std::string huge_tenant(3u * 1024u * 1024u, 'T');
        const std::string huge_error(3u * 1024u * 1024u, 'E');
        const NotificationPayload p = MakeTestPayload(
            "trunc-1", huge_tenant, "+15551234567", "OTP 112233");

        ASSERT_EQ(
            dlq.RouteToDeadLetterDetailed(p, ErrorCategory::TRANSIENT_HTTP_5XX, huge_error),
            DlqPersistResult::JSONL_FILE);

        const auto lines = jsonl.ReadLines();
        ASSERT_EQ(lines.size(), 1u);
        EXPECT_LT(lines[0].size(), dlq_record::kMaxRecordBytes);
        EXPECT_EQ(lines[0].find('\n'), std::string::npos);
        EXPECT_NE(lines[0].find("\"truncated\": true"), std::string::npos);
        EXPECT_EQ(MetricsEngine::Instance().GetDlqRecordTruncatedTotal(), 1u);
        const std::string prom = MetricsEngine::Instance().GeneratePrometheusFormat();
        EXPECT_NE(prom.find("dlq_record_truncated_total 1"), std::string::npos);
    }

    // Encrypted mode: valid IDs + 3 MiB error_detail still decodes OK with truncated flag
    {
        MetricsEngine::Instance().ResetForTesting();
        TempJsonlFile jsonl("trunc_enc");
        auto crypto = std::make_shared<const DlqCrypto>(
            DlqKeyEntry{"k1", std::string(kKeyA)});
        DlqConfig cfg;
        cfg.fallback_file_path = jsonl.Path();
        cfg.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
        cfg.crypto = crypto;
        cfg.now_s = []() { return kFixedNow; };
        DlqManager dlq(cfg);

        const std::string huge_error(3u * 1024u * 1024u, 'E');
        ASSERT_EQ(
            dlq.RouteToDeadLetterDetailed(
                MakeTestPayload("trunc-enc-1", "t-trunc", "+15551234567", "OTP 445566"),
                ErrorCategory::PROVIDER_DOWN,
                huge_error),
            DlqPersistResult::JSONL_FILE);

        const auto lines = jsonl.ReadLines();
        ASSERT_EQ(lines.size(), 1u);
        EXPECT_LT(lines[0].size(), dlq_record::kMaxRecordBytes);
        EXPECT_NE(lines[0].find("\"truncated\": true"), std::string::npos);
        EXPECT_EQ(MetricsEngine::Instance().GetDlqRecordTruncatedTotal(), 1u);

        const auto dec = dlq_record::DecodeForReplay(lines[0], crypto.get(), kFixedNow);
        ASSERT_EQ(dec.status, dlq_record::DlqDecodeStatus::OK);
        EXPECT_EQ(dec.body, "OTP 445566");
    }
}

TEST_F(DlqWritePathTest, ConcurrentEncryptedWrites_8Threads1000EachUniqueIvAndDecodeOk) {
    ScopedLogSuppressor suppress;
    TempJsonlFile jsonl("conc_enc");
    auto crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k-conc", std::string(kKeyA)});

    DlqConfig cfg;
    cfg.fallback_file_path = jsonl.Path();
    cfg.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
    cfg.crypto = crypto;
    cfg.now_s = []() { return kFixedNow; };
    DlqManager dlq(cfg);

    constexpr int kThreads = 8;
    constexpr int kPerThread = 1000;
    std::vector<std::thread> threads;
    threads.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&dlq, t]() {
            for (int i = 0; i < kPerThread; ++i) {
                const NotificationPayload p = MakeTestPayload(
                    "conc-" + std::to_string(t) + "-" + std::to_string(i),
                    "tenant-" + std::to_string(t),
                    "+1555000" + std::to_string(1000 + i),
                    "OTP-" + std::to_string(t) + "-" + std::to_string(i));
                ASSERT_EQ(
                    dlq.RouteToDeadLetterDetailed(
                        p, ErrorCategory::TRANSIENT_HTTP_5XX, "503"),
                    DlqPersistResult::JSONL_FILE);
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }

    const auto lines = jsonl.ReadLines();
    ASSERT_EQ(lines.size(), static_cast<size_t>(kThreads * kPerThread));

    std::unordered_set<std::string> seen_ivs;
    seen_ivs.reserve(lines.size());
    for (const auto& line : lines) {
        const std::string iv = ExtractJsonFieldSimple(line, "iv");
        ASSERT_EQ(iv.size(), DlqCrypto::kIvHexLen);
        EXPECT_TRUE(seen_ivs.insert(iv).second) << "Duplicate IV detected";

        const auto dec = dlq_record::DecodeForReplay(line, crypto.get(), kFixedNow);
        ASSERT_EQ(dec.status, dlq_record::DlqDecodeStatus::OK);
        EXPECT_FALSE(dec.recipient.empty());
        EXPECT_FALSE(dec.body.empty());
    }
    EXPECT_EQ(seen_ivs.size(), lines.size());
}

#ifndef _WIN32
TEST_F(DlqWritePathTest, CrashTest_ForkKill9InEncryptedModeDecodesAfterRestart) {
    ScopedLogSuppressor suppress;
    TempJsonlFile jsonl("fork_enc");
    auto crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k-crash", std::string(kKeyA)});

    int pipefd[2]{-1, -1};
    ASSERT_EQ(pipe(pipefd), 0);

    const pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
        close(pipefd[0]);
        DlqConfig cfg;
        cfg.fallback_file_path = jsonl.Path();
        cfg.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
        cfg.crypto = crypto;
        cfg.now_s = []() { return kFixedNow; };
        DlqManager child_dlq(cfg);

        child_dlq.RouteToDeadLetterDetailed(
            MakeTestPayload("crash-enc-1", "t-c1", "+15551112222", "Secret OTP 778899"),
            ErrorCategory::TRANSIENT_HTTP_5XX,
            "502 bad gateway");
        child_dlq.RouteToDeadLetterDetailed(
            MakeTestPayload("crash-enc-2", "t-c2", "alice@corp.io", "Token 334455"),
            ErrorCategory::PROVIDER_DOWN,
            "circuit open");

        const char ready = 'E';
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
    ASSERT_EQ(child_byte, 'E');

    ASSERT_EQ(kill(pid, SIGKILL), 0);
    int wstatus = 0;
    ASSERT_EQ(waitpid(pid, &wstatus, 0), pid);
    ASSERT_TRUE(WIFSIGNALED(wstatus));
    ASSERT_EQ(WTERMSIG(wstatus), SIGKILL);

    const auto lines = jsonl.ReadLines();
    ASSERT_EQ(lines.size(), 2u);

    const auto d0 = dlq_record::DecodeForReplay(lines[0], crypto.get(), kFixedNow);
    ASSERT_EQ(d0.status, dlq_record::DlqDecodeStatus::OK);
    EXPECT_EQ(d0.recipient, "+15551112222");
    EXPECT_EQ(d0.body, "Secret OTP 778899");

    const auto d1 = dlq_record::DecodeForReplay(lines[1], crypto.get(), kFixedNow);
    ASSERT_EQ(d1.status, dlq_record::DlqDecodeStatus::OK);
    EXPECT_EQ(d1.recipient, "alice@corp.io");
    EXPECT_EQ(d1.body, "Token 334455");
}
#endif

TEST_F(DlqWritePathTest, ReplayGuard_RefusesV1RecordsInBothModes) {
    ScopedLogSuppressor suppress;
    auto crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k-guard", std::string(kKeyA)});

    for (auto mode : {dlq_record::DlqBodyMode::REDACTED, dlq_record::DlqBodyMode::ENCRYPTED}) {
        TempJsonlFile jsonl("guard");
        auto provider = std::make_shared<ToggleableRecordingProvider>();
        provider->SetFail(true);

        WorkerPoolConfig wp_cfg;
        wp_cfg.max_retries = 1;
        wp_cfg.retry_base_ms = 5.0;
        wp_cfg.retry_max_ms = 10.0;
        wp_cfg.circuit_breaker.failure_threshold = 100;
        wp_cfg.dlq_fallback_path = jsonl.Path();
        wp_cfg.dlq_body_mode = mode;
        wp_cfg.dlq_crypto = (mode == dlq_record::DlqBodyMode::ENCRYPTED) ? crypto : nullptr;
        wp_cfg.dlq_now_s = []() { return kFixedNow; };

        WorkerPool pool(2, provider, wp_cfg);
        pool.Start();
        ASSERT_TRUE(pool.EnqueuePayload(MakeTestPayload("guard-1"), true));

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (std::chrono::steady_clock::now() < deadline) {
            if (pool.GetDlqManager().GetPersistedCount() >= 1u) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        ASSERT_EQ(pool.GetDlqManager().GetPersistedCount(), 1u);

        provider->SetFail(false);
        EXPECT_EQ(pool.ReplayDlq(), 0u);
        pool.GracefulShutdown(std::chrono::seconds(5));
        EXPECT_TRUE(provider->Delivered().empty());
        EXPECT_EQ(pool.GetDlqManager().GetPersistedCount(), 1u);
    }
}

TEST_F(DlqWritePathTest, DualFormatReaders_AcceptBothLegacyAndV1JsonlEntries) {
    ScopedLogSuppressor suppress;
    TempJsonlFile jsonl("dual");

    const NotificationPayload legacy_p = MakeTestPayload("legacy-id-1", "t-leg");
    const std::string legacy_line = DlqSanitizer::SerializeSanitized(
        legacy_p, "PROVIDER_DOWN", "circuit open", 1734400000001LL);

    dlq_record::DlqRecordInput v1_in;
    v1_in.tenant_id = "t-v1";
    v1_in.message_id = "v1-id-2";
    v1_in.channel = "SMS";
    v1_in.template_id = "otp";
    v1_in.idempotency_key = "idem-2";
    v1_in.recipient = "+15559998888";
    v1_in.body = "OTP 999";
    v1_in.error_detail = "503 timeout";
    v1_in.category = "TRANSIENT_HTTP_5XX";
    v1_in.attempt_count = 2;
    v1_in.timestamp_ms = 1734400000002LL;
    const std::string v1_line = dlq_record::EncodeRedacted(v1_in);

    {
        std::ofstream out(jsonl.Path(), std::ios::trunc);
        out << legacy_line << "\n" << v1_line << "\n";
    }

    DlqConfig cfg;
    cfg.fallback_file_path = jsonl.Path();
    DlqManager dlq(cfg);

    const auto entries = dlq.ReadPersistedEntries();
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].payload.message_id, "legacy-id-1");
    EXPECT_EQ(entries[0].category, ErrorCategory::PROVIDER_DOWN);
    EXPECT_EQ(entries[1].payload.message_id, "v1-id-2");
    EXPECT_EQ(entries[1].category, ErrorCategory::TRANSIENT_HTTP_5XX);
}
