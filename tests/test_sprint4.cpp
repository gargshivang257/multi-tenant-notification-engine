#include <gtest/gtest.h>
#include "gateway/MetricsEngine.hpp"
#include "gateway/ShardedRateLimiter.hpp"
#include "gateway/TelemetryServer.hpp"
#include "providers/NotificationProvider.hpp"
#include "queue/RabbitClient.hpp"
#include "worker/DlqManager.hpp"
#include "worker/WorkerPool.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <arpa/inet.h>
    #include <netinet/in.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif

namespace {

class CountingProvider : public NotificationProvider {
public:
    explicit CountingProvider(std::chrono::milliseconds delay = std::chrono::milliseconds(0))
        : delay_(delay) {}

    std::string Name() const override { return "counting_provider"; }

    bool Send(const NotificationPayload&) override {
        if (delay_.count() > 0) {
            std::this_thread::sleep_for(delay_);
        }
        calls_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    int CallCount() const { return calls_.load(std::memory_order_relaxed); }

private:
    std::chrono::milliseconds delay_;
    std::atomic<int> calls_{0};
};

NotificationPayload MakeSprint4Payload(const std::string& id,
                                       const std::string& tenant = "tenant-alpha") {
    return NotificationPayload{
        id,
        tenant,
        "+15555550199",
        "SMS",
        "Sprint 4 test payload",
        0,
        std::chrono::steady_clock::now()
    };
}

class Sprint4Test : public ::testing::Test {
protected:
    void SetUp() override {
        MetricsEngine::Instance().ResetForTesting();
    }
};

std::string SendLocalHttpRequest(uint16_t port, const std::string& raw_request) {
#ifdef _WIN32
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) return "";
#else
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return "";
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (connect(sock, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif
        return "";
    }

    send(sock, raw_request.c_str(), static_cast<int>(raw_request.size()), 0);

    std::string response;
    char buf[1024];
    int n = 0;
    while ((n = recv(sock, buf, sizeof(buf), 0)) > 0) {
        response.append(buf, static_cast<size_t>(n));
    }

#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
    return response;
}

} // namespace

TEST_F(Sprint4Test, PerTenantNoisyNeighborIsolation) {
    // High global ceiling so tenant B's 10 req/s is never starved by tenant A's flood
    PerTenantRateLimiter limiter(10000.0, 1.0);
    limiter.SetTenantQuota("tenant-a", 100.0, 100.0);
    limiter.SetTenantQuota("tenant-b", 10.0, 10.0);
    limiter.SetDefaultQuota(5.0, 5.0);

    // Tenant A floods 1000 requests in a tight burst
    int a_allowed = 0;
    for (int i = 0; i < 1000; ++i) {
        if (limiter.AllowRequest("tenant-a")) {
            ++a_allowed;
        }
    }
    EXPECT_LE(a_allowed, 105); // Capped near burst 100, noisy neighbor throttled

    // Tenant B at 10 req/s must NOT be throttled by Tenant A's burst
    int b_allowed = 0;
    for (int i = 0; i < 10; ++i) {
        if (limiter.AllowRequest("tenant-b")) {
            ++b_allowed;
        }
    }
    EXPECT_EQ(b_allowed, 10);

    // Default quota fallback works for unconfigured tenants
    int default_allowed = 0;
    for (int i = 0; i < 10; ++i) {
        if (limiter.AllowRequest("tenant-unknown")) {
            ++default_allowed;
        }
    }
    EXPECT_EQ(default_allowed, 5);
}

TEST_F(Sprint4Test, GracefulShutdownDrainsAllInFlightMessages) {
    RabbitClient disconnected_rabbit("");
    auto provider = std::make_shared<CountingProvider>();

    WorkerPoolConfig cfg;
    cfg.deque_capacity = 256;
    WorkerPool pool(4, disconnected_rabbit, provider, cfg);
    pool.Start();

    constexpr int kTotal = 50;
    for (int i = 0; i < kTotal; ++i) {
        ASSERT_TRUE(pool.EnqueuePayload(
            MakeSprint4Payload("drain-ok-" + std::to_string(i)), (i % 2) == 0));
    }

    pool.GracefulShutdown(std::chrono::seconds(5));

    // New work must be rejected after GracefulShutdown begins
    EXPECT_FALSE(pool.EnqueuePayload(MakeSprint4Payload("after-shutdown"), true));

    // All 50 submitted messages accounted for: all 50 processed, 0 routed to DLQ
    EXPECT_EQ(provider->CallCount(), kTotal);
    EXPECT_EQ(pool.GetDlqManager().GetTotalRoutedCount(), 0u);
    EXPECT_EQ(pool.GetTotalQueueDepth(), 0u);
}

TEST_F(Sprint4Test, GracefulShutdownTimeoutRoutesRemainingToDlq) {
    RabbitClient disconnected_rabbit("");
    // Slow provider so 0s drain timeout expires with payloads still in-flight/queued
    auto provider = std::make_shared<CountingProvider>(std::chrono::milliseconds(30));

    WorkerPoolConfig cfg;
    cfg.deque_capacity = 256;
    WorkerPool pool(2, disconnected_rabbit, provider, cfg);
    pool.Start();

    constexpr int kTotal = 30;
    int enqueued = 0;
    for (int i = 0; i < kTotal; ++i) {
        if (pool.EnqueuePayload(MakeSprint4Payload("drain-dlq-" + std::to_string(i)), true)) {
            ++enqueued;
        }
    }
    ASSERT_EQ(enqueued, kTotal);

    pool.GracefulShutdown(std::chrono::seconds(0));

    uint64_t dlq_count = pool.GetDlqManager().GetTotalRoutedCount();
    int processed = provider->CallCount();

    // All enqueued messages accounted for: every enqueued message was either processed or routed to DLQ
    EXPECT_EQ(static_cast<uint64_t>(processed) + dlq_count, static_cast<uint64_t>(enqueued));
    EXPECT_GT(dlq_count, 0u);

    auto records = pool.GetDlqManager().DrainDlq(100);
    ASSERT_FALSE(records.empty());
    for (const auto& rec : records) {
        EXPECT_EQ(rec.error_detail, "shutdown_drain");
    }
}

TEST_F(Sprint4Test, TelemetryServerValidatesPathAndStopsCleanly) {
    constexpr uint16_t kTestPort = 18980;
    TelemetryServer::Instance().Start(kTestPort);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    std::string not_found = SendLocalHttpRequest(
        kTestPort, "GET /invalid HTTP/1.1\r\nHost: localhost\r\n\r\n");
    EXPECT_NE(not_found.find("HTTP/1.1 404 Not Found"), std::string::npos);

    std::string ok = SendLocalHttpRequest(
        kTestPort, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
    EXPECT_NE(ok.find("HTTP/1.1 200 OK"), std::string::npos);

    TelemetryServer::Instance().Stop();
}
