#ifndef NOTIFICATION_PAYLOAD_HPP
#define NOTIFICATION_PAYLOAD_HPP

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

enum class ErrorCategory {
    NONE,
    TRANSIENT_HTTP_5XX,
    RATE_LIMITED,
    INVALID_PAYLOAD,
    PROVIDER_DOWN
};

struct NotificationPayload {
    std::string message_id;
    std::string tenant_id;
    std::string recipient;
    std::string channel;
    std::string body;
    int32_t retry_count{0};
    std::chrono::steady_clock::time_point enqueued_at{std::chrono::steady_clock::now()};
    std::string idempotency_key{};
    std::string template_id{};
    std::string dedup_key{};
    std::string dedup_token{};
    std::string provider_name{};
    std::chrono::steady_clock::time_point dispatch_enqueued_at{};
    std::function<void(bool)> on_terminal{};
    bool leave_pending_on_shutdown{false};
};

struct CacheEntry {
    enum class Status { PENDING, SUCCESS, FAILED };

    Status status{Status::PENDING};
    std::string tenant_id;
    std::chrono::steady_clock::time_point expiration;
    std::string response_body;
};

#endif
