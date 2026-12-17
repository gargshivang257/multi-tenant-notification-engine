#ifndef REDIS_STREAM_CONSUMER_HPP
#define REDIS_STREAM_CONSUMER_HPP

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "gateway/IdempotencyEngine.hpp"
#include "gateway/NotificationGateway.hpp"
#include "gateway/NotificationPayload.hpp"
#include "worker/WorkerPool.hpp"

struct RedisStreamConsumerConfig {
    std::string redis_host{"127.0.0.1"};
    int redis_port{6379};
    std::string stream_key{"notifications:stream"};
    std::string group_name{"notification-workers"};
    std::string consumer_name{"consumer-1"};
    std::string start_id{"$"}; // "$" for new messages, "0" to read pre-existing entries in tests
    size_t read_count{10};
    size_t max_in_flight{32}; // 0 disables consumer-level prefetch cap (uses WorkerPool backpressure only)
    std::chrono::milliseconds block_ms{50};
    std::chrono::milliseconds min_idle_ms{400};
    std::chrono::milliseconds reclaim_interval{75};
    size_t reclaim_count{16};
    std::chrono::milliseconds retry_backoff_ms{10};
    bool default_is_critical{false};
    RedisReconnectConfig reconnect_cfg{};
};

struct RedisStreamConsumerStats {
    uint64_t read_count{0};
    uint64_t reclaimed_count{0};
    uint64_t submitted_accepted_count{0};
    uint64_t duplicate_suppressed_count{0};
    uint64_t acked_count{0};
};

class RedisStreamConsumer {
public:
    RedisStreamConsumer(RedisStreamConsumerConfig config,
                        NotificationGateway& gateway,
                        IdempotencyEngine& idempotency,
                        WorkerPool& worker_pool);
    ~RedisStreamConsumer();

    RedisStreamConsumer(const RedisStreamConsumer&) = delete;
    RedisStreamConsumer& operator=(const RedisStreamConsumer&) = delete;

    // Executes XGROUP CREATE <stream> <group> <start_id> MKSTREAM; BUSYGROUP is treated as success.
    bool EnsureConsumerGroup();

    // Ensures consumer group exists and launches the background XREADGROUP/XAUTOCLAIM reader.
    bool Start();

    // Stops issuing new XREADGROUP / XAUTOCLAIM reads and joins the reader thread.
    void StopReader();

    // Stops reader reads first, then runs the existing 2-phase WorkerPool::GracefulShutdown drain.
    void GracefulShutdown(std::chrono::seconds drain_timeout);

    // Stops reader reads first, then stops WorkerPool without draining queues to DLQ.
    void Stop();

    bool IsRunning() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    bool HasRedisConnection() const noexcept;
    RedisStreamConsumerStats GetStats() const noexcept;

    static std::optional<std::string> PublishPayload(RedisConnectionPool& pool,
                                                     const std::string& stream_key,
                                                     const NotificationPayload& payload,
                                                     bool is_critical = false);

    static std::optional<uint64_t> GetPendingCount(RedisConnectionPool& pool,
                                                   const std::string& stream_key,
                                                   const std::string& group_name);

    static std::optional<uint64_t> GetConsumerPendingCount(RedisConnectionPool& pool,
                                                           const std::string& stream_key,
                                                           const std::string& group_name,
                                                           const std::string& consumer_name);

private:
    struct StreamEntry {
        std::string entry_id;
        NotificationPayload payload;
        bool is_critical{false};
        bool is_reclaimed{false};
        bool allow_release_reserved{false};
        std::chrono::steady_clock::time_point first_deferred_at{};
    };

    struct AckContext {
        AckContext(const std::string& host,
                   int port,
                   RedisReconnectConfig rcfg,
                   std::string stream,
                   std::string group);

        bool Acknowledge(const std::string& entry_id);
        bool IsActive(const std::string& entry_id) const;
        size_t ActiveCount() const noexcept {
            return active_count.load(std::memory_order_acquire);
        }

        RedisConnectionPool redis_pool;
        std::string stream_key;
        std::string group_name;
        std::atomic<uint64_t> acked_count{0};
        mutable std::mutex active_mutex;
        std::unordered_set<std::string> active_entries;
        std::atomic<size_t> active_count{0};
    };

    struct ActiveEntryToken {
        ActiveEntryToken(std::shared_ptr<AckContext> ctx, std::string id);
        ~ActiveEntryToken();

        ActiveEntryToken(const ActiveEntryToken&) = delete;
        ActiveEntryToken& operator=(const ActiveEntryToken&) = delete;

        std::shared_ptr<AckContext> ack_ctx;
        std::string entry_id;
    };

    enum class EntryOutcome {
        HANDLED,
        RETRY_LATER
    };

    void ReaderLoop(std::stop_token stop_token);
    bool ReadNewEntries(std::vector<StreamEntry>& out_entries);
    bool ReclaimIdleEntries(std::vector<StreamEntry>& out_entries, bool& more_available);
    EntryOutcome ProcessEntry(StreamEntry& entry);
    void ParseEntriesArray(redisReply* entries_array,
                           bool is_reclaimed,
                           std::vector<StreamEntry>& out_entries) const;

    RedisStreamConsumerConfig config_;
    NotificationGateway& gateway_;
    IdempotencyEngine& idempotency_;
    WorkerPool& worker_pool_;
    std::shared_ptr<AckContext> ack_ctx_;

    std::string reclaim_cursor_{"0-0"};
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> running_{false};
    std::atomic<bool> group_initialized_{false};
    std::jthread reader_thread_;

    std::atomic<uint64_t> read_count_{0};
    std::atomic<uint64_t> reclaimed_count_{0};
    std::atomic<uint64_t> submitted_accepted_count_{0};
    std::atomic<uint64_t> duplicate_suppressed_count_{0};
};

#endif
