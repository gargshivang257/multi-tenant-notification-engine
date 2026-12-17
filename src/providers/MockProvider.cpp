#include "providers/MockProvider.hpp"
#include "gateway/Logger.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <random>
#include <thread>

bool MockProvider::Send(const NotificationPayload& payload) {
    total_attempts_processed_.fetch_add(1, std::memory_order_relaxed);

    const double mean_ms = mean_latency_ms_.load(std::memory_order_relaxed);
    const double jitter_ms = jitter_ms_.load(std::memory_order_relaxed);
    if (mean_ms > 0.0 || jitter_ms > 0.0) {
        thread_local std::mt19937_64 rng(
            static_cast<uint64_t>(std::random_device{}()) ^
            static_cast<uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id())));
        const double low_ms = std::max(0.0, mean_ms - std::max(0.0, jitter_ms));
        const double high_ms = std::max(low_ms, mean_ms + std::max(0.0, jitter_ms));
        double sleep_ms = low_ms;
        if (high_ms > low_ms) {
            std::uniform_real_distribution<double> dist(low_ms, high_ms);
            sleep_ms = dist(rng);
        }
        if (sleep_ms > 0.0) {
            std::this_thread::sleep_for(std::chrono::duration<double, std::milli>(sleep_ms));
        }
    }

    if (fail_mode_.load(std::memory_order_relaxed)) {
        if (SafeLogger::Instance().IsEnabled()) {
            std::cerr << "[MOCK PROVIDER] Simulating transient downstream network 5XX failure for message: "
                      << payload.message_id << "\n";
        }
        return false;
    }

    if (SafeLogger::Instance().IsEnabled()) {
        std::cout << "[MOCK PROVIDER] Successfully delivered payload over simulated network. Channel: "
                  << payload.channel << " | Recipient: " << payload.recipient << "\n";
    }
    return true;
}
