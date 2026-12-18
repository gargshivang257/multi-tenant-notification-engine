#ifndef LEASE_TABLE_HPP
#define LEASE_TABLE_HPP

#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct LeaseEntry {
    std::string key;
    std::string value;
    std::chrono::steady_clock::time_point reserved_at;
};

class LeaseTable {
public:
    using Clock = std::chrono::steady_clock;

    void Add(const std::string& key,
             const std::string& value,
             Clock::time_point reserved_at = Clock::now()) {
        std::lock_guard<std::mutex> lock(mu_);
        entries_[key] = Entry{value, reserved_at};
    }

    bool Remove(const std::string& key) {
        std::lock_guard<std::mutex> lock(mu_);
        return entries_.erase(key) > 0;
    }

    bool RemoveIfMatches(const std::string& key, const std::string& expected_value) {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = entries_.find(key);
        if (it == entries_.end() || it->second.value != expected_value) {
            return false;
        }
        entries_.erase(it);
        return true;
    }

    std::vector<LeaseEntry> Snapshot() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<LeaseEntry> out;
        out.reserve(entries_.size());
        for (const auto& [k, e] : entries_) {
            out.push_back(LeaseEntry{k, e.value, e.reserved_at});
        }
        return out;
    }

    size_t ReapExpired(Clock::time_point now, std::chrono::milliseconds max_hold) {
        std::lock_guard<std::mutex> lock(mu_);
        size_t reaped = 0;
        for (auto it = entries_.begin(); it != entries_.end();) {
            if (now - it->second.reserved_at >= max_hold) {
                it = entries_.erase(it);
                ++reaped;
            } else {
                ++it;
            }
        }
        return reaped;
    }

    size_t Size() const {
        std::lock_guard<std::mutex> lock(mu_);
        return entries_.size();
    }

    bool Empty() const {
        std::lock_guard<std::mutex> lock(mu_);
        return entries_.empty();
    }

private:
    struct Entry {
        std::string value;
        Clock::time_point reserved_at;
    };

    mutable std::mutex mu_;
    std::unordered_map<std::string, Entry> entries_;
};

#endif
