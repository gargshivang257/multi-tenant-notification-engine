#ifndef WORK_QUEUE_HPP
#define WORK_QUEUE_HPP

#include <algorithm>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <utility>

template <typename Task>
class alignas(64) BoundedWorkQueue {
public:
    explicit BoundedWorkQueue(size_t capacity = 1024)
        : capacity_(std::max<size_t>(1, capacity)) {}

    BoundedWorkQueue(const BoundedWorkQueue&) = delete;
    BoundedWorkQueue& operator=(const BoundedWorkQueue&) = delete;

    // Pushes a task onto the back of the deque if capacity permits.
    bool TryPush(Task task) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.size() >= capacity_) {
            return false;
        }
        queue_.push_back(std::move(task));
        return true;
    }

    // Moves the front task out under the lock and pops it.
    std::optional<Task> TryPop() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.empty()) {
            return std::nullopt;
        }
        Task task = std::move(queue_.front());
        queue_.pop_front();
        return task;
    }

    // Work-stealing: locks this victim queue's mutex, moves the back task out, and pops_back.
    std::optional<Task> TrySteal() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.empty()) {
            return std::nullopt;
        }
        Task task = std::move(queue_.back());
        queue_.pop_back();
        return task;
    }

    // Conditional work-stealing under a single mutex acquisition:
    // checks pred(oldest_front_task) and, if true, steals from the back (pop_back).
    template <typename Predicate>
    std::optional<Task> TryStealIf(Predicate&& pred) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.empty() || !pred(queue_.front())) {
            return std::nullopt;
        }
        Task task = std::move(queue_.back());
        queue_.pop_back();
        return task;
    }

    bool Empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.empty();
    }

    size_t Size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

    size_t Capacity() const noexcept {
        return capacity_;
    }

private:
    size_t capacity_;
    mutable std::mutex mutex_;
    std::deque<Task> queue_;
};

#endif
