#include "worker/DlqManager.hpp"
#include "worker/DlqSanitizer.hpp"
#include "gateway/Logger.hpp"
#include "gateway/MetricsEngine.hpp"
#include "queue/RabbitClient.hpp"

#include <algorithm>
#include <fstream>
#include <utility>

DlqManager::DlqManager(RabbitClient* rabbit_client,
                       std::string fallback_file_path,
                       std::string dlq_queue_name)
    : rabbit_client_(rabbit_client),
      fallback_file_path_(std::move(fallback_file_path)),
      dlq_queue_name_(std::move(dlq_queue_name)) {}

std::string DlqManager::ErrorCategoryToString(ErrorCategory category) {
    switch (category) {
        case ErrorCategory::NONE: return "NONE";
        case ErrorCategory::TRANSIENT_HTTP_5XX: return "TRANSIENT_HTTP_5XX";
        case ErrorCategory::RATE_LIMITED: return "RATE_LIMITED";
        case ErrorCategory::INVALID_PAYLOAD: return "INVALID_PAYLOAD";
        case ErrorCategory::PROVIDER_DOWN: return "PROVIDER_DOWN";
    }
    return "UNKNOWN";
}

bool DlqManager::RouteToDeadLetter(const NotificationPayload& payload,
                                   ErrorCategory category,
                                   const std::string& error_detail) {
    std::string category_str = ErrorCategoryToString(category);
    std::string sanitized_json = DlqSanitizer::SerializeSanitized(payload, category_str);

    MetricsEngine::Instance().IncrementDlqCount(payload.tenant_id, category_str);
    total_routed_.fetch_add(1, std::memory_order_relaxed);

    if (rabbit_client_ != nullptr && rabbit_client_->IsConnected()) {
        if (rabbit_client_->PublishMessage(dlq_queue_name_, payload)) {
            SafeLogger::Instance().LogLine(
                "[DLQ MANAGER] Routed message " + payload.message_id +
                " (" + category_str + ") to queue DLQ: " + error_detail);
            return true;
        }
    }

    // Fallback to local append-only storage when queue client is unavailable
    {
        std::lock_guard<std::mutex> lock(mutex_);
        local_fallback_.push_back(DlqRecord{
            payload,
            category,
            error_detail,
            sanitized_json
        });

        if (!fallback_file_path_.empty()) {
            std::ofstream out(fallback_file_path_, std::ios::app);
            if (out.is_open()) {
                out << sanitized_json << "\n";
            }
        }
    }

    SafeLogger::Instance().LogLine(
        "[DLQ MANAGER] Persisted message " + payload.message_id +
        " (" + category_str + ") to local DLQ fallback: " + error_detail);
    return false;
}

std::vector<DlqRecord> DlqManager::DrainDlq(size_t max_batch) {
    std::vector<DlqRecord> drained;
    if (max_batch == 0) {
        return drained;
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        size_t count = std::min(max_batch, local_fallback_.size());
        drained.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            drained.push_back(std::move(local_fallback_.front()));
            local_fallback_.pop_front();
        }
    }

    if (rabbit_client_ != nullptr && rabbit_client_->IsConnected()) {
        for (const auto& rec : drained) {
            rabbit_client_->PublishMessage(dlq_queue_name_, rec.payload);
        }
    }

    return drained;
}

size_t DlqManager::GetPendingFallbackCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return local_fallback_.size();
}

uint64_t DlqManager::GetTotalRoutedCount() const {
    return total_routed_.load(std::memory_order_relaxed);
}
