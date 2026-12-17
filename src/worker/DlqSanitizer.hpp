#ifndef DLQ_SANITIZER_HPP
#define DLQ_SANITIZER_HPP

#include "gateway/NotificationPayload.hpp"
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <sstream>
#include <string>
#include <string_view>

class DlqSanitizer {
public:
    static std::string EscapeJson(std::string_view input) {
        std::string out;
        out.reserve(input.size() + 8);
        for (unsigned char c : input) {
            switch (c) {
                case '\"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char buf[7];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        return out;
    }

    static std::string MaskRecipient(std::string_view recipient) {
        if (recipient.empty()) {
            return "";
        }
        const size_t at_pos = recipient.find('@');
        if (at_pos != std::string_view::npos) {
            std::string masked;
            masked.push_back(recipient.front());
            masked += "***";
            masked.append(recipient.substr(at_pos));
            return masked;
        }
        if (recipient.size() > 4) {
            std::string masked = "***";
            masked.append(recipient.substr(recipient.size() - 4));
            return masked;
        }
        return "***";
    }

    static std::string SerializeSanitized(const NotificationPayload& payload,
                                        const std::string& error_category,
                                        const std::string& error_detail = "",
                                        int64_t timestamp_ms = 0) {
        if (timestamp_ms == 0) {
            timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
        }

        const std::string masked_recipient = MaskRecipient(payload.recipient);
        std::ostringstream json;
        json << "{"
             << "\"failed_message_id\": \"" << EscapeJson(payload.message_id) << "\", "
             << "\"tenant_id\": \"" << EscapeJson(payload.tenant_id) << "\", "
             << "\"idempotency_key\": \"" << EscapeJson(payload.idempotency_key) << "\", "
             << "\"channel\": \"" << EscapeJson(payload.channel) << "\", "
             << "\"template_id\": \"" << EscapeJson(payload.template_id) << "\", "
             << "\"recipient\": \"" << EscapeJson(masked_recipient) << "\", "
             << "\"body\": \"[REDACTED]\", "
             << "\"error_category\": \"" << EscapeJson(error_category) << "\", "
             << "\"error\": \"" << EscapeJson(error_detail) << "\", "
             << "\"attempt_count\": " << payload.retry_count << ", "
             << "\"retry_count\": " << payload.retry_count << ", "
             << "\"timestamp\": " << timestamp_ms
             << "}";
        return json.str();
    }
};

#endif
