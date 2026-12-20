#ifndef DLQ_KEY_LOADER_HPP
#define DLQ_KEY_LOADER_HPP

#include "worker/DlqCrypto.hpp"
#include "worker/DlqRecord.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

using DlqEnvLookup = std::function<std::optional<std::string>(std::string_view)>;

dlq_record::DlqBodyMode ParseDlqBodyMode(std::string_view value);

// Parses retention hours in [1, 2160] (1h to 90d) and returns seconds.
int64_t ParseDlqRetentionHours(std::string_view value);

std::shared_ptr<const DlqCrypto> LoadDlqCryptoFromEnv(
    dlq_record::DlqBodyMode mode,
    const DlqEnvLookup& env_lookup);

#endif
