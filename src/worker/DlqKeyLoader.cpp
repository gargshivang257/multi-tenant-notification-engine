#include "worker/DlqKeyLoader.hpp"

#include <openssl/crypto.h>

#include <cctype>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

constexpr size_t kMaxKeyFileBytes = 129;
constexpr size_t kMaxPreviousKeys = 8;
constexpr int64_t kMinRetentionHours = 1;
constexpr int64_t kMaxRetentionHours = 2160; // 90 days

void CleanseString(std::string& s) noexcept {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
    }
}

struct ScopedSensitiveString {
    std::string value;
    ~ScopedSensitiveString() {
        CleanseString(value);
    }
};

struct ScopedKeyEntryList {
    std::vector<DlqKeyEntry> entries;
    ~ScopedKeyEntryList() {
        for (auto& e : entries) {
            CleanseString(e.key_hex);
        }
    }
};

std::string ReadKeyFromFile(const std::string& path) {
    if (path.empty()) {
        throw std::invalid_argument("DLQ_ENCRYPTION_KEY_FILE must not be empty");
    }

    ScopedSensitiveString buf;
    std::error_code dir_ec;
    if (std::filesystem::is_directory(path, dir_ec)) {
        throw std::invalid_argument(
            "DLQ_ENCRYPTION_KEY_FILE must be a regular file, not a directory: " + path);
    }

#ifndef _WIN32
    int open_flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    int fd = ::open(path.c_str(), open_flags);
    if (fd < 0) {
        throw std::invalid_argument("Failed to open DLQ_ENCRYPTION_KEY_FILE: " + path);
    }

    struct ScopedFd {
        int fd;
        ~ScopedFd() {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    } fd_guard{fd};

    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        throw std::invalid_argument("Failed to stat DLQ_ENCRYPTION_KEY_FILE: " + path);
    }
    if (!S_ISREG(st.st_mode)) {
        throw std::invalid_argument("DLQ_ENCRYPTION_KEY_FILE must be a regular file: " + path);
    }
    if ((st.st_mode & 077) != 0) {
        throw std::invalid_argument(
            "DLQ_ENCRYPTION_KEY_FILE permissions are too open (group/other bits set): " + path);
    }

    buf.value.resize(kMaxKeyFileBytes + 1);
    size_t total = 0;
    while (total < buf.value.size()) {
        const ssize_t n = ::read(fd, buf.value.data() + total, buf.value.size() - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::invalid_argument("Failed to read DLQ_ENCRYPTION_KEY_FILE: " + path);
        }
        if (n == 0) {
            break;
        }
        total += static_cast<size_t>(n);
    }
    buf.value.resize(total);
#else
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        throw std::invalid_argument("Failed to open DLQ_ENCRYPTION_KEY_FILE: " + path);
    }
    buf.value.resize(kMaxKeyFileBytes + 1);
    in.read(buf.value.data(), static_cast<std::streamsize>(buf.value.size()));
    if (in.bad()) {
        throw std::invalid_argument("Failed to read DLQ_ENCRYPTION_KEY_FILE: " + path);
    }
    buf.value.resize(static_cast<size_t>(in.gcount()));
#endif

    if (buf.value.size() > kMaxKeyFileBytes) {
        throw std::invalid_argument(
            "DLQ_ENCRYPTION_KEY_FILE exceeds maximum allowed 129 bytes: " + path);
    }

    if (!buf.value.empty() && buf.value.back() == '\n') {
        buf.value.pop_back();
        if (!buf.value.empty() && buf.value.back() == '\r') {
            buf.value.pop_back();
        }
    }

    if (buf.value.empty()) {
        throw std::invalid_argument("DLQ_ENCRYPTION_KEY_FILE is empty: " + path);
    }

    for (unsigned char c : buf.value) {
        if (std::isspace(c)) {
            throw std::invalid_argument(
                "DLQ_ENCRYPTION_KEY_FILE contains invalid whitespace: " + path);
        }
    }

    std::string out = std::move(buf.value);
    return out;
}

std::vector<DlqKeyEntry> ParsePreviousKeys(std::string_view raw) {
    if (raw.empty()) {
        return {};
    }

    ScopedKeyEntryList parsed;
    size_t start = 0;
    while (true) {
        const size_t comma = raw.find(',', start);
        const std::string_view segment =
            (comma == std::string_view::npos) ? raw.substr(start) : raw.substr(start, comma - start);

        if (segment.empty()) {
            throw std::invalid_argument(
                "DLQ_ENCRYPTION_PREVIOUS_KEYS contains an empty segment");
        }
        if (parsed.entries.size() >= kMaxPreviousKeys) {
            throw std::invalid_argument(
                "DLQ_ENCRYPTION_PREVIOUS_KEYS exceeds maximum of 8 entries");
        }

        const size_t colon = segment.find(':');
        if (colon == std::string_view::npos || segment.find(':', colon + 1) != std::string_view::npos) {
            throw std::invalid_argument(
                "DLQ_ENCRYPTION_PREVIOUS_KEYS entries must be formatted as kid:hex");
        }

        DlqKeyEntry entry;
        entry.kid = std::string(segment.substr(0, colon));
        entry.key_hex = std::string(segment.substr(colon + 1));
        parsed.entries.push_back(std::move(entry));

        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }

    return std::move(parsed.entries);
}

} // namespace

dlq_record::DlqBodyMode ParseDlqBodyMode(std::string_view value) {
    if (value == "encrypted") {
        return dlq_record::DlqBodyMode::ENCRYPTED;
    }
    if (value == "redacted") {
        return dlq_record::DlqBodyMode::REDACTED;
    }
    throw std::invalid_argument(
        "Invalid DLQ body mode (expected lowercase 'encrypted' or 'redacted')");
}

int64_t ParseDlqRetentionHours(std::string_view value) {
    if (value.empty()) {
        throw std::invalid_argument("DLQ retention hours must not be empty");
    }
    for (unsigned char c : value) {
        if (c < '0' || c > '9') {
            throw std::invalid_argument(
                "DLQ retention hours must be an integer in [1, 2160]");
        }
    }

    int64_t hours = 0;
    const auto [ptr, ec] =
        std::from_chars(value.data(), value.data() + value.size(), hours);
    if (ec != std::errc{} || ptr != value.data() + value.size() ||
        hours < kMinRetentionHours || hours > kMaxRetentionHours) {
        throw std::invalid_argument(
            "DLQ retention hours must be an integer in [1, 2160]");
    }
    return hours * 3600;
}

std::shared_ptr<const DlqCrypto> LoadDlqCryptoFromEnv(
    dlq_record::DlqBodyMode mode,
    const DlqEnvLookup& env_lookup) {
    auto lookup = [&env_lookup](std::string_view name) -> std::optional<std::string> {
        if (!env_lookup) {
            return std::nullopt;
        }
        std::optional<std::string> val = env_lookup(name);
        if (val.has_value() && val->empty()) {
            CleanseString(*val);
            return std::nullopt;
        }
        return val;
    };

    struct OptionalCleaner {
        std::optional<std::string>& opt;
        ~OptionalCleaner() {
            if (opt.has_value()) {
                CleanseString(*opt);
            }
        }
    };

    std::optional<std::string> key_env = lookup("DLQ_ENCRYPTION_KEY");
    OptionalCleaner key_cleaner{key_env};

    std::optional<std::string> file_env = lookup("DLQ_ENCRYPTION_KEY_FILE");
    OptionalCleaner file_cleaner{file_env};

    std::optional<std::string> kid_env = lookup("DLQ_ENCRYPTION_KEY_ID");
    OptionalCleaner kid_cleaner{kid_env};

    std::optional<std::string> prev_env = lookup("DLQ_ENCRYPTION_PREVIOUS_KEYS");
    OptionalCleaner prev_cleaner{prev_env};

    const bool has_key = key_env.has_value();
    const bool has_file = file_env.has_value();

    if (has_key && has_file) {
        throw std::invalid_argument(
            "Cannot set both DLQ_ENCRYPTION_KEY and DLQ_ENCRYPTION_KEY_FILE");
    }

    if (!has_key && !has_file) {
        if (prev_env.has_value() && !prev_env->empty()) {
            throw std::invalid_argument(
                "DLQ_ENCRYPTION_PREVIOUS_KEYS requires DLQ_ENCRYPTION_KEY or DLQ_ENCRYPTION_KEY_FILE");
        }
        if (mode == dlq_record::DlqBodyMode::ENCRYPTED) {
            throw std::invalid_argument(
                "DLQ encrypted mode requires DLQ_ENCRYPTION_KEY or DLQ_ENCRYPTION_KEY_FILE");
        }
        return nullptr;
    }

    ScopedSensitiveString primary_hex;
    if (has_key) {
        if (key_env->empty()) {
            throw std::invalid_argument("DLQ_ENCRYPTION_KEY must not be empty");
        }
        primary_hex.value = std::move(*key_env);
    } else {
        primary_hex.value = ReadKeyFromFile(*file_env);
    }

    if (!kid_env.has_value() || kid_env->empty()) {
        throw std::invalid_argument(
            "DLQ_ENCRYPTION_KEY_ID must be set when a DLQ encryption key is configured");
    }

    DlqKeyEntry primary_entry;
    primary_entry.kid = std::move(*kid_env);
    primary_entry.key_hex = std::move(primary_hex.value);

    struct PrimaryEntryCleaner {
        DlqKeyEntry& entry;
        ~PrimaryEntryCleaner() {
            CleanseString(entry.key_hex);
        }
    } primary_entry_cleaner{primary_entry};

    ScopedKeyEntryList prev_entries;
    if (prev_env.has_value()) {
        prev_entries.entries = ParsePreviousKeys(*prev_env);
    }

    return std::make_shared<const DlqCrypto>(
        std::move(primary_entry),
        std::move(prev_entries.entries));
}
