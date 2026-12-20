#include <gtest/gtest.h>
#include "worker/DlqCrypto.hpp"
#include "worker/DlqKeyLoader.hpp"
#include "worker/DlqManager.hpp"
#include "worker/DlqRecord.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#ifdef _WIN32
#include <process.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

constexpr std::string_view kKeyA =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
constexpr std::string_view kKeyB =
    "f0e1d2c3b4a5968778695a4b3c2d1e0f00112233445566778899aabbccddeeff";

using EnvMap = std::map<std::string, std::string, std::less<>>;

DlqEnvLookup MakeLookup(const EnvMap& env) {
    return [&env](std::string_view key) -> std::optional<std::string> {
        auto it = env.find(key);
        if (it == env.end()) {
            return std::nullopt;
        }
        return it->second;
    };
}

void ExpectNoSecretLeak(const std::exception& ex, std::string_view secret) {
    const std::string_view msg(ex.what());
    if (!secret.empty()) {
        EXPECT_EQ(msg.find(secret), std::string_view::npos) << "msg=" << msg;
        if (secret.size() >= 8) {
            EXPECT_EQ(msg.find(secret.substr(0, 8)), std::string_view::npos)
                << "msg=" << msg;
        }
    }
}

class TempKeyFile {
public:
    explicit TempKeyFile(std::string_view tag, std::string_view contents) {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
#ifdef _WIN32
        const int pid = _getpid();
#else
        const int pid = static_cast<int>(::getpid());
#endif
        path_ = std::filesystem::temp_directory_path() /
                ("dlq_key_test_" + std::string(tag) + "_" +
                 std::to_string(pid) + "_" + std::to_string(now) + ".key");
        {
            std::ofstream out(path_, std::ios::binary | std::ios::trunc);
            out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        }
#ifndef _WIN32
        ::chmod(path_.c_str(), 0600);
#endif
    }

    ~TempKeyFile() {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    std::string Path() const { return path_.string(); }

#ifndef _WIN32
    void SetMode(mode_t mode) const {
        ::chmod(path_.c_str(), mode);
    }
#endif

private:
    std::filesystem::path path_;
};

} // namespace

TEST(DlqConfigTest, ValidationMatrixAndNoKeyBytesInErrors) {
    // ENCRYPTED with no key -> throws naming DLQ_ENCRYPTION_KEY / FILE
    try {
        LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup({}));
        FAIL() << "Expected std::invalid_argument";
    } catch (const std::invalid_argument& ex) {
        EXPECT_NE(std::string_view(ex.what()).find("DLQ_ENCRYPTION_KEY"), std::string_view::npos);
    }

    // REDACTED with no key -> allowed, returns nullptr
    EXPECT_EQ(
        LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::REDACTED, MakeLookup({})),
        nullptr);

    // REDACTED with valid key -> allowed, returns non-null DlqCrypto
    {
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k1"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyA)}
        };
        auto crypto = LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::REDACTED, MakeLookup(env));
        ASSERT_NE(crypto, nullptr);
        EXPECT_EQ(crypto->PrimaryKid(), "k1");
    }

    // Bad hex, wrong length, all-zero key, bad kid -> throw without leaking key bytes
    const std::string bad_hex = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    const std::string short_key = "1234567890abcdef";
    const std::string zero_key(64, '0');
    for (const auto& [kid, key] : std::vector<std::pair<std::string, std::string>>{
             {"k1", bad_hex},
             {"k1", short_key},
             {"k1", zero_key},
             {"bad kid", std::string(kKeyA)},
             {"", std::string(kKeyA)}}) {
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", kid},
            {"DLQ_ENCRYPTION_KEY", key}
        };
        for (auto mode : {dlq_record::DlqBodyMode::ENCRYPTED, dlq_record::DlqBodyMode::REDACTED}) {
            try {
                LoadDlqCryptoFromEnv(mode, MakeLookup(env));
                FAIL() << "Expected throw for kid=" << kid;
            } catch (const std::invalid_argument& ex) {
                ExpectNoSecretLeak(ex, key);
            }
        }
    }

    // Both DLQ_ENCRYPTION_KEY and DLQ_ENCRYPTION_KEY_FILE set -> throws
    {
        TempKeyFile kf("both", kKeyA);
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k1"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyA)},
            {"DLQ_ENCRYPTION_KEY_FILE", kf.Path()}
        };
        try {
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
            FAIL() << "Expected throw when both key and key_file are set";
        } catch (const std::invalid_argument& ex) {
            ExpectNoSecretLeak(ex, kKeyA);
        }
    }
}

TEST(DlqConfigTest, RetentionParsingTable) {
    EXPECT_EQ(ParseDlqRetentionHours("1"), 3600);
    EXPECT_EQ(ParseDlqRetentionHours("24"), 86400);
    EXPECT_EQ(ParseDlqRetentionHours("2160"), 2160LL * 3600LL);

    for (std::string_view bad : {
             "", "0", "-1", "+24", "abc", "24h", "1.5",
             " 24", "24 ", "2161", "99999999999999999999"}) {
        EXPECT_THROW(ParseDlqRetentionHours(bad), std::invalid_argument) << "bad=" << bad;
    }
}

TEST(DlqConfigTest, ModeParsingStrictLowercase) {
    EXPECT_EQ(ParseDlqBodyMode("encrypted"), dlq_record::DlqBodyMode::ENCRYPTED);
    EXPECT_EQ(ParseDlqBodyMode("redacted"), dlq_record::DlqBodyMode::REDACTED);

    for (std::string_view bad :
         {"ENCRYPTED", "Redacted", " encrypted", "redacted ", "", "plain"}) {
        EXPECT_THROW(ParseDlqBodyMode(bad), std::invalid_argument) << "bad=" << bad;
    }
}

TEST(DlqConfigTest, KeyFileLoadingAndValidation) {
    // Trailing \n and \r\n succeed
    for (const auto& [tag, suffix] : std::vector<std::pair<std::string, std::string>>{
             {"lf", "\n"}, {"crlf", "\r\n"}, {"raw", ""}}) {
        TempKeyFile kf(tag, std::string(kKeyA) + suffix);
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-file"},
            {"DLQ_ENCRYPTION_KEY_FILE", kf.Path()}
        };
        auto crypto = LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
        ASSERT_NE(crypto, nullptr);
        EXPECT_EQ(crypto->PrimaryKid(), "k-file");
    }

    // Internal space rejected without leaking key
    {
        std::string with_space =
            std::string(kKeyA.substr(0, 32)) + " " + std::string(kKeyA.substr(32));
        TempKeyFile kf("space", with_space);
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-file"},
            {"DLQ_ENCRYPTION_KEY_FILE", kf.Path()}
        };
        try {
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
            FAIL() << "Expected throw for internal whitespace";
        } catch (const std::invalid_argument& ex) {
            ExpectNoSecretLeak(ex, kKeyA);
        }
    }

    // Empty file rejected
    {
        TempKeyFile kf("empty", "");
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-file"},
            {"DLQ_ENCRYPTION_KEY_FILE", kf.Path()}
        };
        EXPECT_THROW(
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env)),
            std::invalid_argument);
    }

    // > 129 bytes rejected
    {
        std::string oversized = std::string(kKeyA) + std::string(66, 'a');
        ASSERT_EQ(oversized.size(), 130u);
        TempKeyFile kf("oversize", oversized);
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-file"},
            {"DLQ_ENCRYPTION_KEY_FILE", kf.Path()}
        };
        try {
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
            FAIL() << "Expected throw for >129 byte key file";
        } catch (const std::invalid_argument& ex) {
            ExpectNoSecretLeak(ex, kKeyA);
        }
    }

    // Missing file rejected
    {
        const std::string missing_path =
            (std::filesystem::temp_directory_path() / "dlq_missing_key_file_nonexistent.key")
                .string();
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-file"},
            {"DLQ_ENCRYPTION_KEY_FILE", missing_path}
        };
        EXPECT_THROW(
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env)),
            std::invalid_argument);
    }

#ifndef _WIN32
    // POSIX mode 0644 rejected vs 0600 accepted
    {
        TempKeyFile kf("perms", kKeyA);
        kf.SetMode(0644);
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-file"},
            {"DLQ_ENCRYPTION_KEY_FILE", kf.Path()}
        };
        try {
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
            FAIL() << "Expected throw for 0644 key file";
        } catch (const std::invalid_argument& ex) {
            ExpectNoSecretLeak(ex, kKeyA);
        }
        kf.SetMode(0600);
        auto ok_crypto = LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
        EXPECT_NE(ok_crypto, nullptr);
    }
#endif
}

TEST(DlqConfigTest, PreviousKeysValidation) {
    // Valid previous key loads and decrypts old envelopes
    {
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-cur"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyB)},
            {"DLQ_ENCRYPTION_PREVIOUS_KEYS", "k-old:" + std::string(kKeyA)}
        };
        auto crypto = LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
        ASSERT_NE(crypto, nullptr);
        DlqCrypto old_only(DlqKeyEntry{"k-old", std::string(kKeyA)});
        const auto env_old = old_only.Encrypt("secret", "aad");
        const auto dec = crypto->Decrypt(env_old, "aad");
        EXPECT_EQ(dec.status, DlqDecryptStatus::OK);
        EXPECT_EQ(dec.plaintext, "secret");
    }

    // Duplicate kid (duplicate of primary and duplicate among previous keys)
    for (const std::string& prev_val : {
             "k-cur:" + std::string(kKeyA),
             "k-p1:" + std::string(kKeyA) + ",k-p1:" + std::string(kKeyA)}) {
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-cur"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyB)},
            {"DLQ_ENCRYPTION_PREVIOUS_KEYS", prev_val}
        };
        try {
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
            FAIL() << "Expected throw for duplicate kid";
        } catch (const std::invalid_argument& ex) {
            ExpectNoSecretLeak(ex, kKeyA);
            ExpectNoSecretLeak(ex, kKeyB);
        }
    }

    // Empty segments (middle, space-only, trailing comma, leading comma)
    for (const std::string& prev_val : {
             "k1:" + std::string(kKeyA) + ",,k2:" + std::string(kKeyA),
             "k1:" + std::string(kKeyA) + ", ,k2:" + std::string(kKeyA),
             "k1:" + std::string(kKeyA) + ",",
             "," + std::string("k1:") + std::string(kKeyA)}) {
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-cur"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyB)},
            {"DLQ_ENCRYPTION_PREVIOUS_KEYS", prev_val}
        };
        EXPECT_THROW(
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env)),
            std::invalid_argument);
    }

    // 8 entries OK, 9 entries rejected
    {
        std::string eight_entries;
        for (int i = 0; i < 8; ++i) {
            if (i > 0) eight_entries += ",";
            eight_entries += "prev-" + std::to_string(i) + ":" + std::string(kKeyA);
        }
        EnvMap ok_env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-cur"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyB)},
            {"DLQ_ENCRYPTION_PREVIOUS_KEYS", eight_entries}
        };
        EXPECT_NE(
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(ok_env)),
            nullptr);

        std::string nine_entries = eight_entries + ",prev-8:" + std::string(kKeyA);
        EnvMap bad_env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-cur"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyB)},
            {"DLQ_ENCRYPTION_PREVIOUS_KEYS", nine_entries}
        };
        EXPECT_THROW(
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(bad_env)),
            std::invalid_argument);
    }

    // Bad entry in the middle rejected without leaking key bytes
    {
        const std::string bad_mid =
            "k1:" + std::string(kKeyA) + ",k2:nothex,k3:" + std::string(kKeyA);
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-cur"},
            {"DLQ_ENCRYPTION_KEY", std::string(kKeyB)},
            {"DLQ_ENCRYPTION_PREVIOUS_KEYS", bad_mid}
        };
        try {
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
            FAIL() << "Expected throw for bad previous key in middle";
        } catch (const std::invalid_argument& ex) {
            ExpectNoSecretLeak(ex, kKeyA);
            ExpectNoSecretLeak(ex, kKeyB);
        }
    }
}

TEST(DlqConfigTest, DlqManagerConfigDefaultsAndValidation) {
    DlqConfig defaults;
    EXPECT_EQ(defaults.body_mode, dlq_record::DlqBodyMode::REDACTED);
    EXPECT_EQ(defaults.retention_seconds, 86400);
    EXPECT_EQ(defaults.crypto, nullptr);
    ASSERT_TRUE(static_cast<bool>(defaults.now_s));
    EXPECT_GT(defaults.now_s(), 0);

    // Default DlqManager construction succeeds
    EXPECT_NO_THROW((DlqManager{DlqConfig{}}));

    // ENCRYPTED with nullptr crypto throws
    DlqConfig encrypted_no_crypto;
    encrypted_no_crypto.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
    EXPECT_THROW((DlqManager{encrypted_no_crypto}), std::invalid_argument);

    // Retention outside [3600, 90*86400] throws
    DlqConfig low_ret;
    low_ret.retention_seconds = 3599;
    EXPECT_THROW((DlqManager{low_ret}), std::invalid_argument);

    DlqConfig high_ret;
    high_ret.retention_seconds = 90LL * 86400LL + 1;
    EXPECT_THROW((DlqManager{high_ret}), std::invalid_argument);

    // ENCRYPTED with valid crypto succeeds
    DlqConfig encrypted_valid;
    encrypted_valid.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
    encrypted_valid.crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k1", std::string(kKeyA)});
    EXPECT_NO_THROW((DlqManager{encrypted_valid}));
}

TEST(DlqConfigTest, StartupReportWarnsWhenKeyConfiguredWithRedactedMode) {
    auto key_crypto = std::make_shared<const DlqCrypto>(
        DlqKeyEntry{"k1", std::string(kKeyA)});

    // REDACTED with no key -> key_loaded=false, no warning
    {
        DlqConfig cfg;
        const DlqConfigStartupReport report = BuildDlqConfigStartupReport(cfg);
        EXPECT_NE(report.status_line.find("mode=redacted"), std::string::npos);
        EXPECT_NE(report.status_line.find("key_loaded=false"), std::string::npos);
        EXPECT_NE(report.status_line.find("kid=none"), std::string::npos);
        EXPECT_FALSE(report.warning_line.has_value());
    }

    // REDACTED with key loaded -> key_loaded=true + explicit warning
    {
        DlqConfig cfg;
        cfg.body_mode = dlq_record::DlqBodyMode::REDACTED;
        cfg.crypto = key_crypto;
        const DlqConfigStartupReport report = BuildDlqConfigStartupReport(cfg);
        EXPECT_NE(report.status_line.find("mode=redacted"), std::string::npos);
        EXPECT_NE(report.status_line.find("key_loaded=true"), std::string::npos);
        EXPECT_NE(report.status_line.find("kid=k1"), std::string::npos);
        ASSERT_TRUE(report.warning_line.has_value());
        EXPECT_NE(
            report.warning_line->find("key configured but mode=redacted: new records will NOT be encrypted"),
            std::string::npos);
    }

    // ENCRYPTED with key loaded -> key_loaded=true, no warning
    {
        DlqConfig cfg;
        cfg.body_mode = dlq_record::DlqBodyMode::ENCRYPTED;
        cfg.crypto = key_crypto;
        const DlqConfigStartupReport report = BuildDlqConfigStartupReport(cfg);
        EXPECT_NE(report.status_line.find("mode=encrypted"), std::string::npos);
        EXPECT_NE(report.status_line.find("key_loaded=true"), std::string::npos);
        EXPECT_NE(report.status_line.find("kid=k1"), std::string::npos);
        EXPECT_FALSE(report.warning_line.has_value());
    }
}

TEST(DlqConfigTest, EmptyStringEnvVarsTreatedAsUnset) {
    EnvMap empty_env{
        {"DLQ_ENCRYPTION_KEY", ""},
        {"DLQ_ENCRYPTION_KEY_ID", ""},
        {"DLQ_ENCRYPTION_KEY_FILE", ""},
        {"DLQ_ENCRYPTION_PREVIOUS_KEYS", ""}
    };

    EXPECT_EQ(
        LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::REDACTED, MakeLookup(empty_env)),
        nullptr);

    try {
        LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(empty_env));
        FAIL() << "Expected throw in ENCRYPTED mode with empty env vars";
    } catch (const std::invalid_argument& ex) {
        EXPECT_NE(std::string_view(ex.what()).find("DLQ_ENCRYPTION_KEY"), std::string_view::npos);
    }
}

TEST(DlqConfigTest, PreviousKeysWithoutPrimaryKeyThrows) {
    EnvMap env{
        {"DLQ_ENCRYPTION_PREVIOUS_KEYS", "k-old:" + std::string(kKeyA)}
    };
    for (auto mode : {dlq_record::DlqBodyMode::REDACTED, dlq_record::DlqBodyMode::ENCRYPTED}) {
        try {
            LoadDlqCryptoFromEnv(mode, MakeLookup(env));
            FAIL() << "Expected throw when previous keys are set without primary key";
        } catch (const std::invalid_argument& ex) {
            ExpectNoSecretLeak(ex, kKeyA);
            EXPECT_NE(
                std::string_view(ex.what()).find("DLQ_ENCRYPTION_PREVIOUS_KEYS"),
                std::string_view::npos);
        }
    }
}

TEST(DlqConfigTest, KeyFileDirectoryAndSymlinkBehavior) {
    // Directory path as DLQ_ENCRYPTION_KEY_FILE -> throws
    {
        const std::string dir_path = std::filesystem::temp_directory_path().string();
        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-dir"},
            {"DLQ_ENCRYPTION_KEY_FILE", dir_path}
        };
        EXPECT_THROW(
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env)),
            std::invalid_argument);
    }

#ifndef _WIN32
    // Symlink to 0600 key file -> succeeds; symlink to 0644 key file -> throws
    {
        TempKeyFile target("sym_target", kKeyA);
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const std::filesystem::path link_path =
            std::filesystem::temp_directory_path() /
            ("dlq_key_symlink_" + std::to_string(static_cast<int>(::getpid())) + "_" +
             std::to_string(now) + ".key");
        std::error_code ec;
        std::filesystem::remove(link_path, ec);
        std::filesystem::create_symlink(target.Path(), link_path, ec);
        ASSERT_FALSE(ec) << ec.message();

        EnvMap env{
            {"DLQ_ENCRYPTION_KEY_ID", "k-sym"},
            {"DLQ_ENCRYPTION_KEY_FILE", link_path.string()}
        };
        auto crypto = LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env));
        EXPECT_NE(crypto, nullptr);

        target.SetMode(0644);
        EXPECT_THROW(
            LoadDlqCryptoFromEnv(dlq_record::DlqBodyMode::ENCRYPTED, MakeLookup(env)),
            std::invalid_argument);

        std::filesystem::remove(link_path, ec);
    }
#endif
}
