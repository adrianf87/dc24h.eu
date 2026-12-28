#include "support.hpp"

#include "dc24h/text/public_text.hpp"

#include <openssl/sha.h>
#include <utf8proc.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <regex>
#include <stdexcept>
#include <sys/stat.h>
#include <span>

namespace dc24h::installer {
namespace {
namespace fs = std::filesystem;
constexpr auto home_base = "/var/lib/dc24h.eu";
constexpr auto hub_name = "dc24h.eu";
constexpr auto legacy_hub_state = "/var/lib/dc24h-stage3";
constexpr auto legacy_web_auth = "/var/lib/dc24h-stage4-auth";
constexpr auto legacy_web_mail = "/var/lib/dc24h-stage4";

bool within(const fs::path& path, const fs::path& parent) {
    return std::ranges::mismatch(path, parent).in2 == parent.end();
}
} // namespace

std::string default_hub_name(std::string_view value) {
    return text::valid_hub_name(value) ? std::string(value) : hub_name;
}

std::string default_hub_home(std::string_view name) {
    // Polish L with stroke has no Unicode compatibility decomposition.
    std::string input(name);
    for (const auto& [letter, ascii] : {std::pair{"Ł", "L"}, std::pair{"ł", "l"}}) {
        for (auto position = input.find(letter); position != input.npos; position = input.find(letter, position + 1)) {
            input.replace(position, std::string_view(letter).size(), ascii);
        }
    }
    utf8proc_uint8_t* result = nullptr;
    const auto size = utf8proc_map(reinterpret_cast<const utf8proc_uint8_t*>(input.data()),
        static_cast<utf8proc_ssize_t>(input.size()), &result,
        static_cast<utf8proc_option_t>(UTF8PROC_STABLE | UTF8PROC_COMPAT | UTF8PROC_DECOMPOSE));
    const std::unique_ptr<utf8proc_uint8_t, decltype(&std::free)> decomposed(result, std::free);
    if (size < 0) {
        throw std::invalid_argument("Invalid UTF-8 hub name");
    }

    std::string directory;
    bool separator = false;
    for (utf8proc_ssize_t index = 0; index < size; ++index) {
        auto ch = result[index];
        if (ch >= 128) {
            continue;
        }
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<unsigned char>(ch - 'A' + 'a');
        }
        if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-') {
            if (separator) {
                directory += '-';
                separator = false;
            }
            directory += static_cast<char>(ch);
        } else {
            separator = true;
        }
    }
    const auto first = directory.find_first_not_of("._-");
    if (first == directory.npos) {
        std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
        if (!::SHA256(reinterpret_cast<const unsigned char*>(name.data()), name.size(), digest.data())) {
            throw std::runtime_error("Cannot hash hub name");
        }
        directory = "hub-";
        for (const auto byte : std::span(digest).first<6>()) {
            constexpr std::string_view hex = "0123456789abcdef";
            directory += hex[byte >> 4U];
            directory += hex[byte & 0x0fU];
        }
    } else {
        directory = directory.substr(first, directory.find_last_not_of("._-") - first + 1);
    }
    return (fs::path(home_base) / directory).string();
}

bool valid_hub_home(std::string_view value) {
    static const std::regex syntax(R"((/[A-Za-z0-9._-]{1,255}){2,})");
    if (value.size() > 448 || !std::regex_match(value.begin(), value.end(), syntax)) {
        return false;
    }
    const fs::path path(value);
    if (std::ranges::any_of(path, [](const auto& part) { return part == "." || part == ".."; })) {
        return false;
    }
    constexpr std::array reserved{legacy_hub_state, legacy_web_auth, legacy_web_mail,
        "/opt/dc24h", "/opt/dc24h-stage3", "/var/backups", "/var/tmp",
        "/etc", "/usr", "/dev", "/proc", "/sys", "/run", "/root", "/tmp"};
    return std::ranges::none_of(reserved, [&](const fs::path& item) { return within(path, item) || within(item, path); });
}

nlohmann::json install_paths(const std::optional<std::string>& value) {
    if (value && !valid_hub_home(*value)) {
        throw std::invalid_argument("Invalid HUB_HOME: use an absolute path for a dedicated hub directory");
    }
    const fs::path home = value.value_or("");
    const fs::path hub = value ? home / "hub" : fs::path("/etc/dc24h-stage3");
    const fs::path web = home / "webadmin";
    const fs::path state = value ? hub / "state" : fs::path(legacy_hub_state);
    using Json = nlohmann::json;
    return {
        {"home", value ? Json(*value) : Json(nullptr)},
        {"hub", hub.string()},
        {"hub_state", state.string()},
        {"web_config", value ? (web / "private").string() : "/etc/dc24h"},
        {"web_auth", value ? (web / "auth").string() : legacy_web_auth},
        {"web_mail", value ? (web / "mail").string() : legacy_web_mail},
        {"managed_trees", value ? Json::array({hub.string(), web.string()}) : Json::array()},
        {"hub_name_file", (state / "hub-name.txt").string()},
        {"hub_profile_file", (state / "hub-profile.ini").string()},
        {"hub_language", (hub / "language").string()},
        {"ssl", value ? Json((home / "ssl").string()) : Json(nullptr)}
    };
}

void check_home(const fs::path& home, bool create) {
    if (!valid_hub_home(home.native())) {
        throw std::invalid_argument("Invalid HUB_HOME: use an absolute path for a dedicated hub directory");
    }
    fs::path current;
    for (const auto& component : home) {
        current /= component;
        struct stat info{};
        if (::lstat(current.c_str(), &info) != 0 && errno == ENOENT) {
            if (!create) {
                return;
            }
            if (::mkdir(current.c_str(), 0755) == 0 && ::chmod(current.c_str(), 0755) != 0) {
                throw std::runtime_error("Cannot set hub home directory permissions");
            }
        }
        if (::lstat(current.c_str(), &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != 0 ||
            (info.st_mode & 0022) != 0 || (info.st_mode & 0001) == 0) {
            throw std::invalid_argument("Hub home requires root-owned, searchable directories: " + current.string());
        }
    }
}

nlohmann::json release_features(const fs::path& source) {
    std::ifstream bootstrap(source / "config/stage4-webadmin-bootstrap.env.example");
    bool adc_password = false;
    for (std::string line; std::getline(bootstrap, line);) {
        if (line.starts_with("HUB_OWNER_ADC_PASSWORD=")) {
            adc_password = true;
            break;
        }
    }
    // Older checkouts with catalogs keep the language loader in configuration.cpp.
    const bool language = fs::is_regular_file(source / "src/configuration/hub_profile.cpp") ||
        std::ranges::any_of(hub_language_codes, [&](const auto* code) {
            return fs::exists(fs::symlink_status(source / "languages" / code / "messages.tsv"));
        });
    return {
        {"owner_adc_password", adc_password},
        {"name", fs::is_regular_file(source / "include/dc24h/configuration/hub_name.hpp")},
        {"profile", fs::is_regular_file(source / "include/dc24h/configuration/hub_profile.hpp")},
        {"language", language},
        {"home", fs::is_regular_file(source / "src/operations/installer/home.cpp") ||
                 fs::is_regular_file(source / "scripts/dc24h_home.py")},
        {"certificates", fs::is_regular_file(source / "src/operations/installer/certificates.cpp") ||
                         fs::is_regular_file(source / "scripts/dc24h_certificates.py")}
    };
}

} // namespace dc24h::installer
