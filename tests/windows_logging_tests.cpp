#include "dc24h/logging/logger.hpp"
#include "dc24h/platform/windows.hpp"

#include <sddl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>

namespace {
namespace fs = std::filesystem;
namespace logging = dc24h::logging;
namespace windows = dc24h::windows;
constexpr std::uintmax_t rotation_size = 16 * 1024 * 1024;

void require(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}

class Directory {
public:
    Directory() : path(fs::temp_directory_path() / (L"dc24h-log-test-" + std::to_wstring(GetCurrentProcessId()))) {
        const auto acl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + windows::current_sid() + L")";
        PSECURITY_DESCRIPTOR raw{};
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &raw, nullptr),
            "Cannot construct private test ACL");
        const std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), raw, FALSE};
        require(CreateDirectoryW(path.c_str(), &attributes), "Cannot create private test directory");
    }

    ~Directory() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }

    fs::path path;
};

std::string read(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(bool(input), "Cannot open rotated or structured log");
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
} // namespace

int main() {
    try {
        const Directory directory;
        const auto text = directory.path / L"hub.log";
        const auto backup = directory.path / L"hub.log.1";
        const auto json = directory.path / L"hub.jsonl";
        {
            std::ofstream initial(text, std::ios::binary);
            initial.seekp(static_cast<std::streamoff>(rotation_size - 1));
            initial.put('\n');
            initial.close();
            require(bool(initial), "Cannot seed log at the rotation boundary");
        }
        logging::Options options;
        options.file_path = windows::utf8(text.native());
        options.connection_json_path = windows::utf8(json.native());
        {
            logging::Logger logger(options);
            logger.info("rotated Windows log");
            logger.event_json(logging::JsonCategory::hub, "windows_logging_fixture");
            logger.flush();
            const auto snapshots = logger.sink_snapshot();
            require(snapshots.text.written_total == 1 && snapshots.json.written_total == 1, "Log record was not written");
        }
        require(fs::file_size(backup) == rotation_size && read(text).find("rotated Windows log") != std::string::npos,
            "Text log did not rotate");
        require(read(json).find("\"event\":\"windows_logging_fixture\"") != std::string::npos, "Structured log record missing");
        options.protected_paths.push_back(windows::utf8((directory.path / L"HUB.LOG.1").native()));
        try {
            logging::Logger logger(options);
        } catch (const std::invalid_argument&) {
            require(fs::file_size(backup) == rotation_size, "Protected file was changed");
            return 0;
        }
        throw std::runtime_error("Logger accepted a protected backup as a destination");
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; }
    return 1;
}
