#include "beta_test_support.hpp"
#include "debian_guest_fixture.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <csignal>
#include <sstream>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <poll.h>
#include <unistd.h>

namespace beta_test {
namespace {

std::string hex(const unsigned char* bytes, unsigned int size) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2);
    for (unsigned int i = 0; i < size; ++i) {
        result += digits[bytes[i] >> 4];
        result += digits[bytes[i] & 15];
    }
    return result;
}

} // namespace

std::string trim(std::string_view value) {
    auto first = value.find_first_not_of(" \t\r\n");
    if (first == value.npos) {
        return {};
    }
    return std::string(value.substr(first, value.find_last_not_of(" \t\r\n") + 1 - first));
}

std::string environment(const char* name) {
    const auto* value = std::getenv(name);
    return value ? value : "";
}

std::string tool(std::string_view name) {
    if (name.starts_with('/')) {
        return ::access(std::string(name).c_str(), X_OK) == 0 ? std::string(name) : "";
    }
    const auto path = environment("PATH");
    std::istringstream entries(path);
    for (std::string directory; std::getline(entries, directory, ':');) {
        if (directory.empty() || !fs::path(directory).is_absolute()) {
            continue;
        }
        const auto candidate = fs::path(directory) / name;
        if (fs::is_regular_file(candidate) && ::access(candidate.c_str(), X_OK) == 0) {
            return candidate.string();
        }
    }
    return {};
}

CommandResult command(std::vector<std::string> args, std::chrono::seconds timeout, const fs::path& cwd,
                      const fs::path& input, const fs::path& output) {
    const auto executable = tool(args.at(0));
    require(!executable.empty(), "Fixture command unavailable: " + fs::path(args[0]).filename().string());
    args[0] = executable;
    const auto description = "Isolated fixture command " + fs::path(executable).filename().string();
    if (!cwd.empty()) {
        // env changes directory only in the child, avoiding process-wide chdir.
        args.insert(args.begin(), {"/usr/bin/env", "-C", cwd.string()});
    }
    const TestDirectory capture("dc24h-command");
    const auto capture_path = capture.path / "output";
    const Fd in(::open(input.empty() ? "/dev/null" : input.c_str(), O_RDONLY | O_CLOEXEC));
    const Fd err(::open("/dev/null", O_WRONLY | O_CLOEXEC));
    const auto destination = output.empty() ? capture_path : output;
    const Fd out(::open(destination.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    Child child(std::move(args), in.get(), out.get(), err.get(), {}, true);
    int status = 0;
    try {
        status = child.wait(timeout, description);
    } catch (...) {
        ::kill(-child.pid(), SIGKILL);
        throw;
    }
    return {status, output.empty() ? read_file(capture_path) : std::string{}};
}

std::string checked(std::vector<std::string> args, std::chrono::seconds timeout,
                    const fs::path& cwd, const fs::path& input, const fs::path& output) {
    const auto name = fs::path(args.at(0)).filename().string();
    auto result = command(std::move(args), timeout, cwd, input, output);
    require(result.status == 0, "Isolated " + name + " failed with exit status " + std::to_string(result.status));
    return std::move(result.output);
}

void save(const fs::path& path, const Json& value) {
    const auto content = value.dump(2) + "\n";
    const Fd file(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    require(file.get() >= 0, "Cannot create aggregate report");
    write_all(file.get(), content);
}

bool hex_string(std::string_view value, std::size_t length) {
    return value.size() == length && value.find_first_not_of("0123456789abcdef") == value.npos;
}

std::string sha256(std::string_view bytes) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    require(EVP_Digest(bytes.data(), bytes.size(), digest.data(), &length, EVP_sha256(), nullptr) == 1,
            "Cannot hash fixture data");
    return hex(digest.data(), length);
}

std::string file_sha256(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read fixture for SHA-256");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(context && EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) == 1, "Cannot start SHA-256");
    std::array<char, 65536> buffer{};
    while (input.read(buffer.data(), buffer.size()) || input.gcount() > 0) {
        require(EVP_DigestUpdate(context.get(), buffer.data(), static_cast<std::size_t>(input.gcount())) == 1,
                "Cannot hash fixture data");
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    require(input.eof() && EVP_DigestFinal_ex(context.get(), digest.data(), &length) == 1,
            "Cannot finish SHA-256");
    return hex(digest.data(), length);
}

std::string hmac_sha256(std::string_view key, std::string_view bytes) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    require(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
                 reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), digest.data(), &length),
            "Cannot authenticate fixture data");
    return hex(digest.data(), length);
}

bool ubuntu_image(std::string_view image) {
    return image == "ubuntu-22.04" || image == "ubuntu-24.04" || image == "ubuntu-26.04";
}

std::string hosted_image(bool require_ci) {
    const auto image = "ubuntu-" + os_release_value("VERSION_ID");
    require(environment("GITHUB_ACTIONS") == "true" && environment("RUNNER_ENVIRONMENT") == "github-hosted" &&
            environment("RUNNER_OS") == "Linux" && os_release_value("ID") == "ubuntu" &&
            ubuntu_image(image) && (!require_ci || environment("CI") == "true"),
            "Fixture requires disposable GitHub-hosted Ubuntu");
    return image;
}

std::string disposable_fixture_image(bool require_ci) {
    if (environment("DC24H_DEBIAN_STAGE4") == "1") {
        require(debian_guest_fixture::authorized() && (!require_ci || environment("CI") == "true"),
                "Invalid disposable Debian KVM fixture identity");
        return "debian-" + os_release_value("VERSION_ID");
    }
    return hosted_image(require_ci);
}

void write_all(int fd, std::string_view data) {
    while (!data.empty()) {
        const auto written = ::write(fd, data.data(), data.size());
        if (written < 0 && errno == EINTR) {
            continue;
        }
        require(written > 0, "Fixture stream write failed");
        data.remove_prefix(static_cast<std::size_t>(written));
    }
}

std::string read_line(int fd, std::chrono::seconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::string result;
    while (result.size() < 128) {
        pollfd pipe{fd, POLLIN, 0};
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        require(remaining > 0, "Fixture protocol timed out");
        const auto ready = ::poll(&pipe, 1, static_cast<int>(remaining));
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        char byte = 0;
        require(ready > 0 && ::read(fd, &byte, 1) == 1, "Fixture protocol stopped or timed out");
        if (byte == '\n') {
            return trim(result);
        }
        result += byte;
    }
    throw std::runtime_error("Oversized fixture protocol message");
}

const Json& member(const Json& value, std::string_view name) {
    static const Json missing;
    const auto found = value.find(name);
    return found == value.end() ? missing : *found;
}

} // namespace beta_test
