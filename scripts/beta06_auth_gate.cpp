#include "beta06_auth_gate.hpp"

#include <array>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <system_error>

#include <fcntl.h>
#include <unistd.h>

namespace {

void write_new_report(const std::filesystem::path& path, const std::string& report) {
    const auto fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) {
        throw std::system_error(errno, std::generic_category(), "Create gate result");
    }
    auto remaining = std::string_view(report);
    while (!remaining.empty()) {
        const auto written = ::write(fd, remaining.data(), remaining.size());
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            const auto error = written == 0 ? EIO : errno;
            ::close(fd);
            ::unlink(path.c_str());
            throw std::system_error(error, std::generic_category(), "Write gate result");
        }
        remaining.remove_prefix(static_cast<std::size_t>(written));
    }
    if (::close(fd) < 0) {
        const auto error = errno;
        ::unlink(path.c_str());
        throw std::system_error(error, std::generic_category(), "Close gate result");
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        std::map<std::string_view, std::string_view> options;
        for (int i = 1; i + 1 < argc; i += 2) {
            options.emplace(argv[i], argv[i + 1]);
        }
        if (argc != 9 || !options.contains("--report") || !options.contains("--sha") ||
            !options.contains("--os-image") || !options.contains("--output")) {
            throw std::invalid_argument("Expected --report FILE --sha SHA --os-image IMAGE --output FILE");
        }
        const std::filesystem::path path(options.at("--report"));
        if (!std::filesystem::is_regular_file(path)) {
            throw std::invalid_argument("Missing authenticated report");
        }
        std::ifstream input(path);
        std::array<char, 8193> data{};
        input.read(data.data(), static_cast<std::streamsize>(data.size()));
        if (!input.eof() || input.bad()) {
            throw std::invalid_argument("Unreadable or oversized authenticated report");
        }
        const auto report = nlohmann::json::parse(data.data(), data.data() + input.gcount());
        const auto result = beta06::validate_auth_report(report, options.at("--sha"), options.at("--os-image"));
        write_new_report(options.at("--output"), result.dump(2) + '\n');
        std::cout << "Validated equivalent real authenticated HTTPS workload\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Authenticated CI gate failed: " << error.what() << '\n';
        return 2;
    }
}
