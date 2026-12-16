#include "internal.hpp"

namespace dc24h::stage2::preflight_detail {

std::string trim(std::string_view value) {
    constexpr std::string_view whitespace = " \t\r\n";
    const auto first = value.find_first_not_of(whitespace);
    return first == value.npos ? std::string{} : std::string(value.substr(first, value.find_last_not_of(whitespace) - first + 1));
}

std::optional<std::string> read_text(const fs::path& path) {
    std::ifstream input(path);
    if (!input) {
        return std::nullopt;
    }
    std::string bytes;
    std::array<char, 4096> chunk{};
    do {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        bytes.append(chunk.data(), static_cast<std::size_t>(input.gcount()));
    } while (input);
    return input.eof() && !input.bad() ? std::optional(std::move(bytes)) : std::nullopt;
}

Json process_counts() {
    Json counts = Json::object();
    for (const auto name : hub_processes) {
        counts[name] = 0;
    }
    std::error_code error;
    for (fs::directory_iterator it("/proc", error), end; !error && it != end; it.increment(error)) {
        const auto pid = it->path().filename().string();
        if (!std::ranges::all_of(pid, [](char c) { return c >= '0' && c <= '9'; })) {
            continue;
        }
        if (const auto comm = read_text(it->path() / "comm")) {
            const auto name = trim(*comm);
            if (counts.contains(name)) {
                counts[name] = counts[name].get<unsigned>() + 1;
            }
        }
    }
    if (error) {
        for (auto& count : counts) {
            count = nullptr;
        }
    }
    return counts;
}

Json properties(const std::string& text) {
    Json rows = Json::object();
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        if (const auto split = line.find('='); split != line.npos) {
            rows[line.substr(0, split)] = line.substr(split + 1);
        }
    }
    return rows;
}

Json systemd_unit(const char* name) {
    const auto rows = properties(command({"systemctl", "show", "--no-pager",
        "--property=LoadState,ActiveState,UnitFileState", name}).value_or(""));
    return {{"load", rows.value("LoadState", "unknown")}, {"active", rows.value("ActiveState", "unknown")},
            {"enabled", rows.value("UnitFileState", "unknown")}};
}

bool executable_available(const char* program) {
    const char* path = std::getenv("PATH");
    std::string_view search = path ? path : "/bin:/usr/bin";
    for (;;) {
        const auto delimiter = search.find(':');
        const auto directory = search.substr(0, delimiter);
        const auto candidate = fs::path(directory.empty() ? "." : directory) / program;
        struct stat info{};
        if (::stat(candidate.c_str(), &info) == 0 && S_ISREG(info.st_mode) && ::access(candidate.c_str(), X_OK) == 0) {
            return true;
        }
        if (delimiter == search.npos) {
            return false;
        }
        search.remove_prefix(delimiter + 1);
    }
}

std::string os_value(const Json& vars, const char* name) {
    auto value = vars.value(name, std::string("unknown"));
    const auto first = value.find_first_not_of('"');
    return first == value.npos ? "" : value.substr(first, value.find_last_not_of('"') - first + 1);
}

} // namespace dc24h::stage2::preflight_detail
