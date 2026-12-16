#pragma once

#include "process_test_support.hpp"

#include <fcntl.h>
#include <initializer_list>
#include <thread>
#include <utility>

namespace process_test {

using Arguments = std::vector<std::string>;

inline Arguments append(Arguments args, const Arguments& extra) {
    args.insert(args.end(), extra.begin(), extra.end());
    return args;
}

struct CapturedCommand {
    int status;
    std::string out;
    std::string err;

    void expect(int expected, std::source_location where = std::source_location::current()) const {
        require(status == expected, "Expected exit " + std::to_string(expected) +
                ", got " + std::to_string(status), where);
    }
};

class CommandStreams {
public:
    explicit CommandStreams(const fs::path& input = "/dev/null")
        : in(::open(input.c_str(), O_RDONLY | O_CLOEXEC)),
          out(::open((directory_.path / "stdout").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)),
          err(::open((directory_.path / "stderr").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) {}

    CapturedCommand wait(Child& child, std::chrono::milliseconds timeout) const {
        return {child.wait(timeout, "Test command"), output(), errors()};
    }

    std::string output() const { return read_file(directory_.path / "stdout"); }
    std::string errors() const { return read_file(directory_.path / "stderr"); }
    const fs::path& error_path() const { return err_path_; }

private:
    const TestDirectory directory_{"dc24h-command"};
    const fs::path err_path_ = directory_.path / "stderr";

public:
    const Fd in;
    const Fd out;
    const Fd err;
};

inline CapturedCommand capture(Arguments args, std::chrono::milliseconds timeout = 5s,
                               const fs::path& cwd = {}, const Arguments& environment = {}) {
    const CommandStreams streams;
    Child child(std::move(args), streams.in.get(), streams.out.get(), streams.err.get(), environment, false, cwd);
    return streams.wait(child, timeout);
}

inline void contains(std::string_view text, std::string_view part,
                     std::source_location where = std::source_location::current()) {
    require(text.find(part) != text.npos, "Missing expected text: " + std::string(part), where);
}

inline void excludes(std::string_view text, std::string_view part,
                     std::source_location where = std::source_location::current()) {
    require(text.find(part) == text.npos, "Unexpected text in output", where);
}

inline std::size_t count_text(std::string_view text, std::string_view marker) {
    require(!marker.empty(), "Cannot count empty text");
    std::size_t count = 0;
    for (auto offset = text.find(marker); offset != text.npos; offset = text.find(marker, offset + marker.size())) {
        ++count;
    }
    return count;
}

inline void wait_for(const auto& condition, std::chrono::milliseconds timeout, std::string_view message,
                     std::source_location where = std::source_location::current()) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!condition()) {
        require(std::chrono::steady_clock::now() < deadline, message, where);
        std::this_thread::sleep_for(10ms);
    }
}

} // namespace process_test
