#pragma once

#include "../public_stage2_preflight.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <utility>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

namespace dc24h::stage2::preflight_detail {

namespace fs = std::filesystem;

std::string trim(std::string_view value);
std::optional<std::string> read_text(const fs::path& path);
std::optional<std::string> command(std::vector<std::string> args);
Json process_counts();
Json properties(const std::string& text);
Json systemd_unit(const char* name);
bool executable_available(const char* program);
std::string os_value(const Json& vars, const char* name);

} // namespace dc24h::stage2::preflight_detail
