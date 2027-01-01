#pragma once

#include "upgrade.hpp"

#include <memory>

namespace dc24h::upgrade {

// Pass an interruption check when query and dump operations are read-only.
std::unique_ptr<Database> local_client(std::string socket, InterruptionCheck check = {});
std::unique_ptr<Database> schema_client(const fs::path& options, std::string socket,
                                        std::string host, std::string port, InterruptionCheck check = {});
void run_command(Strings args, int input, int output, int error, const char* failure,
                 const InterruptionCheck& check = {});

} // namespace dc24h::upgrade
