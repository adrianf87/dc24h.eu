#pragma once

#include "upgrade.hpp"

#include <memory>

namespace dc24h::upgrade {

std::unique_ptr<Database> local_client(std::string socket);
std::unique_ptr<Database> schema_client(const fs::path& options, std::string socket,
                                        std::string host, std::string port);
void run_command(Strings args, int input, int output, int error, const char* failure);

} // namespace dc24h::upgrade
