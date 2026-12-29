#pragma once

#include "dc24h/adc/login.hpp"
#include "dc24h/database/database.hpp"
#include "dc24h/security/limits.hpp"

#include <mutex>
#include <stop_token>
#include <thread>

namespace dc24h::windows {
struct Settings {
    std::string address{"127.0.0.1"};
    unsigned short adc_port{1511}, adcs_port{};
    std::string certificate, private_key, api_token, account_key;
    database::Options database;
    adc::LoginLimits login;
    security::Limits limits;
};

struct Status {
    std::mutex mutex;
    std::string json;
};

// There is one owner of the protocol state, including all ADC and TLS completions.
void run(const Settings& settings, std::stop_token stop, void (*ready)());
std::jthread start_api(const std::string& path, Status& status);
std::string read_status(const std::string& path);
} // namespace dc24h::windows
