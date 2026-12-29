#pragma once

#include "dc24h/api/server.hpp"
#include "dc24h/platform/windows.hpp"

#include <thread>

namespace dc24h::windows {

std::jthread start_stage4_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler);
std::string stage4_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request);
std::jthread start_stage4_live_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler);
std::string stage4_live_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request);
std::jthread start_stage4_remote_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler);
std::string stage4_remote_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request);
std::jthread start_local_api(const std::string& path, const std::wstring& sid, api::AccountHandler handler);
std::string local_api_request(const std::string& path, const std::wstring& sid, std::string_view request);
std::jthread start_stage4_host_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler);
std::string stage4_host_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request);
std::jthread start_stage4_adc_maintenance_api(api::AccountHandler handler);
std::string stage4_adc_maintenance_request(std::string_view body);
std::jthread start_stage4_maintenance_audit_api(const std::string& path, PipeTokenPrincipals account, api::AccountHandler handler);
std::string stage4_maintenance_audit_request(const std::string& path, const PipeTokenPrincipals& account, std::string_view fields);

} // namespace dc24h::windows
