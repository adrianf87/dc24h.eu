#include "supervisor.hpp"

#include "dc24h/storage/file.hpp"

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <pwd.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;
using dc24h::service::Program;
using dc24h::storage::FileDescriptor;
using Strings = std::vector<std::string>;

const fs::path runtime = "/run";
const fs::path install = "/opt/dc24h";
const fs::path auth_pid = runtime / "dc24h-service/account-admin.pid";
const fs::path bridge_socket = runtime / "dc24h-stage4-bridge/bridge.sock";
const Strings base_env{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"};

const char* setting(const char* name) {
    const auto* value = std::getenv(name);
    return value ? value : "";
}

std::string required_setting(const char* name) {
    const auto* value = std::getenv(name);
    if (!value) {
        throw std::runtime_error(std::string("Missing ") + name);
    }
    return value;
}

void checked(bool ok, const char* message) {
    if (!ok) {
        throw std::runtime_error(message);
    }
}

struct Account {
    uid_t uid;
    gid_t gid;
    std::string home;
};

Account account(const char* name) {
    const auto* record = ::getpwnam(name);
    checked(record != nullptr, "Missing dc24h service account");
    return {record->pw_uid, record->pw_gid, record->pw_dir};
}

void write_all(int fd, std::string_view contents) {
    while (!contents.empty()) {
        const auto written = ::write(fd, contents.data(), contents.size());
        if (written < 0 && errno == EINTR) {
            continue;
        }
        checked(written > 0, "Cannot write runtime credential");
        contents.remove_prefix(static_cast<std::size_t>(written));
    }
}

void private_runtime(const fs::path& path, uid_t uid, gid_t gid, mode_t mode,
                     std::initializer_list<const char*> credentials = {}) {
    const FileDescriptor directory(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat status{};
    checked(directory && ::fstat(directory.get(), &status) == 0 &&
            status.st_uid == 0 && status.st_gid == 0 && (status.st_mode & 07777U) == 0700,
            "Unexpected runtime directory owner or permissions");
    for (const auto* credential : credentials) {
        const auto source = fs::path(required_setting("CREDENTIALS_DIRECTORY")) / credential;
        const FileDescriptor input(::open(source.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
        const FileDescriptor output(::openat(directory.get(), credential,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0400));
        checked(input && output, "Cannot open runtime credential");
        std::array<char, 8192> buffer{};
        for (;;) {
            const auto count = ::read(input.get(), buffer.data(), buffer.size());
            if (count < 0 && errno == EINTR) {
                continue;
            }
            checked(count >= 0, "Cannot read runtime credential");
            if (count == 0) {
                break;
            }
            write_all(output.get(), {buffer.data(), static_cast<std::size_t>(count)});
        }
        checked(::fchown(output.get(), uid, gid) == 0, "Cannot assign runtime credential ownership");
    }
    checked(::fchmod(directory.get(), mode) == 0 && ::fchown(directory.get(), uid, gid) == 0,
            "Cannot assign runtime directory ownership or permissions");
}

Strings unprivileged(uid_t uid, gid_t gid, const Strings& command, bool bind_low_port = false) {
    const std::string caps = bind_low_port ? "-all,+net_bind_service" : "-all";
    Strings args{"/usr/bin/setpriv", "--reuid=" + std::to_string(uid), "--regid=" + std::to_string(gid),
                 "--clear-groups", "--no-new-privs", "--bounding-set=" + caps, "--inh-caps=" + caps,
                 "--ambient-caps=" + caps, "--"};
    args.insert(args.end(), command.begin(), command.end());
    return args;
}

std::vector<Program> prepare_programs() {
    const auto hub = account("dc24h-stage3");
    const auto web = account("dc24h-webadmin");
    checked(hub.uid && hub.gid && web.uid && web.gid && hub.uid != web.uid && hub.gid != web.gid,
            "Invalid dc24h service accounts");
    const fs::path web_runtime = runtime / "dc24h-webadmin-runtime";
    private_runtime(runtime / "dc24h-stage3-api", hub.uid, hub.gid, 0700, {"adcs-chain.pem", "adcs-key.pem"});
    private_runtime(runtime / "dc24h-stage4-auth", hub.uid, hub.gid, 0700);
    private_runtime(runtime / "dc24h-stage4-bridge", hub.uid, web.gid, 0750);
    private_runtime(web_runtime, web.uid, web.gid, 0700, {"stage4-runtime.json"});

    const fs::path home = setting("DC24H_HUB_HOME");
    const auto hub_directory = home.empty() ? fs::path("/etc/dc24h-stage3") : home / "hub";
    const auto auth_directory = home.empty() ? fs::path("/var/lib/dc24h-stage4-auth") : home / "webadmin/auth";
    auto data_env = base_env;
    if (!home.empty()) {
        data_env.push_back("DC24H_HUB_HOME=" + home.string());
    }
    auto hub_env = base_env;
    hub_env.push_back("HOME=" + (home.empty() ? hub.home : home.string()));
    hub_env.push_back("DC24H_WEBADMIN_AUTH_SOCKET=" + (runtime / "dc24h-stage4-auth/api.sock").string());
    hub_env.push_back("DC24H_WEBADMIN_AUTH_TOKEN_FILE=" + (auth_directory / "api.token").string());
    if (!home.empty()) {
        hub_env.push_back("DC24H_CONNECTION_LOG=" + (home / "logs/connections.jsonl").string());
    }
    for (const auto* name : {"DC24H_TLS_RELOAD_HOSTNAME", "DC24H_STAGE4_PRIVATE_AUTH_ACK"}) {
        if (const auto* value = std::getenv(name)) {
            hub_env.push_back(std::string(name) + '=' + value);
        }
    }

    auto web_env = data_env;
    web_env.push_back("HOME=" + (home.empty() ? web.home : (home / "webadmin").string()));
    web_env.push_back("CREDENTIALS_DIRECTORY=" + web_runtime.string());
    web_env.push_back("DC24H_STAGE4_BRIDGE_SOCKET=" + bridge_socket.string());
    web_env.emplace_back("DC24H_STAGE4_REQUIRE_HUB=1");
    web_env.push_back("DC24H_STAGE4_ORIGIN=" + required_setting("DC24H_STAGE4_ORIGIN"));
    web_env.push_back("DC24H_STAGE4_STARTUP_ACK=" + required_setting("DC24H_STAGE4_STARTUP_ACK"));

    std::vector<Program> programs{
        {"hub", unprivileged(hub.uid, hub.gid, {(install / "bin/dc24h").string(), "--config",
            (hub_directory / "dc24h.ini").string()}, std::string_view(setting("DC24H_HUB_BIND_LOW_PORT")) == "yes"),
            home.empty() ? install : hub_directory, std::move(hub_env)},
        {"account-admin", unprivileged(hub.uid, hub.gid, {(install / "bin/dc24h-account-admin").string(),
            "--config", (auth_directory / "auth.ini").string(), "--stage4-serving"}), install, base_env},
        {"bridge", unprivileged(hub.uid, web.gid, {"/usr/bin/python3", "-I",
            (install / "scripts/stage4_webadmin_bridge.py").string()}), install, std::move(data_env)},
    };
    if (std::string_view(setting("DC24H_MANAGED_CERTIFICATES")) == "yes") {
        checked(!home.empty(), "Managed certificates require a hub home");
        private_runtime(auth_pid.parent_path(), 0, hub.gid, 0710);
        programs.push_back({"certificates", {"/usr/bin/python3", "-I",
            (install / "scripts/dc24h_certificates.py").string(), (home / "ssl").string(), std::to_string(hub.uid),
            std::to_string(hub.gid)}, install, base_env});
    }

    auto web_command = unprivileged(web.uid, web.gid, {(install / "node24/bin/node").string(),
                                                       (install / "webadmin/dist/public-main.mjs").string()});
    web_command.insert(web_command.begin(), {"/usr/bin/prlimit", "--nofile=4096:4096", "--nproc=96:96", "--"});
    programs.push_back({"WebAdmin", std::move(web_command), install / "webadmin", std::move(web_env)});
    return programs;
}

void notify(std::string_view message) {
    auto endpoint = required_setting("NOTIFY_SOCKET");
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    checked(!endpoint.empty() && endpoint.size() < sizeof(address.sun_path), "Invalid systemd notification socket");
    const bool abstract = endpoint.front() == '@';
    if (abstract) {
        endpoint.front() = '\0';
    }
    std::memcpy(address.sun_path, endpoint.data(), endpoint.size());
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + endpoint.size() + (abstract ? 0U : 1U));
    const FileDescriptor socket(::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    checked(socket && ::sendto(socket.get(), message.data(), message.size(), MSG_NOSIGNAL,
            reinterpret_cast<const sockaddr*>(&address), length) == static_cast<ssize_t>(message.size()),
            "Cannot notify systemd of service readiness");
}

bool bridge_ready() {
    struct stat status{};
    return ::lstat(bridge_socket.c_str(), &status) == 0 && S_ISSOCK(status.st_mode) &&
           (status.st_mode & 07777U) == 0660;
}

std::size_t receive(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& body = *static_cast<std::string*>(context);
    const auto bytes = size * count;
    if (bytes > 8192U - body.size()) {
        return 0;
    }
    // webadmin_ready reserves the complete response budget before invoking curl.
    body.append(data, bytes);
    return bytes;
}

bool webadmin_ready() {
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>
        headers(curl_slist_append(nullptr, "X-DC24H-Stage4-IP: 127.0.0.1"), curl_slist_free_all);
    if (!curl || !headers) {
        return false;
    }
    std::string body;
    body.reserve(8192);
    long response = 0;
    if (curl_easy_setopt(curl.get(), CURLOPT_URL, "http://127.0.0.1:4278/stage4/v1/challenge") != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_PROXY, "") != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 1000L) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, headers.get()) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, receive) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &body) != CURLE_OK ||
        curl_easy_perform(curl.get()) != CURLE_OK ||
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &response) != CURLE_OK || response != 200) {
        return false;
    }
    const auto parsed = nlohmann::json::parse(body, nullptr, false);
    return parsed.is_object() && parsed.contains("schema") && parsed.at("schema") == 1;
}
} // namespace

int main() {
    if (::geteuid() != 0 || !*setting("NOTIFY_SOCKET")) {
        return 2;
    }
    try {
        dc24h::service::supervise(prepare_programs(), auth_pid, {bridge_ready, webadmin_ready, notify});
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "dc24h.eu service failed: " << error.what() << '\n';
        return 1;
    }
}
