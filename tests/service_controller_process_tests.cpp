#include "api_support.hpp"
#include "dc24h/version.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <csignal>
#include <iostream>
#include <sys/stat.h>

namespace {
using namespace process_test;
using Json = nlohmann::json;

std::string request(const fs::path& path, std::string_view command = "STATUS\n") {
    const auto socket = connect_api(path);
    send_all(socket.get(), command);
    return read_api_reply(socket, 4096);
}

void expect_socket_mode(const fs::path& path, mode_t mode) {
    struct stat status{};
    require(::lstat(path.c_str(), &status) == 0 && S_ISSOCK(status.st_mode), "Expected a controller socket");
    require((status.st_mode & 0777) == mode, "Unexpected controller socket permissions");
}

void status_and_denial(const std::string& controller) {
    const TestDirectory directory("dc24h-control");
    const auto path = directory.path / "status.sock";
    const Arguments command{controller, "--socket", path.string()};
    const CommandStreams streams;
    Child child(command, streams.in.get(), streams.out.get(), streams.err.get());
    wait_for([&] {
        require(!child.poll(), "Controller exited during startup");
        try {
            const auto probe = connect_api(path);
            return true;
        } catch (const std::system_error& error) {
            if (error.code().value() != ENOENT && error.code().value() != ECONNREFUSED) {
                throw;
            }
            return false;
        }
    }, 2s, "Controller socket did not become ready");
    expect_socket_mode(path, 0660);

    const auto status = Json::parse(request(path));
    require(status.at("schema") == 1, "Unexpected controller response schema");
    if (status.at("available").get<bool>()) {
        require(status.at("unit") == "dc24h.service", "Unexpected service unit");
        constexpr std::string_view states[]{"active", "inactive", "failed", "activating", "deactivating", "reloading"};
        require(std::ranges::find(states, status.at("active_state").get<std::string>()) != std::end(states),
                "Unexpected systemd state");
    } else {
        const auto& error = status.at("error");
        require(error == "systemd_unavailable" || error == "invalid_systemd_response",
                "Unexpected unavailable state");
    }

    const std::string_view commands[]{"START\n", "STOP\n", "RESTART\n", "START dc24h.service\n", "STOP dc24h.service\n",
                                      "RESTART dc24h.service\n", "START dc24h-twilight.service\n",
                                      "STATUS dc24h.service\n", "STATUS dc24h-other.service\n",
                                      std::string_view("STATUS\n\0", 8)};
    for (const auto payload : commands) {
        require(request(path, payload) == "ERROR unauthorized\n", "Controller accepted an unauthorized command");
    }
    require(request(path, std::string(64, 'X')) == "ERROR unauthorized\n", "Controller accepted an oversized command");
    require(Json::parse(request(path)) == status, "Controller status changed after denied commands");
    {
        const auto fragmented = connect_api(path);
        send_all(fragmented.get(), "STA");
        std::this_thread::sleep_for(50ms);
        send_all(fragmented.get(), "TUS\n");
        require(Json::parse(read_api_reply(fragmented, 4096)) == status, "Fragmented request changed status");
    }

    require(capture(command).status != 0, "Duplicate controller started");
    require(Json::parse(request(path)) == status, "Duplicate controller changed status");
    child.signal(SIGTERM, "service controller");
    child.wait(5s, "service controller");
    require(!fs::exists(path), "Controller left its socket behind");
}

void inaccessible_socket(const std::string& controller) {
    const TestDirectory directory("dc24h-control-live");
    const auto path = directory.path / "status.sock";
    const auto listener = listen_unix(path);
    fs::permissions(path, fs::perms::none);
    require(capture({controller, "--socket", path.string()}).status != 0, "Controller replaced a live socket");
    expect_socket_mode(path, 0);
}

void untrusted_path(const std::string& controller) {
    const TestDirectory directory("dc24h-control-path");
    const auto path = directory.path / "status.sock";
    const auto target = directory.path / "valuable.ini";
    write_private_file(target, "do not change");
    fs::create_symlink(target, path);
    const Arguments command{controller, "--socket", path.string()};
    const auto symlink = capture(command);
    require(symlink.status != 0, "Controller accepted a socket symlink");
    contains(symlink.err, "unsafe socket path");
    require(fs::is_symlink(path) && read_file(target) == "do not change", "Controller changed the symlink or target");

    fs::remove(path);
    fs::permissions(directory.path, fs::perms::all);
    require(capture(command).status != 0, "Controller accepted a world-writable socket directory");
    require(!fs::exists(path), "Controller created a socket in an untrusted directory");
}

void cli(const std::string& controller) {
    const auto version = capture({controller, "--version"});
    version.expect(0);
    require(version.out == "dc24h-service-controller " + std::string(dc24h::version) + '\n',
            "Unexpected controller version");
    require(capture({controller, "--unit", "sshd.service"}).status != 0,
            "Controller accepted a unit override");
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "Expected the service controller executable");
        ::signal(SIGPIPE, SIG_IGN);
        const auto controller = fs::absolute(argv[1]).string();
        status_and_denial(controller);
        inaccessible_socket(controller);
        untrusted_path(controller);
        cli(controller);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
