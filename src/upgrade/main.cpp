#include "client.hpp"

#include "dc24h/storage/file.hpp"

#include <fcntl.h>
#include <iostream>

namespace {
using namespace dc24h::upgrade;
using dc24h::storage::FileDescriptor;

Strings append(Strings args, const Strings& extra) {
    args.insert(args.end(), extra.begin(), extra.end());
    return args;
}

Json execute(std::string_view operation, const Json& request) {
    if (operation == "plan") {
        return plan_files(request.at("old"), request.at("new").get<std::set<std::string>>(), request.at("units").get<Strings>());
    }
    if (operation == "journal") {
        journal(request.at("folder").get<std::string>(), request.at("phase").get<std::string>(), request.at("fields"));
        return nullptr;
    }
    if (operation == "check-publish") {
        for (const auto& path : request.at("paths")) {
            check_publish_path(path.get<std::string>());
        }
        return nullptr;
    }
    const FileDescriptor null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    if (operation == "remove-units") {
        require(::geteuid() == 0, "Managed unit retirement requires root");
        const auto units = request.at("units").get<Strings>();
        for (const auto& unit : units) {
            const fs::path file(unit);
            require(file.parent_path() == "/etc/systemd/system" && file.extension() == ".service",
                    "Expected installed systemd service path");
        }
        remove_managed_units(units, request.at("indexed"), request.at("target_units").get<Strings>(),
            verify_managed_file, [&](const Strings& retired) {
                run_command(append({"/usr/bin/systemctl", "disable", "--"}, retired), null.get(), STDERR_FILENO,
                    STDERR_FILENO, "Could not disable retired units");
            });
        return nullptr;
    }
    require(operation == "assert-scratch" || operation == "rebuild", "Unknown upgrade engine operation");
    require(::geteuid() == 0, "Database upgrade requires root");
    const auto name = request.at("name").get<std::string>();
    (void)identifier(name);
    require(name != "mysql" && name != "information_schema" && name != "performance_schema" && name != "sys",
            "Refusing system database");
    const auto source = local_client(request.at("source_socket").get<std::string>());
    const auto scratch = local_client(request.at("scratch_socket").get<std::string>());
    if (operation == "assert-scratch") {
        assert_scratch(*source, *scratch, name, request.at("empty").get<bool>());
        return nullptr;
    }

    source->idle();
    const auto migrate = [&] {
        assert_scratch(*source, *scratch, name, false);
        auto args = request.at("migrate").get<Strings>();
        require(!args.empty() && fs::path(args.front()).is_absolute(), "An absolute migration command is required");
        args.push_back(source->info().at("datadir").get<std::string>());
        run_command(std::move(args), null.get(), STDERR_FILENO, STDERR_FILENO, "Database migration command failed");
    };
    const auto rebuilt = rebuild_database(*source, *scratch, name, request.at("folder").get<std::string>(), migrate,
        request.at("original").get<std::string>(), request.at("original_hash").get<std::string>());
    return Json::array({rebuilt.prepared.string(), rebuilt.prepared_hash, rebuilt.data_hash});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "Usage: dc24h-upgrade-core OPERATION < REQUEST.json");
        Json request;
        std::cin >> request;
        // An installer invocation already uses a private umask. Keep direct usage private as well.
        ::umask(0077);
        std::cout << execute(argv[1], request).dump() << '\n';
        return 0;
    } catch (const Error& error) {
        std::cerr << error.what() << '\n';
    } catch (const std::exception&) {
        std::cerr << "Invalid or inaccessible upgrade engine input\n";
    }
    return 1;
}
