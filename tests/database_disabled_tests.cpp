#include "beta_test_support.hpp"
#include "process_test_command.hpp"

namespace {
using namespace beta_test;
void check_database_free(const std::string& binary, const std::string& ldd) {
    const auto dependencies = capture({ldd, binary});
    dependencies.expect(0);
    excludes(dependencies.out, "libmariadb");

    const TestDirectory directory("dc24h-no-db");
    const auto config = directory.path / "hub.ini";
    const auto log = directory.path / "hub.log";
    write_private_file(config, "[network]\nlisten=127.0.0.1:0\n");
    Child hub({binary, "--config", config.string()}, log);
    wait_hub_listener(hub, log, "Network listening on 127.0.0.1:");
    hub.stop("Database-free hub");

    write_private_file(config, "[network]\nlisten=127.0.0.1:0\n[database]\nenabled=on\npassword_file=missing\n");
    const auto checked = capture({binary, "--config", config.string(), "--check-database"});
    checked.expect(1);
    contains(checked.err, "Database support is disabled in this build");
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 3, "Usage: database_disabled_tests HUB LDD");
        check_database_free(argv[1], argv[2]);
    });
}
