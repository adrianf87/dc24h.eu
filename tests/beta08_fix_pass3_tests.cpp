#include "beta_recovery_fixtures.hpp"

#include <fcntl.h>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected migration catalog");
        const TestDirectory directory("dc24h-recovery-integrity");
        const auto real = directory.path / "real", moved = directory.path / "moved";
        private_directory(real);
        private_directory(real / "state");
        const auto state = real / "state";
        write_private_file(state / "input", "synthetic\n");
        rejects([&] { (void)open_private_directory(state / ".." / "state"); }, "Noncanonical");

        const auto pinned = open_private_directory(state);
        fs::create_symlink(state / "input", state / "alias");
        rejects([&] { (void)read_private(pinned.get(), "alias", 128); });
        rejects([&] { (void)read_private(pinned.get(), "../input", 128); });
        fs::rename(real, moved);
        fs::create_directory_symlink(moved, real);
        rejects([&] { (void)open_private_directory(state); }, "Unsafe private directory");
        rejects([&] {
            const auto directory_fd = open_private_directory(state);
            create_private(directory_fd.get(), "must-not-exist", "synthetic");
        }, "Unsafe private directory");
        require(read_private(pinned.get(), "input", 128) == "synthetic\n", "Pinned directory no longer contains original data");
        require(!fs::exists(moved / "state/must-not-exist"), "Private directory validation wrote an output");

        const auto root = open_private_directory(directory.path);
        const auto input = directory.path / "offline.sql";
        const auto replacement = directory.path / "copy.sql";
        constexpr auto original = "original synthetic SQL fixture\n";
        write_private_file(input, original);
        write_private_file(replacement, original);
        const Fd held(::openat(root.get(), input.filename().c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
        require(read_open_private(held, root.get(), input.filename(), 1024) == original);
        rejects([&] { (void)read_open_private(held, root.get(), replacement.filename(), 1024); },
                "identity changed while reading");
        rejects([&] {
            (void)read_private(root.get(), input.filename(), 1024, false, [&] { fs::rename(replacement, input); });
        }, "identity changed while reading");

        constexpr auto modified = "modified synthetic SQL fixture\n";
        static_assert(std::string_view(original).size() == std::string_view(modified).size());
        const auto timestamp = fs::last_write_time(input);
        rejects([&] {
            (void)read_private(root.get(), input.filename(), 1024, false, [&] {
                write_private_file(input, modified);
                fs::last_write_time(input, timestamp);
            });
        }, "contents changed while reading");

        const OfflineRecoveryFixture fixture(directory.path, argv[1]);
        auto pair = fixture.load();
        const auto trust = directory.path / "trust";
        pair.authenticate(trust);
        pair.accept(trust, false);
        const auto ledger = trust / "accepted";
        for (const bool after_append : {false, true}) {
            const auto empty = trust / "replacement";
            write_private_file(empty, "");
            bool changed = false;
            rejects([&] {
                pair.accept(trust, true, [&](bool appended) {
                    if (appended == after_append) {
                        fs::rename(empty, ledger);
                        changed = true;
                    }
                });
            }, after_append ? "replaced during append" : "ledger replaced");
            require(changed && read_file(ledger).empty(), "Replaced ledger acknowledged a recovery pair");
        }
        pair.accept(trust, true);
        rejects([&] { pair.accept(trust, true); }, "already accepted");
    });
}
