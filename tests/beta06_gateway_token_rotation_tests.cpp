#include "beta_private_files.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        constexpr std::int64_t now = 1800000000000;
        const std::string original = std::string(64, 'a') + '\n';
        for (const auto starts : {now - 120000, now, now - 60000, now + 1, now - 70000}) {
            const TestDirectory root("dc24h-token-rotation");
            const auto token = root.path / "api.token";
            const auto pending = root.path / "api.next";
            const auto prior = root.path / "api.previous";
            const auto limiter = root.path / "rate-limits.json";
            write_private_file(token, original);
            save(limiter, {{"schema", 1}, {"buckets", Json::array({
                Json{{"key", std::string(64, 'f')}, {"count", 1}, {"starts", starts}}})}});
            const auto rotate = [&](std::string_view action) {
                return rotate_token(action, token, pending, prior, limiter, now);
            };
            if (now - starts <= 60000) {
                rejects([&] { rotate("prepare"); }, "Active/uncertain");
                require(!fs::exists(pending) && read_file(token) == original);
            } else if (starts == now - 70000) {
                fs::create_symlink(token, pending);
                rejects([&] { rotate("prepare"); });
                fs::remove(pending);
                require(rotate("prepare") == "staged");
                rejects([&] { rotate("prepare"); });
                rejects([&] { rotate("rollback"); });
                fs::remove(token);
                fs::create_symlink(pending, token);
                rejects([&] { rotate("commit"); });
            } else {
                const auto before = read_file(limiter);
                require(rotate("prepare") == "staged" && read_file(token) == original &&
                        fs::status(pending).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
                require(rotate("commit") == "committed" && read_file(token) != original &&
                        read_file(prior) == original && read_file(limiter) == before);
                require(rotate("rollback") == "rolled_back" && read_file(token) == original && !fs::exists(prior));
            }
        }
    });
}
