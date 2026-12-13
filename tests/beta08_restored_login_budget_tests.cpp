#include "beta_recovery_support.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const std::string token = "abababababababababababababababababababababababababababababababab";
        constexpr auto actor = "42";
        constexpr std::int64_t now = 100000;
        const auto catalog = [&](int actor_count = 4, int global_count = 3, std::int64_t started = 60000) {
            const auto key = hex_bytes(token);
            return Json{{"schema", 1}, {"buckets", Json::array({
                Json{{"key", hmac_sha256(key, "login:global")}, {"count", global_count}, {"starts", started}},
                Json{{"key", hmac_sha256(key, "login:42")}, {"count", actor_count}, {"starts", started}}})}};
        };
        auto state = catalog();
        require(restored_login_budget(state, token, actor, now) == 21500ms && state["buckets"][1]["count"] == 4);
        require(restored_login_budget(catalog(3), token, actor, now) == 0ms);
        require(restored_login_budget(catalog(4, 3, 39999), token, actor, now) == 0ms);
        require(restored_login_budget(catalog(3, 12), token, actor, now) == 21500ms);
        rejects([&] { restored_login_budget(state, std::string(64, 'c'), actor, now); }, "continuity missing");
        state["buckets"].erase(1);
        rejects([&] { restored_login_budget(state, token, actor, now); }, "continuity missing");
        rejects([&] { restored_login_budget(catalog(-1), token, actor, now); });
        rejects([&] { restored_login_budget(catalog(4, 3, now + 1), token, actor, now); }, "Invalid restored");
    });
}
