#include "upgrade.hpp"

namespace dc24h::upgrade {

void require(bool condition, std::string_view message) {
    if (!condition) {
        throw Error(std::string(message));
    }
}

std::string identifier(std::string_view name) {
    constexpr std::string_view characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    require(!name.empty() && name.size() <= 64 && name.find_first_not_of(characters) == name.npos,
            "Unsafe SQL identifier");
    constexpr char quote = 96;
    return quote + std::string(name) + quote;
}

} // namespace dc24h::upgrade
