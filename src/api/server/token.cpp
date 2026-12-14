#include "impl.hpp"

namespace dc24h::api {
using namespace server_detail;

bool Server::Impl::load_token() {
    std::string candidate;
    try { candidate = security::read_private_secret(options.token_file); }
    catch (const std::exception&) { throw std::runtime_error("Cannot read private API token file"); }
    struct Erase {
        std::string& value;
        ~Erase() { OPENSSL_cleanse(value.data(), value.size()); }
    } erase{candidate};
    if (!valid_token(candidate)) { throw std::runtime_error("API token must contain 64 hexadecimal characters"); }
    if (token_available && CRYPTO_memcmp(token.data(), candidate.data(), token.size()) == 0) { return false; }
    OPENSSL_cleanse(token.data(), token.size());
    std::ranges::copy(candidate, token.begin());
    token_available = true;
    return true;
}

void Server::Impl::check_token() noexcept {
    const auto now = Clock::now();
    if (now < next_token_check) { return; }
    next_token_check = now + token_check_interval;
    try {
        if (load_token()) {
            ++counters.token_reloads;
            logger.info("Local API token reloaded");
            logger.event_json(JsonCategory::hub, "api_token_reloaded");
        }
    } catch (...) {
        ++counters.token_reload_failures;
        if (token_available) {
            OPENSSL_cleanse(token.data(), token.size());
            token_available = false;
            logger.warning("Local API token unavailable");
            logger.event_json(JsonCategory::hub, "api_token_unavailable");
        }
    }
}

} // namespace dc24h::api
