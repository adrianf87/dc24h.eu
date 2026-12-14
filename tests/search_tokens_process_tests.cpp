#include "search_process_test_support.hpp"

namespace {
using namespace search_process_test;

void active_tokens(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-search-tokens", options(high_frame_budget));
    auto source = hub.connect(encrypted);
    login(*source, "TokenSource", 1, {});
    auto observer = hub.connect();
    login(*observer, "TokenObserver", 2, {source.get()});

    const auto before = hub.status().at("chat");
    const std::string token = R"(PrivateTokenŻółw\sopaque)";
    const auto request = [&](AdcPeer& peer, const std::string& value,
                             const std::string& criteria = "ANPrivateTokenQuery", bool duplicate = false) {
        const auto frame = "BSCH " + peer.sid + ' ' + criteria + " TO" + value;
        peer.send(frame);
        if (duplicate) {
            expect_line(peer, R"(ISTA 100 Search\stoken\salready\sactive FCBSCH)");
        } else {
            expect_all({source.get(), observer.get()}, frame);
        }
    };

    request(*source, token);
    for (int attempt = 0; attempt < 12; ++attempt) {
        request(*source, token, "ANPrivateTokenQuery", true);
    }
    request(*observer, token);
    source->send("BSCH " + source->sid + " ANx TOa TOb");
    expect_line(*source, R"(ISTA 100 Invalid\ssearch\squery FCBSCH)");
    request(*source, token + "hash", "TR" + tth);
    for (const auto& fields : {std::string{}, " TO" + token}) {
        source->send("BSCH " + source->sid + fields);
        fence(*source, "TokenFence", {source.get(), observer.get()});
    }

    const auto old_sid = source->sid;
    source.reset();
    expect_line(*observer, "IQUI " + old_sid);
    source = hub.connect(encrypted);
    login(*source, "TokenSource", 1, {observer.get()});
    request(*source, token);
    source->send("DRES " + source->sid + ' ' + observer->sid + " FNPrivateTokenQuery SI0 SL1 TO" + token);
    expect_line(*source, R"(ISTA 100 Invalid\ssearch\sresult FCDRES)");
    require(hub.status().at("chat") == before, "Search traffic changed chat counters");
    const auto chat = "BMSG " + source->sid + " ChatAfterTokenRefusal";
    source->send(chat);
    expect_all({source.get(), observer.get()}, chat);
    require(hub.status().at("chat").at("received") == before.at("received").get<unsigned>() + 1,
            "Expected one ordinary chat message");
    expect_private(hub, {"PrivateToken"});
}
} // namespace

int main(int argc, char** argv) {
    return search_process_test::run(argc, argv, active_tokens);
}
