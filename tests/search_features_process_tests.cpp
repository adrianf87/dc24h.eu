#include "search_process_test_support.hpp"

namespace {
using namespace search_process_test;

void dynamic_features(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-search-features", options(high_frame_budget));
    auto source = hub.connect(encrypted);
    login(*source, "FeatureUser0", 1, {});
    auto match = hub.connect(!encrypted);
    login(*match, "FeatureUser1", 2, {source.get()});
    auto excluded = hub.connect(encrypted);
    login(*excluded, "FeatureUser2", 3, {source.get(), match.get()});
    auto empty = hub.connect(!encrypted);
    login(*empty, "FeatureUser3", 4, {source.get(), match.get(), excluded.get()});
    auto waiting = hub.connect();
    waiting->handshake();
    const auto before = hub.status().at("chat");
    const auto peers = {source.get(), match.get(), excluded.get(), empty.get()};

    const auto update = [&](AdcPeer& peer, std::string_view features) {
        const auto frame = "BINF " + peer.sid + " SU" + std::string(features);
        peer.send(frame);
        expect_all(peers, frame);
    };
    const auto barrier = [&] { fence(*source, "FeatureFence", peers); };
    const auto route = [&](std::string_view selectors, std::initializer_list<AdcPeer*> recipients,
                           std::string_view token = {}) {
        auto frame = "FSCH " + source->sid + ' ' + std::string(selectors) +
                     " ANFeaturePrivateŻółw EXtxt GE-0 XXunknown";
        frame += token;
        source->write(std::string_view(frame).substr(0, 8));
        source->write(frame.substr(8) + '\n');
        expect_all(recipients, frame);
        barrier();
    };

    update(*match, "ADC0,ZZZ9");
    update(*excluded, "ADC0,ZZZ9,TCP4");
    for (auto* peer : {source.get(), empty.get()}) {
        peer->send("HSUP ADZZZ9 ADADC0");
    }
    barrier();
    route("+ZZZ9+ADC0-TCP4", {match.get()}, " TOFeaturePrivateToken");
    route("-ZZZ9", {source.get(), empty.get()});
    route("+ZZZ8", {});
    route("-ZZZ8", peers);
    for (int attempt = 0; attempt < 3; ++attempt) {
        route("+ZZZ8", {}, " TOFeatureNoRecipients");
    }
    match->send("HSUP ADZZZ9 RMZZZ9");
    barrier();
    route("+ZZZ9+ADC0-TCP4", {match.get()});
    update(*match, "ADC0,ZZZ9,TCP4");
    route("+ZZZ9-TCP4", {});
    update(*excluded, "ADC0,ZZZ9");
    route("+ZZZ9-TCP4", {excluded.get()});
    update(*excluded, "");
    route("-ZZZ9", {source.get(), excluded.get(), empty.get()});
    update(*source, "ADC0,ZZZ9");
    route("+ZZZ9+ADC0-TCP4", {source.get()});
    update(*source, "");
    route("+ZZZ9+ADC0-TCP4", {});

    std::string features;
    std::string selectors;
    for (int index = 0; index < 127; ++index) {
        const std::string name{'A', static_cast<char>('A' + index / 26),
                                    static_cast<char>('A' + index % 26), '0'};
        if (!features.empty()) {
            features += ',';
        }
        features += name;
        if (index < 32) { selectors += '+' + name; }
    }
    features += ",A0Z9";
    update(*match, features);
    route(selectors, {match.get()});
    const auto description = "BINF " + match->sid + " DEFeatureDescription";
    match->send(description);
    expect_all(peers, description);
    route("-TCP4+A0Z9+AAA0", {match.get()});
    route("+A0Z8", {});
    for (const auto& invalid : {std::string("+ZZZ9+ZZZ9"), std::string("+ZZZ9-ZZZ9"),
                                std::string("-ZZZ9-ZZZ9"), selectors + "+ZZZ9"}) {
        source->send("FSCH " + source->sid + ' ' + invalid + " ANFeaturePrivate TOFeatureInvalid");
        expect_line(*source, R"(ISTA 100 Invalid\ssearch\squery FCFSCH)");
        barrier();
    }
    route("+AAA0", {match.get()}, " TOFeatureInvalid");
    source->send("FSCH " + source->sid + " +AAA0 ANFeaturePrivate TOFeatureInvalid");
    expect_line(*source, R"(ISTA 100 Search\stoken\salready\sactive FCFSCH)");
    barrier();
    waiting->send("FSCH " + waiting->sid + " +AAA0 ANFeaturePrivate");
    expect_closed_with(*waiting, "ISTA 244 ");
    require(hub.status().at("chat") == before, "Search traffic changed chat counters");

    match->send("BINF " + match->sid + " SUADC0,ADC0");
    expect_prefix(*match, "ISTA 243 ");
    expect_prefix(*match, "IQUI " + match->sid + ' ');
    match->expect_eof();
    expect_all({source.get(), excluded.get(), empty.get()}, "IQUI " + match->sid);
    source->send("FSCH " + excluded->sid + " +AAA0 ANFeaturePrivate");
    expect_closed_with(*source, "ISTA 240 ");
    expect_all({excluded.get(), empty.get()}, "IQUI " + source->sid);
    expect_private(hub, {"FeaturePrivate", "FeatureInvalid"});
}
} // namespace

int main(int argc, char** argv) {
    return search_process_test::run(argc, argv, dynamic_features);
}
