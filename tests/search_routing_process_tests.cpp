#include "search_process_test_support.hpp"

namespace {
using namespace search_process_test;

void search_routing(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-search-routing", options(high_frame_budget));
    auto source = hub.connect(encrypted);
    login(*source, "RouteSource", 1, {});
    auto second = hub.connect(!encrypted);
    login(*second, "RouteSecond", 2, {source.get()});
    auto third = hub.connect();
    login(*third, "RouteThird", 3, {source.get(), second.get()});

    const auto broadcast = [&](std::string_view frame) {
        expect_all({source.get(), second.get(), third.get()}, frame);
    };
    const auto update = [&](AdcPeer& peer, std::string_view features) {
        const auto frame = "BINF " + peer.sid + " SU" + std::string(features);
        peer.send(frame);
        broadcast(frame);
    };
    update(*source, "TCP4");
    update(*second, "TCP4");
    update(*third, "UDP4");
    auto waiting = hub.connect();
    waiting->handshake();
    const auto before = hub.status().at("chat");

    const auto barrier = [&] { fence(*source, "RouteFence", {source.get(), second.get(), third.get()}); };
    const auto route = [&](const std::string& frame, std::initializer_list<AdcPeer*> recipients,
                           AdcPeer* origin = nullptr) {
        auto& sender = origin ? *origin : *source;
        sender.write(std::string_view(frame).substr(0, 9));
        sender.write(frame.substr(9) + '\n');
        expect_all(recipients, frame);
        barrier();
    };
    const auto common = R"( ANSearchRoutingPrivate\sŻółw EXISO GE-0 TY01 XXopaque)";
    route("BSCH " + source->sid + common, {source.get(), second.get(), third.get()});
    const auto feature = "FSCH " + source->sid + " +TCP4-UDP4" + common + " TOPrivateFeat";
    route(feature, {source.get(), second.get()});
    route("FSCH " + source->sid + " -TCP4" + common + " TOPrivateNegative", {third.get()});
    route("DSCH " + source->sid + ' ' + second->sid + common + " TOPrivateDirect", {second.get()});
    route("ESCH " + source->sid + ' ' + third->sid + common + " TOPrivateEcho", {source.get(), third.get()});
    route("ESCH " + source->sid + ' ' + source->sid + common + " TOPrivateSelf", {source.get()});
    for (int attempt = 0; attempt < 3; ++attempt) {
        route("FSCH " + source->sid + " +ZZZ0" + common + " TOPrivateEmpty", {});
    }
    route("BSCH " + source->sid + " TR" + tth, {source.get(), second.get(), third.get()});
    source->send(feature);
    expect_line(*source, R"(ISTA 100 Search\stoken\salready\sactive FCFSCH)");
    barrier();
    route("BSCH " + second->sid + common + " TOPrivateFeat", {source.get(), second.get(), third.get()}, second.get());
    for (int index = 0; index < 3; ++index) {
        route("BSCH " + source->sid + common + " TOPrivateCap" + std::to_string(index),
              {source.get(), second.get(), third.get()});
    }
    source->send("BSCH " + source->sid + common + " TOPrivateOverflow");
    expect_line(*source, R"(ISTA 100 Active\ssearch\slimit\sreached FCBSCH)");
    barrier();
    source->send("DSCH " + source->sid + " AAAZ" + common + " TOPrivateMissing");
    expect_line(*source, R"(ISTA 140 Search\srecipient\sunavailable FCDSCH)");
    barrier();
    source->send("BSCH " + source->sid + " TOPrivateOnly");
    barrier();
    waiting->send("BSCH " + waiting->sid + " ANx");
    expect_closed_with(*waiting, "ISTA 244 ");

    const auto old_sid = source->sid;
    source.reset();
    expect_all({second.get(), third.get()}, "IQUI " + old_sid);
    source = hub.connect(encrypted);
    login(*source, "RouteSource", 1, {second.get(), third.get()});
    route("BSCH " + source->sid + common + " TOPrivateFeat", {source.get(), second.get(), third.get()});
    source->send("DRES " + source->sid + ' ' + second->sid + " FNSearchRoutingPrivate SI0 SL1 TOPrivateFeat");
    expect_line(*source, R"(ISTA 100 Invalid\ssearch\sresult FCDRES)");
    barrier();
    require(hub.status().at("chat") == before, "Search traffic changed chat counters");
    source->send("BSCH " + second->sid + " GEbad");
    expect_closed_with(*source, "ISTA 240 ");
    expect_all({second.get(), third.get()}, "IQUI " + source->sid);
    expect_private(hub, {"SearchRoutingPrivate", "PrivateFeat"});
}
} // namespace

int main(int argc, char** argv) {
    return search_process_test::run(argc, argv, search_routing);
}
