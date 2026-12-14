#include "search_process_test_support.hpp"

namespace {
using namespace search_process_test;

void transport_boundary(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-search-core", options());
    auto source = hub.connect(encrypted);
    login(*source, "SearchSource", 1, {});
    auto observer = hub.connect();
    login(*observer, "SearchObserver", 2, {source.get()});

    for (const std::string kind : {"BSCH", "FSCH", "DSCH", "ESCH", "DRES"}) {
        auto wire = kind + ' ' + source->sid;
        if (kind == "DSCH" || kind == "ESCH" || kind == "DRES") {
            wire += ' ' + observer->sid;
        }
        if (kind == "FSCH") {
            wire += " +TCP4";
        }
        if (kind == "DRES") {
            source->send(wire + " FNSearchCoreSecret SI1 SL1 TOPrivateSearchToken");
            expect_line(*source, R"(ISTA 100 Invalid\ssearch\sresult FCDRES)");
        } else {
            wire += " ANSearchCoreSecret TOPrivateSearchToken" + kind;
            source->send(wire);
            if (kind == "BSCH" || kind == "ESCH") {
                expect_all({source.get(), observer.get()}, wire);
            } else if (kind == "DSCH") {
                expect_line(*observer, wire);
            }
        }
        fence(*source, "SearchFence", {source.get(), observer.get()});
    }

    auto waiting = hub.connect();
    waiting->handshake();
    waiting->send("BSCH " + waiting->sid + " ANSearchCoreSecret");
    expect_closed_with(*waiting, "ISTA 244 ");
    const auto chat = "BMSG " + source->sid + " ChatStillWorks";
    source->send(chat);
    expect_all({source.get(), observer.get()}, chat);
    source->send("BSCH " + observer->sid + " ANSearchCoreSecretForged");
    expect_closed_with(*source, "ISTA 240 ");
    expect_line(*observer, "IQUI " + source->sid);

    const auto search = hub.status().at("search");
    require(search.size() == 2 && search.contains("statistics") && search.contains("configuration"),
            "Unexpected search status fields");
    require(search.at("statistics").at("queries_received") == 6, "Unexpected query count");
    require(search.at("statistics").at("results_received") == 1, "Unexpected result count");
    expect_private(hub, {"SearchCoreSecret", "PrivateSearchToken"});
}
} // namespace

int main(int argc, char** argv) {
    return search_process_test::run(argc, argv, transport_boundary);
}
