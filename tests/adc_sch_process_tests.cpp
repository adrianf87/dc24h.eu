#include "adc_process_test_hub.hpp"

#include <iostream>
#include <sstream>

namespace {
using namespace process_test;

const std::string test_tth = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";

struct SearchFixture {
    SearchFixture(const std::string& binary, const std::string& openssl, bool encrypted)
        : hub(binary, openssl, "dc24h-sch",
              {.api = true, .log_connections = true, .log_chat = true,
               .extra_sections = "[security]\nmax_frames_per_second=10000\n[search]\nquery_rate=10000\nquery_burst=10000\n"}),
          source(hub.connect(encrypted)), observer(hub.connect()) {
        source->login("SchSource", 1);
        observer->login("SchObserver", 2);
        expect_prefix(*source, "BINF " + observer->sid + ' ');
    }

    void fence() {
        const auto frame = "BSTA " + source->sid + " 000 SchFence";
        source->send(frame);
        expect_line(*source, frame);
        expect_line(*observer, frame);
    }

    AdcHub hub;
    std::unique_ptr<AdcPeer> source;
    std::unique_ptr<AdcPeer> observer;
};

void search_and_transfer(const std::string& binary, const std::string& openssl, bool encrypted) {
    SearchFixture fixture(binary, openssl, encrypted);
    auto& source = *fixture.source;
    auto& observer = *fixture.observer;
    const std::string challenge = "Stage1OpaqueSearchToken";
    const auto query = "DSCH " + source.sid + ' ' + observer.sid + " ANStage1Search TR" + test_tth + " TO" + challenge;
    source.send(query);
    expect_line(observer, query);
    const auto reply = "DRES " + observer.sid + ' ' + source.sid + " FN/stage1.txt SI12 TR" + test_tth + " TO" + challenge;
    observer.send(reply);
    expect_line(source, reply);
    fixture.fence();

    const auto ctm = "DCTM " + source.sid + ' ' + observer.sid + " ADCS/1.0 1515 Stage1PrivateConnection";
    source.send(ctm);
    expect_prefix(source, R"(ISTA 100 CTM\ssender\sis\snot\sTCP\sactive)");
    fixture.fence();
    const auto update = "BINF " + source.sid + " SUTCP4 I4127.0.0.1";
    source.send(update);
    expect_line(source, update);
    expect_line(observer, update);
    source.send(ctm);
    expect_line(observer, ctm);
    fixture.fence();
    source.send("DCTM " + source.sid + " ZZZZ ADCS/1.0 1515 Stage1PrivateConnection");
    expect_prefix(source, "ISTA 140 ");
    fixture.fence();
    expect_private_values_absent(fixture.hub.stop(), {challenge, test_tth, "Stage1PrivateConnection", fixture.hub.secret});
}

std::string repeat_field(std::string_view field, unsigned count) {
    std::string fields;
    for (unsigned index = 0; index < count; ++index) {
        fields += field;
    }
    return fields;
}

void validation_recovery_and_privacy(const std::string& binary, const std::string& openssl, bool encrypted) {
    SearchFixture fixture(binary, openssl, encrypted);
    auto& source = *fixture.source;
    auto& observer = *fixture.observer;
    const auto before = fixture.hub.status().at("chat");
    const auto zero_root = "TR" + std::string(39, 'A');
    const std::vector<std::string> valid{
        "ANSchPrivateSecret ANlinux NOgentoo EXISO EXIMG GE0 LE9223372036854775807 EQ0 TY01 TOtoken XXfuture XX",
        R"(ANSchPrivateSecret\sŻółw\s😀 TOtoken\sŻółw)", "EXiso GE0 TY2", "EXiso", "NOtmp",
        "GE0", "LE0", "EQ0", "TY1", "TY2", R"(EXŻÓŁW GE0 LE1 TOextension\sŻółw)",
        zero_root, "ANSchPrivateSecret " + zero_root, "TR" + test_tth,
        "TR" + test_tth + " ANSchPrivateSecret EXiso GE0 LE1 EQ0 TY1", "ANx" + repeat_field(" EXiso", 20)
    };
    for (const std::string_view kind : {"BSCH", "FSCH", "DSCH", "ESCH"}) {
        auto header = std::string(kind) + ' ' + source.sid;
        if (kind == "DSCH" || kind == "ESCH") {
            header += ' ' + observer.sid;
        } else if (kind == "FSCH") {
            header += " +TCP4-UDP4";
        }
        for (const auto& fields : valid) {
            auto frame = header;
            if (kind == "BSCH") {
                frame += ' ' + fields;
            } else {
                std::istringstream input(fields);
                for (std::string field; input >> field;) {
                    if (!field.starts_with("TO")) {
                        frame += ' ' + field;
                    }
                }
            }
            const auto wire = frame + '\n';
            source.write(std::string_view(wire).substr(0, 7));
            source.write(std::string_view(wire).substr(7));
            if (kind == "BSCH" || kind == "ESCH") {
                expect_line(source, frame);
            }
            if (kind != "FSCH") {
                expect_line(observer, frame);
            }
            fixture.fence();
        }
    }

    const std::vector<std::string> invalid{
        "AN", R"(AN\s)", R"(ANbad\ntext)", "ANx NO", "ANx EX.iso", "ANx EXa/b", "ANx GE-1", "ANx LE+1",
        "ANx EQ9223372036854775808", "ANx GE2 LE1", "ANx TY0", "ANx TY3", "ANx TY1 TY1", "ANx TO", "ANx TOa TOb",
        "ANx TRinvalid", "TR" + test_tth + " TR" + test_tth, "TR" + test_tth + '=',
        "TRlwpnacqdbzryxw3vhjvcj64qbznghohhhzwclnq", "TR" + std::string(38, 'A') + 'B', "AN" + std::string(257, 'x'),
        "ANx" + repeat_field(" NOx", 32), "ANx" + repeat_field(" EXiso", 21),
        "ANx XX" + std::string(4092, 'x'), "ANx TO" + std::string(129, 'x')
    };
    const auto broadcast = "BSCH " + source.sid;
    for (const auto& fields : invalid) {
        source.send(broadcast + ' ' + fields);
        expect_line(source, R"(ISTA 100 Invalid\ssearch\squery FCBSCH)");
        require(!source.has_buffered_input(), "Extra data followed invalid search status");
        fixture.fence();
    }
    source.send("FSCH " + source.sid + " +TCP4-TCP4 ANx");
    expect_line(source, R"(ISTA 100 Invalid\ssearch\squery FCFSCH)");
    fixture.fence();
    for (const auto fields : {"", " XXSchPrivateSecret", " TOPrivateSchToken XXopaque"}) {
        source.send(broadcast + fields);
        fixture.fence(); // No search criterion means no response or fanout.
    }
    for (const auto fields : {R"(ANbad\q)", "ANe\xcc\x81", "AN\xff"}) {
        source.send(broadcast + ' ' + fields);
        fixture.fence();
    }
    require(fixture.hub.status().at("chat") == before, "SCH changed chat statistics");
    auto waiting = fixture.hub.connect();
    waiting->handshake();
    waiting->send("BSCH " + waiting->sid + " GEbad");
    require(waiting->drain_until_closed().starts_with("ISTA 244 "), "Expected login-stage SCH rejection");
    source.send("BSCH " + observer.sid + " GEbad");
    const auto terminal = source.drain_until_closed();
    require(terminal.starts_with("ISTA 240 "), "Expected mismatched SCH sender rejection");
    expect_private_values_absent(terminal, {"GEbad"});
    expect_line(observer, "IQUI " + source.sid);
    expect_private_values_absent(fixture.hub.status().dump(), {"SchPrivateSecret", "PrivateSchToken", test_tth});
    expect_private_values_absent(fixture.hub.stop(), {"SchPrivateSecret", "PrivateSchToken", "GEbad", test_tth, fixture.hub.secret});
}
void sudp_transport_boundary(const std::string& binary, const std::string& openssl) {
    SearchFixture fixture(binary, openssl, true);
    auto secure = fixture.hub.connect(true);
    secure->login("SecureRecipient", 3);
    const auto& source = fixture.source;
    const auto& plain = fixture.observer;
    expect_prefix(*source, "BINF " + secure->sid + ' ');
    expect_prefix(*plain, "BINF " + secure->sid + ' ');

    const auto presence = [&](const std::unique_ptr<AdcPeer>& peer, const std::string& fields) {
        const auto update = "BINF " + peer->sid + ' ' + fields;
        peer->send(update);
        for (auto* receiver : {source.get(), plain.get(), secure.get()}) {
            expect_line(*receiver, update);
        }
    };
    // ncdc can send KY over ADCS without announcing SUDP in SUP or INF.
    presence(plain, "SUSUD1,SUDP");

    const std::string fixture_key = "JBSWY3DPEHPK3PXPJBSWY3DPEA";
    const auto search = "BSCH " + source->sid + " ANPrivateSearch";
    plain->send("BSCH " + plain->sid + " ANPrivateSearch KY" + fixture_key);
    expect_line(*plain, R"(ISTA 125 SUDP\ssearch\srequires\sADCS FCBSCH)");

    const auto direct = [&](const AdcPeer& recipient) {
        return "DSCH " + source->sid + ' ' + recipient.sid + " ANPrivateSearch";
    };
    for (auto* peer : {plain.get(), secure.get()}) {
        source->send(direct(*peer) + " KY" + fixture_key);
        expect_line(*peer, direct(*peer));
    }
    presence(secure, "SUSUD1");

    source->send(search + " KY" + fixture_key);
    expect_line(*secure, search + " KY" + fixture_key);
    expect_line(*plain, search);
    expect_line(*source, search);

    source->send(direct(*secure) + " KY" + fixture_key);
    expect_line(*secure, direct(*secure) + " KY" + fixture_key);
    const auto required = "FSCH " + source->sid + " +SUD1 ANPrivateSearch KY" + fixture_key;
    source->send(required);
    expect_line(*secure, required);

    // Every receiver sees the next ordinary frame in order. A plaintext peer
    // must not see the feature broadcast, even when it claims support.
    const auto base = "BSCH " + source->sid + " ANOrdinarySearch";
    source->send(base);
    for (auto* receiver : {source.get(), plain.get(), secure.get()}) {
        expect_line(*receiver, base);
    }

    for (const auto& parameters : {std::string("KYshort"), "KY" + fixture_key + " KY" + fixture_key,
                                   "KY" + fixture_key.substr(0, 25) + 'B'}) {
        source->send("BSCH " + source->sid + " ANPrivateSearch " + parameters);
        expect_line(*source, R"(ISTA 100 Invalid\ssearch\squery FCBSCH)");
    }
    expect_private_values_absent(fixture.hub.status().dump(), {fixture_key, "PrivateSearch"});
    expect_private_values_absent(fixture.hub.stop(), {fixture_key, "PrivateSearch"});
}

void sega_compatibility(const std::string& binary, const std::string& openssl) {
    SearchFixture fixture(binary, openssl, true);
    auto grouped = fixture.hub.connect(true);
    grouped->login("GroupedRecipient", 3);
    auto& source = *fixture.source;
    auto& plain = *fixture.observer;
    expect_prefix(source, "BINF " + grouped->sid + ' ');
    expect_prefix(plain, "BINF " + grouped->sid + ' ');
    const auto advertise = "BINF " + grouped->sid + " SUSEGA,SUD1";
    grouped->send(advertise);
    for (auto* peer : {&source, &plain, grouped.get()}) { expect_line(*peer, advertise); }

    const std::string key = "JBSWY3DPEHPK3PXPJBSWY3DPEA";
    const std::string extensions = " EXape EXflac EXm4a EXmid EXmpc EXogg EXopus EXra EXwav EXwma";
    const auto base_search = "BSCH " + source.sid + " ANPrivateMusic TOGroupedBroadcast";
    const auto compressed = base_search + " GR1 RXMP3 EXopus KY" + key;
    source.send(compressed);
    expect_line(*grouped, compressed);
    expect_line(source, base_search + extensions);
    expect_line(plain, base_search + extensions);

    const auto paired = "FSCH " + source.sid;
    const std::string criteria = " ANPrivateMusic TOPairedToken NT1700000000";
    const auto first = paired + " +SEGA" + criteria + " GR1 RXMP3 EXopus";
    const auto second = paired + " -SEGA" + criteria + extensions + " EXaac";
    source.send(first);
    expect_line(*grouped, first);
    source.send(paired + " -SEGA ANPrivateMusic TOPairedToken NT1800000000" + extensions);
    expect_line(source, R"(ISTA 100 Search\stoken\salready\sactive FCFSCH)");
    source.send(second);
    expect_line(source, second);
    expect_line(plain, second);
    source.send(second);
    expect_line(source, R"(ISTA 100 Search\stoken\salready\sactive FCFSCH)");

    for (auto* peer : {&plain, grouped.get()}) {
        const auto reply = "DRES " + peer->sid + ' ' + source.sid + " FN/music.flac SI1 TR" + test_tth + " TOPairedToken";
        peer->send(reply);
        expect_line(source, reply);
    }
    const auto fence = "BSTA " + source.sid + " 000 SegaFence";
    source.send(fence);
    for (auto* peer : {&source, &plain, grouped.get()}) { expect_line(*peer, fence); }
    expect_private_values_absent(fixture.hub.status().dump(), {key, "PrivateMusic", "PairedToken"});
    expect_private_values_absent(fixture.hub.stop(), {key, "PrivateMusic", "PairedToken"});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        for (const bool encrypted : {false, true}) {
            std::cout << (encrypted ? "ADCS" : "ADC") << " search and transfer" << std::endl;
            search_and_transfer(argv[1], argv[2], encrypted);
            std::cout << (encrypted ? "ADCS" : "ADC") << " search validation" << std::endl;
            validation_recovery_and_privacy(argv[1], argv[2], encrypted);
        }
        sudp_transport_boundary(argv[1], argv[2]);
        sega_compatibility(argv[1], argv[2]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
