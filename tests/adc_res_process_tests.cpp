#include "adc_process_test_hub.hpp"

#include <iostream>

namespace {
using namespace process_test;

void validation_recovery_and_privacy(const std::string& binary, const std::string& openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-res", {.api = true, .log_connections = true, .log_chat = true,
                                            .extra_sections = "[security]\nmax_frames_per_second=10000\n"});
    auto source = hub.connect(encrypted);
    auto target = hub.connect();
    source->login("ResSource", 1);
    target->login("ResTarget", 2);
    expect_prefix(*source, "BINF " + target->sid + ' ');
    const auto before = hub.status().at("chat");
    const auto query = "DSCH " + target->sid + ' ' + source->sid + " ANResPrivate TOResPrivateToken";
    target->send(query);
    expect_line(*source, query);
    const std::string root = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";
    const auto prefix = "DRES " + source->sid + ' ' + target->sid;

    auto fence = [&] {
        const auto marker = "BSTA " + source->sid + " 000 ResFence";
        source->send(marker);
        expect_line(*source, marker);
        expect_line(*target, marker);
    };
    auto result = [&](const std::string& fields, bool valid,
                      std::source_location where = std::source_location::current()) {
        const auto frame = fields.empty() ? prefix : prefix + ' ' + fields;
        const auto wire = frame + '\n';
        source->write(std::string_view(wire).substr(0, 11));
        source->write(std::string_view(wire).substr(11));
        if (valid) {
            expect_line(*target, frame, where);
        } else {
            expect_line(*source, R"(ISTA 100 Invalid\ssearch\sresult FCDRES)", where);
        }
        fence();
    };

    const auto valid = R"(FN/ResPrivate/Żółw\s😀.txt SI00042 SL-0 TOResPrivateToken TR)" + root;
    result(valid + " XXunknown XXagain", true);
    result("FN/ResPrivate/file SI0 TR" + root, true);
    result("FN/ResPrivate/ SI9223372036854775807 SL9223372036854775807 TOResPrivateToken", true);
    const std::string basic = "FNfile SI0 TR" + root;
    const std::vector<std::string> invalid{
        "", "FNfile SI0", "FNfile TR" + root, "SI0 TR" + root, valid + " SI42", valid + " TOduplicate",
        valid + " SL1", valid + " FNother", valid + " TR" + root, "FN/../file SI0 TR" + root,
        "FNfile SI-1 TR" + root, "FNfile SI9223372036854775808 TR" + root, "FNfile SI0 SL-1 TR" + root,
        "FNfile SI0 SL9223372036854775808 TR" + root, "FNfile SI0 TR" + std::string(38, 'A') + 'B',
        "FN" + std::string(4097, 'x') + " SI0 TR" + root, basic + " TO", basic + " TO" + std::string(129, 'x'),
        R"(FNfile\n SI0 TR)" + root, valid + " XX" + std::string(8192, 'x')
    };
    for (const auto& fields : invalid) {
        result(fields, false);
    }
    source->send("ERES " + source->sid + ' ' + target->sid + ' ' + valid);
    expect_line(*source, R"(ISTA 100 Invalid\ssearch\sresult FCERES)");
    fence();

    // Session state and sender authorization take precedence over payload validation.
    auto waiting = hub.connect();
    waiting->handshake();
    waiting->send("DRES " + waiting->sid + ' ' + target->sid + " FNfile SIbad");
    require(waiting->drain_until_closed().starts_with("ISTA 244 "), "Expected login-stage RES rejection");
    require(hub.status().at("chat") == before, "RES changed chat statistics");
    source->send("DRES " + target->sid + ' ' + source->sid + " FNfile SIbad");
    require(source->drain_until_closed().starts_with("ISTA 240 "), "Expected mismatched RES sender rejection");
    expect_line(*target, "IQUI " + source->sid);
    expect_private_values_absent(hub.status().dump(), {"ResPrivate", root, hub.secret});
    expect_private_values_absent(hub.stop(), {"ResPrivate", root, hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        for (const bool encrypted : {false, true}) {
            std::cout << (encrypted ? "ADCS" : "ADC") << std::endl;
            validation_recovery_and_privacy(argv[1], argv[2], encrypted);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
