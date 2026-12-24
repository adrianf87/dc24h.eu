#include "adc_process_test_hub.hpp"

#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>

#ifndef DC24H_SOURCE_DIR
#error "DC24H_SOURCE_DIR is required"
#endif

namespace {
using namespace process_test;

struct CatalogRow {
    std::string source;
    std::string translation;
};

std::string read_text(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read " + path.string());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

std::vector<CatalogRow> load_catalog(const fs::path& path) {
    const auto bytes = read_text(path);
    require(!bytes.empty() && bytes.back() == '\n', path.string() + " must end with a newline");
    require(bytes.find('\r') == std::string::npos, path.string() + " must use LF line endings");
    std::vector<CatalogRow> rows;
    std::set<std::string> seen;
    std::istringstream input(bytes);
    std::string line;
    bool header = true;
    while (std::getline(input, line)) {
        if (line.empty() || line.starts_with('#')) {
            require(header, path.string() + " has a comment after catalog entries");
            continue;
        }
        header = false;
        const auto tab = line.find('\t');
        require(tab != std::string::npos && tab > 0 && tab + 1 < line.size() && line.find('\t', tab + 1) == std::string::npos,
                path.string() + " has an invalid catalog row");
        CatalogRow row{line.substr(0, tab), line.substr(tab + 1)};
        require(row.source.size() <= 512 && row.translation.size() <= 512, path.string() + " exceeds the catalog field limit");
        require(seen.insert(row.source).second, path.string() + " repeats " + row.source);
        rows.push_back(std::move(row));
    }
    require(!rows.empty(), path.string() + " is empty");
    return rows;
}

std::string escape_adc(std::string_view text) {
    std::string wire;
    for (const char byte : text) {
        if (byte == ' ') {
            wire += R"(\s)";
        } else if (byte == '\\') {
            wire += R"(\\)";
        } else {
            wire += byte;
        }
    }
    return wire;
}

void check_catalogs(const fs::path& root) {
    const auto us = load_catalog(root / "languages/us/messages.tsv");
    const auto pl = load_catalog(root / "languages/pl/messages.tsv");
    require(us.size() == pl.size(), "US and PL catalogs have different entry counts");
    std::map<std::string, std::string> polish;
    for (std::size_t index = 0; index < us.size(); ++index) {
        require(us[index].source == pl[index].source, "US and PL catalogs differ in key order");
        require(us[index].translation == us[index].source, "US catalog changed the English wire text");
        require(pl[index].source.find("<user-login>") == std::string::npos ||
                    pl[index].translation.find("<user-login>") != std::string::npos,
                "PL catalog dropped <user-login>");
        require(pl[index].source.find("<hub-name>") == std::string::npos ||
                    pl[index].translation.find("<hub-name>") != std::string::npos,
                "PL catalog dropped <hub-name>");
        polish.emplace(pl[index].source, pl[index].translation);
    }
    const char* required[] = {
        "Invalid connection state",
        "Protocol error",
        "CTM recipient unavailable",
        "RCM recipient unavailable",
        "CTM sender is not TCP active",
        "RCM requires passive sender and active recipient",
        "Invalid connection request",
        "Connection operation is disabled",
        "Connection operation not permitted",
        "Connection protocol not permitted",
        "Connection request rate limit exceeded",
        "Status recipient unavailable",
    };
    for (const auto* text : required) {
        const auto found = polish.find(text);
        require(found != polish.end(), std::string("Catalog is missing ") + text);
        require(found->second != text, std::string("PL catalog left English text for ") + text);
    }
}

void write_language_hub(const fs::path& directory, const fs::path& root, std::string_view language) {
    fs::create_directories(directory / "language/us");
    fs::create_directories(directory / "language/pl");
    write_private_file(directory / "language/us/messages.tsv", read_text(root / "languages/us/messages.tsv"));
    write_private_file(directory / "language/pl/messages.tsv", read_text(root / "languages/pl/messages.tsv"));
    write_private_file(directory / "hub-profile.ini",
                       "name=dc24h.eu\ndescription=Direct Connect hub\ntopic=\nlanguage=" + std::string(language) + '\n');
}

std::unique_ptr<AdcPeer> login_peer(AdcHub& hub, std::string_view nick, unsigned seed, bool tcp) {
    auto peer = hub.connect(false);
    peer->handshake();
    auto identity = peer->identity(std::string(nick), adc_identity(seed));
    if (tcp) {
        identity += " SUTCP4";
    }
    peer->send(identity);
    peer->read_roster();
    for (int line = 0; line < 5; ++line) {
        require(!peer->line().empty(), "Missing login summary");
    }
    return peer;
}

void expect_status(AdcPeer& peer, std::string_view code, std::string_view text, std::string_view command) {
    expect_line(peer, "ISTA " + std::string(code) + ' ' + escape_adc(text) + " FC" + std::string(command));
}

void check_live(const char* binary, const char* openssl, const fs::path& root, std::string_view language,
                std::string_view ctm_missing, std::string_view rcm_missing, std::string_view denied,
                std::string_view status_missing) {
    TestDirectory files(std::string("dc24h-language-") + std::string(language));
    write_language_hub(files.path, root, language);
    const auto sections = "[hub]\nprofile_file=" + (files.path / "hub-profile.ini").string() +
                          "\nlanguage_directory=" + (files.path / "language").string() +
                          "\n\n[transfers]\nguest_initiate=off\n";
    AdcHub hub(binary, openssl, std::string("dc24h-conn-lang-") + std::string(language),
               {.api = true, .log_connections = true, .extra_sections = sections});
    auto source = login_peer(hub, "LangUser1", 21, true);
    auto target = login_peer(hub, "LangUser2", 22, false);
    expect_prefix(*source, "BINF " + target->sid + ' ');

    source->send("DCTM " + source->sid + " ZZZZ ADC/1.0 01515 LangSecret");
    expect_status(*source, "140", ctm_missing, "DCTM");

    target->send("DRCM " + target->sid + " ZZZZ ADC/1.0 LangSecret");
    expect_status(*target, "140", rcm_missing, "DRCM");

    source->send("DCTM " + source->sid + ' ' + target->sid + " ADC/1.0 01515 LangSecret");
    expect_status(*source, "125", denied, "DCTM");

    source->send("DSTA " + source->sid + " ZZZZ 142 Missing");
    expect_status(*source, "140", status_missing, "DSTA");

    const auto snapshot = hub.status().dump();
    require(snapshot.find("LangSecret") == std::string::npos, "Private transfer token appeared in status");
    hub.stop();
}

void run(const char* binary, const char* openssl) {
    const fs::path root(DC24H_SOURCE_DIR);
    check_catalogs(root);
    const auto pl = load_catalog(root / "languages/pl/messages.tsv");
    std::map<std::string, std::string> polish;
    for (const auto& row : pl) {
        polish.emplace(row.source, row.translation);
    }
    check_live(binary, openssl, root, "us", "CTM recipient unavailable", "RCM recipient unavailable",
               "Connection operation not permitted", "Status recipient unavailable");
    check_live(binary, openssl, root, "pl", polish.at("CTM recipient unavailable"),
               polish.at("RCM recipient unavailable"), polish.at("Connection operation not permitted"),
               polish.at("Status recipient unavailable"));
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Usage: connection_language_process_tests HUB OPENSSL");
        run(argv[1], argv[2]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
