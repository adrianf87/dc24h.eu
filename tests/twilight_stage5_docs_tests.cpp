#include "beta_test_support.hpp"
#include "process_test_command.hpp"

#include <regex>
#include <set>

namespace {
using namespace beta_test;

constexpr auto guides = {"README.md", "config/README.md", "doc/pl/INSTALLATION.md", "doc/us/INSTALLATION.md",
    "doc/pl/CONFIGURATION.md", "doc/us/CONFIGURATION.md", "doc/pl/API.md", "doc/us/API.md",
    "doc/pl/DATABASE_MIGRATIONS.md", "doc/us/DATABASE_MIGRATIONS.md", "doc/pl/ACCOUNT_REPOSITORY.md",
    "doc/us/ACCOUNT_REPOSITORY.md", "doc/pl/ADCS_TLS.md", "doc/us/ADCS_TLS.md", "doc/pl/LOGGING.md",
    "doc/us/LOGGING.md", "doc/pl/NETWORK.md", "doc/pl/WEBADMIN.md", "doc/us/WEBADMIN.md"};
constexpr auto headings = {"doc/README.md", "doc/pl/README.md", "doc/us/README.md", "webadmin/README.md"};
constexpr auto stage_docs = {"doc/pl/DC24H_STAGE_V.md", "doc/us/DC24H_STAGE_V.md"};
constexpr auto migration_docs = {"doc/pl/REBRAND_MIGRATION.md", "doc/us/REBRAND_MIGRATION.md"};
const std::regex links(R"(\]\(([^)]+)\))");

void check_docs(const fs::path& root, const std::function<std::string(const char*)>& read) {
    const std::regex legacy(R"((?:\./|\.\./)build/dc24h-twilight\b)");
    for (const auto* path : guides) {
        require(!std::regex_search(read(path), legacy), "Old build artifact in current documentation: " + std::string(path));
    }
    for (const auto* path : headings) {
        const auto text = read(path);
        contains(std::string_view(text).substr(0, text.find('\n')), "dc24h.eu");
    }
    for (const auto* path : {"doc/us/INSTALLATION.md", "doc/pl/INSTALLATION.md"}) {
        const auto text = read(path);
        for (const auto* phrase : {"git clone --branch main https://github.com/adrianf87/dc24h.eu.git",
                                   "cd dc24h.eu", "./build/dc24h --"}) {
            contains(text, phrase);
        }
        excludes(text, "git clone --branch main https://github.com/adrianf87/dc24h.eu-high-starter.git");
    }
    const auto landing = read("README.md");
    const auto early = std::string_view(landing).substr(0, landing.find("<summary>Beta</summary>"));
    for (const auto* phrase : {"High Starter v0.9.20-rc.1 pre-release",
                               "github.com/adrianf87/dc24h.eu/actions/workflows/build.yml",
                               "github.com/adrianf87/dc24h.eu-high-starter/releases/tag/v0.9.20-rc.1"}) {
        contains(early, phrase);
    }
    excludes(early, "Stage V source candidate");
    contains(landing, "<summary>Alpha</summary>");
    const auto changelog = read("CHANGELOG.md");
    constexpr std::string_view section = "## dc24h.eu-twilight rebranding";
    const auto start = changelog.find(section);
    const auto history = std::string_view(changelog).substr(start == changelog.npos ? 0 : start + section.size(), 3000);
    contains(history, "v0.9.20-rc.1");
    contains(history, "No tag");

    for (const auto* path : stage_docs) {
        const auto content = read(path);
        for (const auto* key : {"dc24h.eu-twilight", "dc24h.eu-high-starter", "v0.9.20-rc.1",
                                "Draft PR #9", "rpID", "Origin", "LICENSE", "main"}) {
            contains(content, key);
        }
        require(content.size() <= 20000, "Stage V provenance exception is too large");
        for (std::sregex_iterator match(content.begin(), content.end(), links), end; match != end; ++match) {
            const auto link = (*match)[1].str();
            if (!link.starts_with("https://") && !link.starts_with("http://") && !link.starts_with('#')) {
                const auto target = (root / path).parent_path() / link.substr(0, link.find('#'));
                require(fs::is_regular_file(target), "Broken relative Stage V link: " + target.string());
            }
        }
    }
}

void resolve_local_links(const fs::path& root) {
    std::set<std::string> documents;
    for (const auto list : {guides, headings, stage_docs, migration_docs}) {
        documents.insert(list.begin(), list.end());
    }
    const std::regex scheme(R"(^[A-Za-z][A-Za-z0-9+.-]*:)");
    unsigned checked = 0;
    for (const auto& document : documents) {
        const auto path = root / document;
        const auto text = read_file(path);
        for (std::sregex_iterator match(text.begin(), text.end(), links), end; match != end; ++match) {
            const auto raw = (*match)[1].str();
            const auto first = raw.find_first_not_of(" \t\r\n");
            if (first == raw.npos) {
                continue;
            }
            const auto target = raw.substr(first, raw.find_first_of(" #", first) - first);
            if (target.empty() || target.starts_with("//") || std::regex_search(target, scheme)) {
                continue;
            }
            require(fs::is_regular_file(path.parent_path() / target), "Broken local link in " + document + ": " + raw);
            ++checked;
        }
    }
    require(checked >= 100, "Too few local links checked");
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 2, "Expected the project source directory");
        const fs::path root = argv[1];
        const auto read = [&](const char* path) { return read_file(root / path); };
        check_docs(root, read);
        resolve_local_links(root);

        struct Mutation { std::string_view file, old_text, replacement; };
        for (const Mutation change : {
                 Mutation{"doc/pl/INSTALLATION.md", "dc24h.eu.git", "dc24h.eu-high-starter.git"},
                 {"doc/us/INSTALLATION.md", "./build/dc24h --help", "./build/dc24h-twilight --help"},
                 {"README.md", "./build/dc24h --version", "./build/dc24h-twilight --version"},
                 {"README.md", "High Starter v0.9.20-rc.1 pre-release", "Stage V source candidate"}}) {
            contains(read_file(root / change.file), change.old_text);
            rejects([&] {
                check_docs(root, [&](const char* name) {
                    auto content = read(name);
                    if (name == change.file) {
                        content.replace(content.find(change.old_text), change.old_text.size(), change.replacement);
                    }
                    return content;
                });
            });
        }

        const auto landing = read("README.md");
        contains(landing, "github.com/adrianf87/dc24h.eu-high-starter/issues/242");
        contains(landing, "github.com/adrianf87/dc24h.eu-high-starter/pull/243");
        contains(read("LICENSE").substr(0, 150), "GNU GENERAL PUBLIC LICENSE");
        for (const auto* path : stage_docs) {
            const auto text = read(path);
            for (const auto* phrase : {"/etc/dc24h", "/var/lib/dc24h", "dc24h.eu-twilight — independent C++20 ADC/ADCS hub",
                    "ChatGPT Codex Connector", "Cursor", "All repositories", "direct-connect", "cpp20", "webadmin", "12"}) {
                contains(text, phrase);
            }
            excludes(text, "Coded by ChatGPT (High reasoning level)");
            excludes(text, "remain unverified");
        }
    });
}
