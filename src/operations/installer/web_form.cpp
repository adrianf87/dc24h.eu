#include "web_form.hpp"

#include "dc24h/text/public_text.hpp"
#include "support.hpp"
#include "upgrade.hpp"

#include <utf8proc.h>

#include <algorithm>
#include <charconv>
#include <fstream>
#include <regex>
#include <set>

namespace dc24h::installer {
namespace {
using nlohmann::json;
using upgrade::require;
using std::string;
using std::string_view;

const std::regex host_syntax("[A-Za-z0-9][A-Za-z0-9.-]{0,252}");

bool contains(std::initializer_list<string_view> choices, string_view value) {
    return std::ranges::find(choices, value) != choices.end();
}

bool whitespace(utf8proc_int32_t cp) {
    const auto category = utf8proc_category(cp);
    return category == UTF8PROC_CATEGORY_ZS || category == UTF8PROC_CATEGORY_ZL ||
           category == UTF8PROC_CATEGORY_ZP || (cp >= 9 && cp <= 13) || (cp >= 28 && cp <= 31) || cp == 0x85;
}

template <typename Callback>
std::size_t codepoints(string_view value, Callback visit) {
    const auto* bytes = reinterpret_cast<const utf8proc_uint8_t*>(value.data());
    std::size_t count = 0;
    for (std::size_t index = 0; index < value.size(); ++count) {
        utf8proc_int32_t cp{};
        const auto size = utf8proc_iterate(bytes + index, static_cast<utf8proc_ssize_t>(value.size() - index), &cp);
        require(size > 0, "Nieprawidłowy formularz");
        const auto next = index + static_cast<std::size_t>(size);
        visit(cp, index, next);
        index = next;
    }
    return count;
}

string trim(string_view value) {
    auto first = value.size(), last = value.size();
    codepoints(value, [&](auto cp, auto start, auto end) {
        if (!whitespace(cp)) {
            first = std::min(first, start);
            last = end;
        }
    });
    return string(value.substr(first, last - first));
}

string lowercase(string value) {
    std::ranges::transform(value, value.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return value;
}

bool valid_password(const string& value, std::size_t minimum = 0) {
    if (value.size() > 1024) {
        return false;
    }
    bool printable = true;
    std::set<utf8proc_int32_t> distinct;
    const auto size = codepoints(value, [&](auto cp, auto, auto) {
        printable = printable && cp >= 32 && cp != 127;
        distinct.insert(cp);
    });
    static const std::regex placeholder(
        "(?:password|administrator|admin|root|changeme|replace|secret|example|placeholder|1234|qwerty|test)[0-9!@#$._-]*",
        std::regex::icase);
    return printable && (minimum == 0 || (size >= minimum && value == trim(value) &&
           distinct.size() >= 8 && !std::regex_match(value, placeholder)));
}

bool valid_port(const string& value) {
    if (value.empty() || value.front() < '1' || value.front() > '9' || value.size() > 5) {
        return false;
    }
    unsigned number{};
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, number);
    return result.ec == std::errc{} && result.ptr == end && number <= 65535;
}

bool valid_email(const string& value) {
    static const std::regex mailbox(
        R"([a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)", std::regex::icase);
    return value.size() <= 254 && value.find("..") == value.npos && std::regex_match(value, mailbox);
}

json database(const json& values, string_view prefix) {
    const auto read = [&](string key, auto predicate) {
        key.insert(0, prefix);
        const auto value = values.value(key, "");
        require(predicate(value), "Nieprawidłowe pole bazy danych " + key);
        return value;
    };
    static const std::regex identifier("[a-z][a-z0-9_]{0,26}");
    static const std::regex local(R"(/run/(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_.-]+\.sock)");
    const auto name = read("db_name", [&](const auto& value) {
        return std::regex_match(value, identifier) &&
            !contains({"mysql", "sys", "information_schema", "performance_schema", "dc24h_stage4_test"}, value);
    });
    const auto host = read("db_host", [](const auto& value) { return std::regex_match(value, host_syntax); });
    const auto port = read("db_port", valid_port);
    const auto user = read("db_user", [&](const auto& value) {
        return std::regex_match(value, identifier) && !contains({"root", "mysql", "mariadb", "admin"}, value);
    });
    const auto password = read("db_password", [](const auto& value) { return !value.empty() && valid_password(value); });
    const auto socket = read("db_socket", [](const auto& value) { return value.empty() || std::regex_match(value, local); });
    return {{"name", name}, {"host", host}, {"port", port}, {"user", user}, {"password", password},
            {"socket", socket.empty() ? json(nullptr) : json(socket)}};
}

string password(const json& values, const char* field, std::size_t minimum, string_view label) {
    const auto value = values.value(field, "");
    require(valid_password(value, minimum), "Hasło " + string(label) + " musi mieć co najmniej " +
        std::to_string(minimum) + " znaków i osiem różnych znaków");
    return value;
}

void configure_smtp(const json& values, json& result) {
    const auto secret = password(values, "smtp_password", 12, "SMTP");
    const auto host = values.value("smtp_host", "");
    const auto user = trim(values.value("smtp_user", ""));
    const auto port = values.value("smtp_port", "");
    const auto starttls = values.value("smtp_starttls", "");
    require(contains({"true", "false"}, starttls), "Wybierz prawidłową opcję smtp_starttls");
    static const std::regex smtp_user("[a-zA-Z0-9@._+%-]{1,254}");
    require(std::regex_match(host, host_syntax) && valid_port(port) && std::regex_match(user, smtp_user),
            "Sprawdź dane serwera SMTP");
    auto from = trim(values.value("smtp_from", ""));
    if (from.empty()) {
        from = user;
    }
    require(valid_email(from), "Podaj adres nadawcy SMTP, jeżeli login SMTP nie jest adresem e-mail");
    result["smtp_password"] = secret;
    result["smtp"] = {{"SMTP_HOST", host}, {"SMTP_USERNAME", user}, {"SMTP_FROM", from},
                      {"SMTP_PORT", port}, {"SMTP_STARTTLS", starttls}};
}

string domain(const json& values, const char* field) {
    const auto name = lowercase(trim(values.value(field, "")));
    static const std::regex dns(R"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)");
    require(name.size() <= 253 && std::regex_match(name, dns), "Wpisz prawidłową domenę");
    return name;
}

void certificate(const json& values, json& result, const string& type) {
    auto directory = trim(values.value(type + "_cert_dir", ""));
    auto mode = values.value(type + "_cert_mode", "auto");
    require(contains({"auto", "custom", "letsencrypt"}, mode), "Wybierz prawidłowe źródło certyfikatu");
    const std::filesystem::path path(directory);
    static const std::regex absolute("/[A-Za-z0-9._/-]+");
    require(directory.empty() || (std::regex_match(directory, absolute) &&
            std::ranges::find(path, std::filesystem::path("..")) == path.end()),
            "Katalog certyfikatu musi mieć ścieżkę bezwzględną");
    result[type + "_certificate_directory"] = std::move(directory);
    result[type + "_certificate_mode"] = std::move(mode);
}

void configure_owner(const json& values, json& result, const json& plan, const std::filesystem::path& release) {
    result["smtp_password"] = "";
    result["smtp"] = json::object();
    result["owner_adc_password"] = "";
    const auto& target_password = result.at("target").at("password");
    if (result.at("action") == "upgrade" && result.at("database_mode") != "fresh") {
        result["web_owner"] = plan.at("webadmin_owner");
        result["previous_hub_owner"] = plan.at("hub_owner");
        result["owner_password"] = "";
        result["owner_email"] = "";
        const auto mode = values.value("smtp_mode", "keep");
        require(contains({"keep", "replace"}, mode), "Wybierz prawidłowy tryb SMTP");
        if (mode == "replace") {
            std::ifstream input(release / "webadmin/server/stage4-bootstrap-config.ts");
            const string text{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
            require(text.find("\"SMTP_REPLACE\"") != text.npos,
                    "Wybrana wersja nie obsługuje zmiany SMTP podczas aktualizacji");
            configure_smtp(values, result);
            require(result.at("smtp_password") != target_password &&
                    result.at("smtp_password") != result.at("source").at("password"), "Użyj różnych haseł SMTP i MariaDB");
        }
        return;
    }
    for (const auto* key : {"shared_owner", "hub_owner", "hub_password", "owner_cid"}) {
        require(!values.contains(key), "Użyj aktualnego formularza z jednym kontem Ownera");
    }
    const auto owner = values.value("web_owner", "");
    static const std::regex login("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}");
    require(std::regex_match(owner, login) && lowercase(owner) != "guest", "Wpisz prawidłowy login");
    result["web_owner"] = owner;
    result["previous_hub_owner"] = nullptr;
    result["owner_password"] = password(values, "web_password", 15, "Ownera");
    const bool separate_adc = release_features(release).at("owner_adc_password") == true;
    if (separate_adc) {
        result["owner_adc_password"] = password(values, "owner_adc_password", 15, "ADCS");
    }
    result["owner_email"] = lowercase(values.value("owner_email", ""));
    require(valid_email(result.at("owner_email").get<std::string>()), "Wpisz poprawny adres e-mail Ownera");
    configure_smtp(values, result);
    require(result.at("owner_password") != result.at("smtp_password") && result.at("owner_password") != target_password &&
            result.at("smtp_password") != target_password, "Użyj różnych haseł dla Ownera, SMTP i MariaDB");
    const auto& adc = result.at("owner_adc_password");
    require(!separate_adc || (adc != result.at("owner_password") && adc != result.at("smtp_password") && adc != target_password),
            "Użyj osobnego hasła do ADCS");
}
} // namespace

json web_form(const json& context, const json& values) {
    require(values.is_object() && values.size() <= 36, "Nieprawidłowy formularz");
    for (const auto& value : values) {
        require(value.is_string() && codepoints(value.get_ref<const string&>(), [](auto...) {}) <= 1024,
                "Nieprawidłowy formularz");
    }
    const auto choice = [&](const char* name, std::initializer_list<string_view> choices) {
        const auto value = values.value(name, "");
        require(contains(choices, value), "Wybierz prawidłową opcję " + string(name));
        return value;
    };
    const auto action = choice("action", {"new", "upgrade"});
    const auto target = database(values, "");
    const auto& installed = context.at("installed");
    const auto& releases = context.at("releases");
    require(releases.is_array() && !releases.empty(), "Instalator nie ma dostępnych wydań");
    json plan;
    json source;
    auto selected = releases.front();
    string mode = "fresh";
    if (action == "upgrade") {
        require(installed.is_object() && installed.contains("plan"), "Aktualizacja wymaga instalacji zapisanej na tym serwerze");
        const auto version = values.value("release", "");
        const auto found = std::ranges::find_if(releases, [&](const auto& item) { return item.at("version") == version; });
        require(found != releases.end(), "Wybierz prawidłową opcję release");
        selected = *found;
        plan = installed.at("plan");
        mode = choice("database_mode", {"same", "copy", "fresh"});
        source = mode == "same" ? target : database(values, "old_");
        require(source.at("name") == plan.at("database"), "Wskaż bazę starej instalacji");
    }
    const auto domain_mode = choice("domain_mode", {"keep", "shared", "split"});
    json web_domain = context.at("domain");
    json hub_domain = web_domain;
    if (domain_mode == "keep" && action == "upgrade") {
        web_domain = plan.at("webadmin").at("domain");
        hub_domain = plan.at("hub").at("domain");
    } else if (domain_mode != "keep") {
        web_domain = domain(values, "web_domain");
        hub_domain = domain_mode == "shared" ? web_domain : json(domain(values, "hub_domain"));
    }

    const auto requested = trim(values.value("hub_home", ""));
    const std::filesystem::path checkout(selected.at("source").get<std::string>());
    string hub_name = "dc24h.eu";
    json home;
    if (action == "upgrade") {
        home = plan.value("hub_home", json(nullptr));
        require(requested.empty() || home == requested, "Aktualizacja używa katalogu zapisanego podczas instalacji");
        require(home.is_null() || release_features(checkout).at("home") == true,
                "Wybrana wersja nie obsługuje zapisanego katalogu domowego huba");
    } else {
        hub_name = values.value("hub_name", "");
        if (hub_name.empty()) {
            hub_name = default_hub_name(hub_domain.get<std::string>());
        }
        require(text::valid_hub_name(hub_name), "Podaj nazwę huba w UTF-8 o długości do 64 bajtów");
        home = requested.empty() ? default_hub_home(hub_name) : requested;
        require(valid_hub_home(home.get<std::string>()), "Podaj bezwzględną ścieżkę do katalogu domowego huba");
    }

    json result{{"action", action}, {"database_mode", mode}, {"release", selected.at("version")},
        {"target", target}, {"source", source}, {"web_domain", web_domain}, {"hub_domain", hub_domain},
        {"hub_name", hub_name}, {"hub_home", home}};
    certificate(values, result, "web");
    certificate(values, result, "hub");
    configure_owner(values, result, plan, checkout);
    return result;
}
} // namespace dc24h::installer
