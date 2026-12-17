#include "files.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <regex>
#include <set>
#include <sstream>

namespace dc24h::tls_renewal {
namespace {
struct Entries {
    Properties paths, params;
};

void require_acme(bool condition) {
    if (!condition) {
        throw Refused("unsupported_acme");
    }
}

std::string value(const Properties& fields, const std::string& key, std::string fallback = {}) {
    const auto found = fields.find(key);
    return found == fields.end() ? std::move(fallback) : found->second;
}

std::string lower(std::string text) {
    std::ranges::transform(text, text.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return text;
}

Entries parse(std::string contents) {
    // Certbot records a top-level file catalog and a flat renewalparams
    // section. Refuse nested sections and multiline settings where Certbot
    // could interpret a reviewed value differently.
    Entries result;
    std::string section;
    std::set<std::string> seen;
    std::istringstream input(std::move(contents));
    for (std::string line; std::getline(input, line);) {
        line = trim(line);
        if (line.empty() || line.starts_with('#')) {
            continue;
        }
        if (line.starts_with('[')) {
            require_acme(line.ends_with(']') && line.size() > 2 && line.find('[', 1) == line.npos);
            section = line.substr(1, line.size() - 2);
            require_acme(seen.insert(section).second);
            continue;
        }
        const auto equals = line.find('=');
        require_acme(equals != line.npos);
        const auto key = trim(std::string_view(line).substr(0, equals));
        auto text = trim(std::string_view(line).substr(equals + 1));
        require_acme(!key.empty() && text.find('\0') == text.npos);
        if (text.starts_with('"') || text.starts_with('\'')) {
            const auto quote = text.find(text.front(), 1);
            require_acme(quote != text.npos && quote != 1);
            const auto suffix = trim(std::string_view(text).substr(quote + 1));
            require_acme(suffix.empty() || suffix.starts_with('#'));
            text = text.substr(1, quote - 1);
        } else {
            text = trim(std::string_view(text).substr(0, text.find('#')));
        }
        if (section.empty() || section == "renewalparams") {
            auto& target = section.empty() ? result.paths : result.params;
            require_acme(target.emplace(key, text).second);
        }
    }
    return result;
}

std::map<std::string, fs::path> lineage_paths(const Host& host, const Configuration& config) {
    const auto& root = host.letsencrypt;
    const auto live = root / "live" / config.lineage;
    const auto archive = root / "archive" / config.lineage;
    for (const auto& directory : {root, root / "renewal", root / "live", root / "archive", live, archive}) {
        root_directory(directory);
    }
    const auto entries = parse(read_file(root / "renewal" / (config.lineage + ".conf"), 16384));
    static const std::set<std::string> allowed{"account", "authenticator", "server", "key_type", "elliptic_curve",
        "rsa_key_size", "pref_challs", "http01_port", "http01_address", "installer", "reuse_key", "preferred_chain",
        "preferred_profile", "autorenew", "renew_hook", "deploy_hook", "config_dir", "work_dir", "logs_dir"};
    const auto& params = entries.params;
    const auto challenges = value(params, "pref_challs");
    require_acme(std::ranges::all_of(params, [&](const auto& pair) { return allowed.contains(pair.first); }) &&
        value(entries.paths, "archive_dir") == archive && value(params, "server") == host.acme_directory &&
        value(params, "authenticator") == "standalone" && value(params, "installer", "None") == "None" &&
        lower(value(params, "autorenew", "True")) == "true" && lower(value(params, "reuse_key", "False")) == "false" &&
        value(params, "renew_hook", host.hook) == host.hook && value(params, "deploy_hook", host.hook) == host.hook &&
        value(params, "config_dir", root) == root && value(params, "work_dir", host.certbot_work) == host.certbot_work &&
        value(params, "logs_dir", host.certbot_logs) == host.certbot_logs &&
        (challenges == "http-01" || challenges == "http-01,") && value(params, "http01_address") == config.ipv4 &&
        value(params, "http01_port", std::to_string(host.http_port)) == std::to_string(host.http_port));
    std::map<std::string, fs::path> paths;
    std::string generation;
    for (const std::string key : {"cert", "chain", "fullchain", "privkey"}) {
        const auto link = live / (key + ".pem");
        require_acme(value(entries.paths, key) == link && fs::is_symlink(link));
        const auto target = fs::canonical(link);
        const auto filename = target.filename().native();
        const std::regex syntax(key + R"(([1-9][0-9]*)\.pem)");
        std::smatch match;
        require_acme(target.parent_path() == archive && std::regex_match(filename, match, syntax) &&
                     (generation.empty() || generation == match[1]));
        generation = match[1];
        paths.emplace(key, target);
    }
    return paths;
}
} // namespace

Configuration Renewal::configuration() const {
    try {
        root_directory(host_.config_dir);
        const auto fields = load_json(host_.config_dir / "renewal.json");
        if (fields.is_null()) {
            throw Refused("not_configured");
        }
        if (!fields.is_object() || fields.size() != 4 ||
            !std::ranges::all_of(fields, [](const auto& field) { return field.is_string(); })) {
            throw Refused("invalid_config");
        }
        if (fields.at("approval") != approval) {
            throw Refused("not_configured");
        }
        Configuration config{fields.at("hostname"), fields.at("lineage"), fields.at("ipv4")};
        static const std::regex label("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
        static const std::regex lineage("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,253}");
        if (config.hostname.size() > 253 || config.hostname.find('.') == std::string::npos ||
            config.hostname.ends_with('.') || !std::regex_match(config.lineage, lineage)) {
            throw Refused("invalid_config");
        }
        std::istringstream hostname(config.hostname);
        for (std::string part; std::getline(hostname, part, '.');) {
            if (!std::regex_match(part, label)) {
                throw Refused("invalid_config");
            }
        }
        in_addr ipv4{};
        if (config.ipv4.find('\0') != config.ipv4.npos || ::inet_pton(AF_INET, config.ipv4.c_str(), &ipv4) != 1 ||
            ipv4.s_addr == INADDR_ANY || IN_MULTICAST(ntohl(ipv4.s_addr))) {
            throw Refused("invalid_config");
        }
        return config;
    } catch (const Refused&) {
        throw;
    } catch (const std::system_error& error) {
        throw Refused(error.code() == std::errc::no_such_file_or_directory ? "not_configured" : "invalid_config");
    } catch (const std::exception&) {
        throw Refused("invalid_config");
    }
}

Certificate read_lineage(const Host& host, const Configuration& config) {
    std::map<std::string, fs::path> paths;
    try {
        paths = lineage_paths(host, config);
    } catch (const std::exception&) {
        throw Refused("unsupported_acme");
    }
    const auto certificate = read_certificate(config, paths.at("fullchain"), paths.at("privkey"), host.trust_file, true);
    try {
        if (leaf_fingerprint(paths.at("cert")) != certificate.fingerprint) {
            throw Refused("invalid_certificate");
        }
    } catch (const std::exception&) {
        throw Refused("invalid_certificate");
    }
    return certificate;
}

} // namespace dc24h::tls_renewal
