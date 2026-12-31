#include "storage.hpp"

namespace dc24h::configuration {
using namespace detail;

namespace {
ReviewOptions review_options(const Settings& settings) {
    const auto log_level = [&] {
        switch (settings.logging.level) {
        case logging::Level::info: return "info";
        case logging::Level::warning: return "warning";
        case logging::Level::error: return "error";
        case logging::Level::off: return "off";
        }
        throw std::invalid_argument("Invalid logging level");
    }();
    return {{{"network_max_connections", std::to_string(settings.network.max_connections)},
             {"network_idle_timeout", std::to_string(settings.network.idle_timeout.count())},
             {"logging_level", log_level},
             {"general_language", settings.logging.language == i18n::Language::pl ? "pl" : "us"}}};
}

bool apply_review_change(Settings& settings, std::string_view key, std::string_view value) {
    try {
        if (key == "network_max_connections") {
            settings.network.max_connections = positive_number(value, 65535);
        } else if (key == "network_idle_timeout") {
            settings.network.idle_timeout = idle_timeout(value);
        } else if (key == "logging_level") {
            settings.logging.level = level(value);
        } else if (key == "general_language") {
            if (value != "us" && value != "pl") { return false; }
            settings.logging.language = value == "pl" ? i18n::Language::pl : i18n::Language::us;
        } else {
            throw std::invalid_argument("Unknown review option");
        }
    } catch (const std::invalid_argument&) {
        // Unknown keys are rejected at the HTTP boundary. Bad values are a
        // validation result, not an invitation to reveal the INI parser error.
        return false;
    }
    return true;
}

struct IniField { const char* section; const char* key; };
IniField ini_field(std::string_view key) {
    if (key == "network_max_connections") { return {"network", "max_connections"}; }
    if (key == "network_idle_timeout") { return {"network", "idle_timeout"}; }
    if (key == "logging_level") { return {"logging", "level"}; }
    if (key == "general_language") { return {"general", "language"}; }
    throw std::invalid_argument("Unknown review option");
}
void patch_field(std::string& source, IniField target, const std::string& value, bool compact) {
    const auto first_break = source.find('\n');
    std::string_view newline = first_break != std::string::npos && first_break > 0 &&
        source[first_break - 1] == '\r' ? "\r\n" : "\n";
    std::optional<std::size_t> insert_at;
    bool in_target_section = false;
    std::size_t pos = 0;
    while (pos < source.size()) {
        const auto end = source.find('\n', pos);
        const auto line_end = end == std::string::npos ? source.size() : end;
        std::string_view line(source.data() + pos, line_end - pos);
        const bool crlf = line.ends_with('\r');
        if (crlf) { line.remove_suffix(1); }
        if (pos == 0) { line = text::without_utf8_bom(line); }
        const auto text = trim(line);
        const auto next_line = end == std::string::npos ? line_end : end + 1;
        if (text.size() >= 3 && text.front() == '[' && text.back() == ']') {
            in_target_section = trim(std::string_view(text).substr(1, text.size() - 2)) == target.section;
        } else if (text.empty() || text.front() == '#' || text.front() == ';') {
            pos = next_line;
            continue;
        } else if (in_target_section) {
            const auto equal = line.find('=');
            if (equal != std::string::npos && trim(line.substr(0, equal)) == target.key) {
                // Reviewable settings have nonempty values in a validated INI.
                const auto start = line.find_first_not_of(" \t", equal + 1);
                const auto finish = line.find_last_not_of(" \t");
                const auto old_size = finish - start + 1;
                if (!compact && line_end - pos - old_size + value.size() <= max_ini_line_bytes) {
                    const auto offset = static_cast<std::size_t>(line.data() - source.data());
                    source.replace(offset + start, old_size, value);
                } else {
                    source.replace(pos, line_end - pos, std::string(target.key) + "=" + value + (crlf ? "\r" : ""));
                }
                return;
            }
        }
        if (in_target_section) {
            insert_at = next_line;
            if (end != std::string::npos) { newline = crlf ? "\r\n" : "\n"; }
        }
        pos = next_line;
    }

    const auto position = insert_at.value_or(source.size());
    const bool ends_without_newline = position == source.size() && !source.empty() && !source.ends_with('\n');
    std::string addition;
    if (ends_without_newline) { addition += newline; }
    if (!insert_at) {
        addition += std::string("[") + target.section + "]";
        addition += newline;
    }
    addition += std::string(target.key) + (compact ? "=" : " = ") + value;
    if (!ends_without_newline) { addition += newline; }
    source.insert(position, addition);
}

std::string patch_ini(std::string_view original, const std::vector<std::pair<std::string, std::string>>& changes) {
    const auto serialize = [&](bool compact) {
        std::string source(original);
        for (const auto& [name, value] : changes) { patch_field(source, ini_field(name), value, compact); }
        return source;
    };
    auto updated = serialize(false);
    // At the file limit, use a compact spelling for changed fields so padding
    // does not prevent an otherwise valid edit.
    if (updated.size() > max_file_bytes) { updated = serialize(true); }
    if (updated.size() > max_file_bytes) { throw std::invalid_argument("Configuration exceeds size limit"); }
    return updated;
}

void authorize_idle_disable(IdleDisableAuthorization authorization) {
    if (authorization != IdleDisableAuthorization::confirmed) { throw IdleDisableRefused(authorization); }
}

using Changes = std::vector<std::pair<std::string, std::string>>;

std::string edit_candidate(const std::string& filename, const std::string& data, Settings candidate,
    const Changes& changes, std::optional<IdleDisableAuthorization> idle_disable = std::nullopt) {
    const auto saved = review_options(candidate);
    for (const auto& [key, value] : changes) {
        if (!apply_review_change(candidate, key, value)) { throw std::invalid_argument("Invalid proposed setting"); }
    }

    const auto proposed = review_options(candidate);
    Changes effective;
    for (std::size_t i = 0; i < saved.size(); ++i) {
        if (saved[i].value == proposed[i].value) { continue; }
        if (idle_disable && proposed[i].key == "network_idle_timeout" && proposed[i].value == "0") {
            authorize_idle_disable(*idle_disable);
        }
        effective.emplace_back(proposed[i].key, proposed[i].value);
    }
    if (effective.empty()) { throw std::invalid_argument("No configuration changes"); }

    // Validate the actual serialized bytes, including INI line and file limits.
    auto updated = patch_ini(data, effective);
    validate(parse_file_data(filename, updated));
    return updated;
}
} // namespace

Review::Review(const Settings& active)
    : filename_(active.source_file.empty() ? "" : resolved_ini_path(active.source_file).string()), active_(review_options(active)) {
    if (filename_.empty()) { throw std::invalid_argument("Configuration review needs --config"); }
    validate(active);
    if (RAND_bytes(revision_key_.data(), static_cast<int>(revision_key_.size())) != 1) {
        throw std::runtime_error("Cannot initialize configuration revision");
    }
}

Review::~Review() { OPENSSL_cleanse(revision_key_.data(), revision_key_.size()); }

std::string Review::revision_for(std::string_view file) const {
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int length{};
    const auto* bytes = HMAC(EVP_sha256(), revision_key_.data(), static_cast<int>(revision_key_.size()),
        reinterpret_cast<const unsigned char*>(file.data()), file.size(), digest, &length);
    if (!bytes || length != 32) { throw std::runtime_error("Cannot compute configuration revision"); }
    constexpr char hex[] = "0123456789abcdef";
    std::string result(64, '0');
    for (std::size_t i = 0; i < 32; ++i) {
        result[2 * i] = hex[digest[i] >> 4];
        result[2 * i + 1] = hex[digest[i] & 0x0f];
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return result;
}

ReviewSnapshot Review::read() const {
    const auto data = read_file(filename_);
    const auto saved_settings = parse_file_data(filename_, data);
    validate(saved_settings);
    ReviewSnapshot result;
    result.revision = revision_for(data);
    result.saved = review_options(saved_settings);
    result.active = active_;
    result.matches_active = true;
    for (std::size_t i = 0; i < result.saved.size(); ++i) {
        if (result.saved[i].value != result.active[i].value) { result.matches_active = false; }
    }
    return result;
}

bool Review::validate_candidate(std::string_view revision,
    const std::vector<std::pair<std::string, std::string>>& changes) const {
    if (changes.empty() || changes.size() > 4) { throw std::invalid_argument("Invalid review change set"); }
    // Keep direct C++ validation consistent with write_candidate(). The HTTP
    // form parser already refuses duplicates, but callers of Review need the
    // same guarantee even when they bypass that transport boundary.
    for (std::size_t i = 0; i < changes.size(); ++i) {
        for (std::size_t j = 0; j < i; ++j) {
            if (changes[i].first == changes[j].first) { throw std::invalid_argument("Duplicate review option"); }
        }
    }
    const auto data = read_file(filename_);
    if (revision_for(data) != revision) { throw StaleReview(); }
    auto candidate = parse_file_data(filename_, data);
    validate(candidate); // Reject an already invalid saved file.
    try {
        (void)edit_candidate(filename_, data, std::move(candidate), changes);
    } catch (const std::invalid_argument&) {
        return false;
    }
    return true;
}

std::string Review::write_candidate(std::string_view revision,
    const std::vector<std::pair<std::string, std::string>>& changes, IdleDisableAuthorization idle_disable) const {
    if (changes.empty() || changes.size() > 4) { throw std::invalid_argument("Invalid change set"); }
    std::map<std::string, std::string> unique;
    for (const auto& [key, value] : changes) {
        (void)ini_field(key);
        if (!unique.emplace(key, value).second) { throw std::invalid_argument("Duplicate change"); }
    }
    LockedConfig storage(filename_);
    const auto current = storage.primary();
    if (revision_for(current.text) != revision) { throw StaleReview(); }
    auto candidate = parse_file_data(filename_, current.text);
    validate(candidate);
    const auto updated = edit_candidate(filename_, current.text, std::move(candidate), changes, idle_disable);
    const auto new_revision = revision_for(updated);
    storage.check_primary(current.state);
    storage.persist_backup(current.text);
    storage.check_primary(current.state);
    storage.persist_primary(updated, current.state.st_mode);
    return new_revision;
}

std::string Review::restore_backup(std::string_view revision, IdleDisableAuthorization idle_disable) const {
    LockedConfig storage(filename_);
    const auto current = storage.primary();
    if (revision_for(current.text) != revision) { throw StaleReview(); }
    const auto backup = storage.backup();
    const auto candidate = parse_file_data(filename_, backup.text);
    validate(candidate);
    // A second restore of the same bytes would replace the only undo copy
    // with the already-restored configuration, losing the pre-restore state.
    if (backup.text == current.text) { throw StaleReview(); }
    if (candidate.network.idle_timeout.count() == 0) { authorize_idle_disable(idle_disable); }
    const auto new_revision = revision_for(backup.text);
    storage.check_primary(current.state);
    storage.persist_undo(current.text);
    storage.check_primary(current.state);
    storage.persist_primary(backup.text, current.state.st_mode);
    return new_revision;
}

} // namespace dc24h::configuration
