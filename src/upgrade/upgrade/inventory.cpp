#include "internal.hpp"

namespace dc24h::upgrade {
using namespace upgrade_detail;

namespace {
constexpr std::array code_roots{
    "/opt/dc24h/bin", "/opt/dc24h/scripts", "/opt/dc24h/database/stage4",
    "/opt/dc24h/webadmin/dist", "/usr/local/share/dc24h/stage4"};
constexpr auto npm_root = "/opt/dc24h/webadmin/node_modules";

bool true_flag(const Json& value) {
    if (value.is_boolean()) {
        return value.get<bool>();
    }
    require(value.is_number_integer() && (value == 0 || value == 1), "Invalid inventory secrecy flag");
    return value == 1;
}
} // namespace

Json plan_files(const Json& old, const std::set<std::string>& new_paths, const Strings& units) {
    require(old.is_array(), "Previous inventory must be an array");
    std::set<std::string> old_paths, existing, retire, preserve, npm;
    for (const auto& entry : old) {
        const auto value = entry.at("installed_path").get<std::string>();
        require(old_paths.insert(value).second, "Duplicate paths in previous inventory");
        const auto component = entry.value("component", std::string{});
        const bool code = component == "hub" || component == "script" || component == "database" || component == "webadmin";
        const bool in_npm = inside_lexically(value, npm_root);
        const bool is_unit = std::ranges::find(units, value) != units.end();
        if (in_npm) {
            npm.insert(value);
        }
        if (new_paths.contains(value)) {
            existing.insert(value);
        } else if (is_unit || (code && !true_flag(entry.at("is_secret")) &&
                   std::ranges::any_of(code_roots, [&](const auto* root) { return inside_lexically(value, root); }))) {
            retire.insert(value);
        } else if (!in_npm) {
            preserve.insert(value);
        }
    }
    Strings added;
    std::ranges::set_difference(new_paths, old_paths, std::back_inserter(added));
    return {{"new", added}, {"existing", existing}, {"retire", retire}, {"preserve", preserve}, {"npm_replace", npm}};
}

void remove_managed_units(const Strings& units, const Json& indexed, const Strings& target_units,
                          const std::function<fs::path(const Json&)>& verify,
                          const std::function<void(const Strings&)>& disable) {
    std::vector<fs::path> paths;
    Strings retire;
    for (const auto& value : units) {
        if (present(value)) {
            require(indexed.contains(value), "Unit is missing from the installed inventory: " + value);
            const auto path = verify(indexed.at(value));
            if (std::ranges::find(target_units, path.filename().string()) == target_units.end()) {
                retire.push_back(path.filename().string());
            }
            paths.push_back(path);
        }
    }
    if (!retire.empty()) {
        disable(retire);
    }
    for (const auto& path : paths) {
        require(fs::remove(path), "Cannot remove managed unit");
    }
}

} // namespace dc24h::upgrade
