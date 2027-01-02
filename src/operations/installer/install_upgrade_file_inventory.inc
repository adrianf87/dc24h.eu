std::set<std::string> inventory_paths(const Json& manifest) {
    std::set<std::string> result;
    for (const auto& file : manifest) {
        require(result.insert(file.at("installed_path").get<std::string>()).second, "Duplicate inventory destination");
    }
    return result;
}

Json index_inventory(const Json& inventory) {
    Json result = Json::object();
    for (const auto& file : inventory) {
        const auto path = file.at("installed_path").get<std::string>();
        require(!result.contains(path), "Duplicate paths in previous inventory");
        result[path] = file;
    }
    return result;
}

void verify_destinations(const std::set<std::string>& paths, const Json& indexed) {
    for (const auto& path : paths) {
        verify_destination(path, indexed);
    }
}

void remove_retired_files(const Json& planned, const Json& indexed) {
    for (const auto& entry : planned.at("retire")) {
        const auto path = entry.get<std::string>();
        if (exists_entry(path)) {
            require(fs::remove(verify_managed_file(indexed.at(path))), "Cannot remove retired file: " + path);
        }
    }
}

FileSnapshot snapshot(const fs::path& folder, const Strings& paths, bool installed) {
    const auto saved = upgrade::snapshot_files(folder, paths, installed, check_interrupted);
    return {saved.at(0).get<std::string>(), saved.at(1).get<std::string>()};
}

void recovery_journal(const fs::path& folder, std::string_view phase, const Json& fields) {
    try {
        journal(folder, phase, fields);
    } catch (const std::exception&) {
        std::cerr << "Cannot update recovery journal: " << phase << '\n';
    }
}
