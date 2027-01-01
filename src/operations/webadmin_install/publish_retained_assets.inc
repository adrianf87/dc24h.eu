fs::path create_workspace(const fs::path& parent) {
    constexpr std::string_view hex = "0123456789abcdef";
    for (;;) {
        std::array<unsigned char, 4> random;
        if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) {
            throw std::runtime_error("cannot generate a WebAdmin staging directory name");
        }
        std::string name = ".webadmin-publish-";
        for (const auto byte : random) {
            name += hex[byte >> 4];
            name += hex[byte & 15];
        }
        auto path = parent / name;
        if (::mkdir(path.c_str(), 0700) == 0) {
            return path;
        }
        if (errno != EEXIST) {
            io_error("create", path);
        }
    }
}

constexpr unsigned backup_limit = 2;

struct Asset {
    Json digest;
    fs::path source;
};

std::map<std::string, Asset> retained_assets(const fs::path& destination, const Json& prior,
                                             const std::vector<Backup>& backups, const Json& release) {
    const auto& current = release.at("files");
    std::map<std::string, Asset> keep;
    std::vector<Json> generations;
    const auto retain = [&](const fs::path& tree, const Json& version) {
        if (version.is_null()) {
            return;
        }
        const auto& files = version.at("files");
        if (files == current || std::ranges::find(generations, files) != generations.end()) {
            return;
        }
        for (const auto& [name, digest] : files.items()) {
            if (!asset_name(name)) {
                continue;
            }
            const auto previous = keep.find(name);
            if ((current.contains(name) && current.at(name) != digest) ||
                (previous != keep.end() && previous->second.digest != digest)) {
                throw std::runtime_error("WebAdmin asset name was reused for different content: " + name);
            }
            if (!current.contains(name)) {
                keep.try_emplace(name, Asset{digest, tree / name});
            }
        }
        generations.push_back(files);
    };

    retain(destination, prior);
    for (const auto& backup : backups) {
        retain(backup.directory / "webadmin", backup.release);
        if (generations.size() == backup_limit) {
            break;
        }
    }
    return keep;
}
