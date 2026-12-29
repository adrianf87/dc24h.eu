#include "install.hpp"
#include "../command.hpp"

#include <algorithm>
#include <array>
#include <initializer_list>
#include <fstream>
#include <memory>
#include <regex>
#include <set>
#include <stdexcept>

#include <openssl/evp.h>

namespace dc24h::webadmin_install {

bool asset_name(const std::string& name) {
    static const std::regex asset(R"(assets/[a-zA-Z0-9_.-]+\.(?:css|js))");
    return std::regex_match(name, asset);
}

std::string sha256(const fs::path& file) {
    std::ifstream input(file, std::ios::binary);
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!input || !context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("cannot initialize checksum for " + file.string());
    }
    std::array<char, 8192> bytes;
    while (input.read(bytes.data(), bytes.size()) || input.gcount() != 0) {
        if (EVP_DigestUpdate(context.get(), bytes.data(), static_cast<std::size_t>(input.gcount())) != 1) {
            throw std::runtime_error("cannot update WebAdmin asset checksum");
        }
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest;
    unsigned size = 0;
    if (!input.eof() || input.bad() || EVP_DigestFinal_ex(context.get(), digest.data(), &size) != 1) {
        throw std::runtime_error("cannot read WebAdmin asset checksum");
    }
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2);
    for (unsigned i = 0; i < size; ++i) {
        result += hex[digest[i] >> 4];
        result += hex[digest[i] & 15];
    }
    return result;
}

Json verify_tree(const fs::path& directory, bool installed) {
    if (!fs::is_directory(fs::symlink_status(directory))) {
        throw std::runtime_error("the WebAdmin tree must be a real directory");
    }
    const auto manifest_path = directory / manifest;
    if (!fs::is_regular_file(fs::symlink_status(manifest_path))) {
        throw std::runtime_error(std::string(manifest) + " must be a regular file");
    }
    const auto release = Json::parse(std::ifstream(manifest_path));
    if (!release.is_object() || release.value("schema", Json()) != 1 || release.value("clean", Json()) != true) {
        throw std::runtime_error("build the release from a clean Git WebAdmin checkout");
    }
    auto files = release.value("files", Json());
    if (!files.is_object() || !std::ranges::all_of(entry_files, [&](auto name) { return files.contains(name); })) {
        throw std::runtime_error("the manifest is missing WebAdmin entry files");
    }
    bool has_css = false;
    bool has_js = false;
    for (const auto& entry : files.items()) {
        has_css |= entry.key().ends_with(".css");
        has_js |= entry.key().ends_with(".js");
    }
    if (!has_css || !has_js) {
        throw std::runtime_error("the manifest is missing bundled CSS or JavaScript");
    }
    const auto assets = directory / "assets";
    if (!fs::is_directory(fs::symlink_status(assets))) {
        throw std::runtime_error("assets must be a real directory");
    }
    std::set<std::string> entries;
    for (const auto& item : fs::directory_iterator(directory)) {
        const auto name = item.path().filename().string();
        if (name != manifest && name != "assets") {
            entries.insert(name);
        }
    }
    for (const auto& item : fs::directory_iterator(assets)) {
        entries.insert("assets/" + item.path().filename().string());
    }
    if (installed && entries.erase(retained_inventory)) {
        const auto inventory = directory / retained_inventory;
        if (!fs::is_regular_file(fs::symlink_status(inventory))) {
            throw std::runtime_error("the retained asset inventory must be a regular file");
        }
        const auto retained = Json::parse(std::ifstream(inventory));
        if (!retained.is_object()) {
            throw std::runtime_error("invalid retained WebAdmin assets");
        }
        for (const auto& [name, digest] : retained.items()) {
            if (!asset_name(name) || files.contains(name)) {
                throw std::runtime_error("invalid retained WebAdmin assets");
            }
            files[name] = digest;
        }
    }
    if (entries.size() != files.size() ||
        !std::ranges::all_of(entries, [&](const auto& name) { return files.contains(name); })) {
        throw std::runtime_error("the manifest does not match the files in the WebAdmin tree");
    }
    for (const auto& [name, digest] : files.items()) {
        if (name != ".dc24h-vite.json" && std::ranges::find(entry_files, name) == entry_files.end() &&
            !asset_name(name)) {
            throw std::runtime_error("unexpected path in WebAdmin manifest");
        }
        const auto file = directory / name;
        if (!fs::is_regular_file(fs::symlink_status(file))) {
            throw std::runtime_error("a WebAdmin asset is not a regular file");
        }
        if (!digest.is_string() || sha256(file) != digest.get_ref<const std::string&>()) {
            throw std::runtime_error("a WebAdmin asset checksum does not match");
        }
    }
    return release;
}

Json verify_release(const fs::path& source, std::string_view version) {
    auto release = verify_tree(source / "webadmin/dist");
    const auto head = operations::command({"git", "-C", source.string(), "rev-parse", "--verify", "HEAD"});
    const auto changes = operations::command({"git", "-C", source.string(), "status", "--porcelain",
                                               "--untracked-files=normal", "--", "webadmin"});
    if (!head || !changes || !changes->empty() || release.value("version", Json()) != Json(version) ||
        release.value("commit", Json()) != Json(*head)) {
        throw std::runtime_error("the build must match the clean WebAdmin sources and version in this checkout");
    }
    return release;
}

} // namespace dc24h::webadmin_install
