#include "internal.hpp"

namespace dc24h::upgrade::upgrade_detail {

namespace {
bool safe_path(const fs::path& path, const std::string& value) {
    return path.is_absolute() && path.lexically_normal().native() == value &&
           std::ranges::find(path, fs::path("..")) == path.end() &&
           (path == "/" || !path.filename().empty()) && value.find('\0') == value.npos;
}

bool trusted_directory(const struct stat& status) {
    return S_ISDIR(status.st_mode) && status.st_uid == 0 && (status.st_mode & 0022) == 0;
}
} // namespace

bool inside(const fs::path& path, const fs::path& root) {
    const auto [root_end, path_end] = std::ranges::mismatch(root, path);
    (void)path_end;
    return root_end == root.end();
}

bool inside_lexically(const std::string& value, const fs::path& root) {
    const fs::path path(value);
    return path.is_absolute() && std::ranges::find(path, fs::path("..")) == path.end() && inside(path, root);
}

void check_parents(const fs::path& path, bool allow_missing) {
    for (auto parent = path.parent_path(); !parent.empty();) {
        struct stat status{};
        if (::lstat(parent.c_str(), &status) != 0) {
            require(allow_missing && errno == ENOENT, "Cannot inspect managed destination parent");
        } else {
            require(trusted_directory(status), "Untrusted managed directory: " + parent.string());
        }
        const auto next = parent.parent_path();
        if (parent == next) {
            break;
        }
        parent = next;
    }
}

bool present(const fs::path& file) {
    std::error_code error;
    const auto status = fs::symlink_status(file, error);
    require(!error || error == std::errc::no_such_file_or_directory, "Cannot inspect managed path");
    return fs::exists(status);
}

} // namespace dc24h::upgrade::upgrade_detail

namespace dc24h::upgrade {
using namespace upgrade_detail;

fs::path canonical_path(const std::string& value, bool leaf_may_be_link) {
    const fs::path path(value);
    require(safe_path(path, value), "Noncanonical inventory path");
    const auto check = leaf_may_be_link ? path.parent_path() : path;
    std::error_code error;
    const auto resolved = fs::canonical(check, error);
    require(!error && check == resolved, "Missing managed path or symlink: " + value);
    return path;
}

void check_publish_path(const std::string& value) {
    const fs::path path(value);
    require(safe_path(path, value), "Noncanonical destination");
    check_parents(path, true);
    if (present(path)) {
        (void)canonical_path(value);
    }
}

std::string digest(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(input.good() && context && EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) == 1,
            "Cannot hash upgrade file");
    std::array<char, 65536> bytes{};
    while (input.read(bytes.data(), static_cast<std::streamsize>(bytes.size())) || input.gcount() > 0) {
        require(EVP_DigestUpdate(context.get(), bytes.data(), static_cast<std::size_t>(input.gcount())) == 1,
                "Cannot hash upgrade file contents");
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> hash{};
    unsigned size = 0;
    require(input.eof() && !input.bad() && EVP_DigestFinal_ex(context.get(), hash.data(), &size) == 1,
            "Cannot finish hashing upgrade file");
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2U);
    for (unsigned index = 0; index < size; ++index) {
        result.push_back(digits[hash[index] >> 4U]);
        result.push_back(digits[hash[index] & 15U]);
    }
    return result;
}

fs::path verify_managed_file(const Json& entry) {
    const auto path = canonical_path(entry.at("installed_path").get<std::string>());
    check_parents(path, false);
    struct stat status{};
    require(::lstat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode) && status.st_nlink == 1 && status.st_uid == 0,
            "Not an immutable root-owned regular file");
    std::ostringstream mode;
    mode << std::oct << std::setfill('0') << std::setw(4) << (status.st_mode & 07777U);
    require(entry.at("sha256") == digest(path) && entry.at("file_size") == status.st_size &&
            entry.at("file_mode") == mode.str(), "Locally modified file; review before upgrade");
    return path;
}

} // namespace dc24h::upgrade

