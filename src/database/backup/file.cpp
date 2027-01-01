#include "destination.hpp"

#ifndef _WIN32
#include <fcntl.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace dc24h::database::backup_detail {

#ifndef _WIN32
namespace {
struct Split { std::string parent; std::string leaf; };
Split split_path(const std::string& path) {
    if (path.empty() || path.size() > 4096 || path.find('\0') != std::string::npos || path.back() == '/') { refuse(); }
    Split result;
    const auto slash = path.rfind('/');
    if (slash == std::string::npos) { result.parent = "."; result.leaf = path; }
    else if (slash == 0) { result.parent = "/"; result.leaf = path.substr(1); }
    else { result.parent = path.substr(0, slash); result.leaf = path.substr(slash + 1); }
    if (result.leaf.empty() || result.leaf == "." || result.leaf == "..") { refuse(); }
    return result;
}

std::string staging_name() {
    std::array<unsigned char, 16> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) { refuse(); }
    constexpr std::string_view digits = "0123456789abcdef";
    std::string name = ".dc24h-backup-";
    for (const auto byte : random) {
        name.push_back(digits[byte >> 4U]);
        name.push_back(digits[byte & 15U]);
    }
    return name;
}

bool own_name(int dir, const char* name, int file, struct stat& state) noexcept {
    struct stat named{};
    return ::fstat(file, &state) == 0 && ::fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        storage::identity(state) == storage::identity(named);
}

bool remove_name(int dir, const char* name) noexcept {
    while (::unlinkat(dir, name, 0) != 0) {
        if (errno == ENOENT) { return true; }
        if (errno != EINTR) { return false; }
    }
    return true;
}

bool sync(int descriptor) noexcept {
    while (::fsync(descriptor) != 0) {
        if (errno != EINTR) { return false; }
    }
    return true;
}
} // namespace

Destination::Destination(const std::string& path) {
    auto parts = split_path(path);
    leaf = std::move(parts.leaf);
    dir = storage::FileDescriptor(::open(parts.parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!dir) { refuse(); }
    struct stat state{};
    if (::fstatat(dir.get(), leaf.c_str(), &state, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) { refuse(); }
    staged_name = staging_name();
    file = storage::FileDescriptor(::openat(dir.get(), staged_name.c_str(),
        O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_WRONLY, 0600));
    if (!file) { refuse(); }
    staged = true;
    digest = EVP_MD_CTX_new();
    if (::fchmod(file.get(), 0600) != 0 || ::fstat(file.get(), &state) != 0 || !S_ISREG(state.st_mode) ||
        state.st_nlink != 1 || state.st_uid != ::geteuid() || (state.st_mode & 0777) != 0600 ||
        digest == nullptr || EVP_DigestInit_ex(digest, EVP_sha256(), nullptr) != 1) {
        abandon(); refuse();
    }
}
Destination::~Destination() { abandon(); }

void Destination::abandon() noexcept {
    struct stat state{};
    if (staged && own_name(dir.get(), staged_name.c_str(), file.get(), state)) {
        const bool removed = remove_name(dir.get(), staged_name.c_str());
        if (published && removed) { (void)sync(dir.get()); }
    }
    staged = false;
    EVP_MD_CTX_free(digest);
    digest = nullptr;
}
void Destination::write(std::string_view bytes) {
    std::size_t done = 0;
    while (done < bytes.size()) {
        const auto count = ::write(file.get(), bytes.data() + done, bytes.size() - done);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { refuse(); }
        done += static_cast<std::size_t>(count);
    }
}

void Destination::flush() {
    if (!sync(file.get())) { refuse(); }
}

void Destination::publish() {
    struct stat state{};
    if (!own_name(dir.get(), staged_name.c_str(), file.get(), state) || state.st_nlink != 1 ||
        state.st_uid != ::geteuid() || (state.st_mode & 0777) != 0600) { refuse(); }
    if (::renameat2(dir.get(), staged_name.c_str(), dir.get(), leaf.c_str(), RENAME_NOREPLACE) == 0) {
        staged = false;
    } else {
        if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) { refuse(); }
        // A successful link publishes the complete archive even if removing the temporary name fails.
        if (::linkat(dir.get(), staged_name.c_str(), dir.get(), leaf.c_str(), 0) != 0) { refuse(); }
        staged = !remove_name(dir.get(), staged_name.c_str());
    }
    published = true;
    const bool synced = sync(dir.get());
    if (staged) { throw std::runtime_error("Database backup published but temporary name removal failed"); }
    if (!synced) { throw std::runtime_error("Database backup published but directory sync failed"); }
}

std::string read_backup_bytes(const std::string& path) {
    const auto parts = split_path(path);
    const int dir = ::open(parts.parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) { refuse(); }
    const int file = ::openat(dir, parts.leaf.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    ::close(dir);
    if (file < 0) { refuse(); }
    struct Close { int fd; ~Close() { ::close(fd); } } close{file};
    struct stat state{};
    if (::fstat(file, &state) != 0 || !S_ISREG(state.st_mode) || state.st_nlink != 1 || state.st_uid != ::geteuid() ||
        (state.st_mode & 0077) != 0 || (state.st_mode & 0400) == 0 || state.st_size < 48 ||
        static_cast<std::uint64_t>(state.st_size) > max_backup_bytes) {
        refuse();
    }
    std::string body(static_cast<std::size_t>(state.st_size), '\0');
    std::size_t done = 0;
    while (done < body.size()) {
        const auto count = ::read(file, body.data() + done, body.size() - done);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { refuse(); }
        done += static_cast<std::size_t>(count);
    }
    return body;
}
#endif

void Destination::emit(const void* data, std::size_t size) {
    const auto ceiling = hashing ? max_backup_bytes - 32 : max_backup_bytes;
    if (size > ceiling || written > ceiling - size) { throw Error(ErrorKind::limit, Operation::execute); }
    write({static_cast<const char*>(data), size});
    if (hashing && EVP_DigestUpdate(digest, data, size) != 1) { refuse(); }
    written += size;
}
void Destination::emit_u8(unsigned char value) { emit(&value, 1); }
void Destination::emit_u16(std::uint16_t value) {
    const unsigned char bytes[] = {
        static_cast<unsigned char>(value & 0xff), static_cast<unsigned char>((value >> 8) & 0xff)};
    emit(bytes, 2);
}
void Destination::emit_u32(std::uint32_t value) {
    const unsigned char bytes[] = {
        static_cast<unsigned char>(value & 0xff), static_cast<unsigned char>((value >> 8) & 0xff),
        static_cast<unsigned char>((value >> 16) & 0xff), static_cast<unsigned char>((value >> 24) & 0xff)};
    emit(bytes, 4);
}
void Destination::emit_text(std::string_view value) {
    if (value.size() > 65535) { refuse(); }
    emit_u16(static_cast<std::uint16_t>(value.size()));
    emit(value.data(), value.size());
}
void Destination::finish() {
    std::array<unsigned char, 32> sum{};
    unsigned int length = 0;
    if (EVP_DigestFinal_ex(digest, sum.data(), &length) != 1 || length != sum.size()) { refuse(); }
    hashing = false;
    emit(sum.data(), sum.size());
    flush();
}

std::string read_private_backup(const std::string& path) {
    auto body = read_backup_bytes(path);
    constexpr std::size_t digest_bytes = 32;
    if (body.size() < digest_bytes) { refuse(); }
    const auto digest_at = body.size() - digest_bytes;
    std::array<unsigned char, digest_bytes> digest{};
    unsigned int length = 0;
    if (EVP_Digest(body.data(), digest_at, digest.data(), &length, EVP_sha256(), nullptr) != 1 || length != digest.size() ||
        CRYPTO_memcmp(digest.data(), body.data() + digest_at, digest.size()) != 0) {
        refuse();
    }
    body.resize(digest_at);
    return body;
}

} // namespace dc24h::database::backup_detail
