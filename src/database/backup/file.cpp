#include "destination.hpp"

#ifndef _WIN32
#include <fcntl.h>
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
} // namespace

Destination::Destination(const std::string& path) {
    const auto parts = split_path(path);
    leaf = parts.leaf;
    dir = ::open(parts.parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) { refuse(); }
    file = ::openat(dir, leaf.c_str(), O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_WRONLY, 0600);
    if (file < 0) { abandon(); refuse(); }
    created = true;
    struct stat state{};
    digest = EVP_MD_CTX_new();
    if (::fchmod(file, 0600) != 0 || ::fstat(file, &state) != 0 || !S_ISREG(state.st_mode) ||
        state.st_nlink != 1 || state.st_uid != ::geteuid() || (state.st_mode & 0777) != 0600 ||
        digest == nullptr || EVP_DigestInit_ex(digest, EVP_sha256(), nullptr) != 1) {
        abandon(); refuse();
    }
}
Destination::~Destination() {
    if (!commit) { abandon(); }
    else {
        if (digest != nullptr) { EVP_MD_CTX_free(digest); }
        if (file >= 0) { ::close(file); }
        if (dir >= 0) { ::close(dir); }
    }
}

void Destination::abandon() noexcept {
    if (created && dir >= 0) { ::unlinkat(dir, leaf.c_str(), 0); }
    created = false;
    if (digest != nullptr) { EVP_MD_CTX_free(digest); digest = nullptr; }
    if (file >= 0) { ::close(file); file = -1; }
    if (dir >= 0) { ::close(dir); dir = -1; }
}
void Destination::write(std::string_view bytes) {
    std::size_t done = 0;
    while (done < bytes.size()) {
        const auto count = ::write(file, bytes.data() + done, bytes.size() - done);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { refuse(); }
        done += static_cast<std::size_t>(count);
    }
}

void Destination::flush() {
    for (;;) {
        if (::fsync(file) == 0 && ::fsync(dir) == 0) { return; }
        if (errno != EINTR) { refuse(); }
    }
}

void Destination::publish() { commit = true; }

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
