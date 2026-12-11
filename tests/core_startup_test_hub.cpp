#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <array>
#include <cerrno>
#include <cstdarg>
#include <cstdlib>
#include <fcntl.h>
#include <stdexcept>
#include <string_view>

namespace {
bool enabled(std::string_view phase) {
    const auto* requested = std::getenv("DC24H_TEST_PAUSE");
    return requested && phase == requested;
}

void pause_at(std::string_view marker) {
    if (::write(STDOUT_FILENO, marker.data(), marker.size()) != static_cast<ssize_t>(marker.size())) { std::abort(); }
    char release{};
    while (::read(STDIN_FILENO, &release, sizeof(release)) < 0 && errno == EINTR) {}
}
} // namespace

extern "C" int __real_SSL_CTX_use_certificate(SSL_CTX*, X509*);
extern "C" int __wrap_SSL_CTX_use_certificate(SSL_CTX* ctx, X509* certificate) {
    if (enabled("fatal") || enabled("fatal_blocked_stderr")) {
        throw std::runtime_error("TEST_PRIVATE_FATAL\n\x1b[2JUNTRUSTED_LINE");
    }
    if (enabled("tls")) { pause_at("tls\n"); }
    return __real_SSL_CTX_use_certificate(ctx, certificate);
}

extern "C" int __real_linkat(int, const char*, int, const char*, int);
extern "C" int __wrap_linkat(int from_dir, const char* from, int to_dir, const char* to, int flags) {
    const auto result = __real_linkat(from_dir, from, to_dir, to, flags);
    if (result == 0 && enabled("api") && std::string_view(to) == "admin.sock") { pause_at("api\n"); }
    return result;
}

extern "C" int __real_accept4(int, sockaddr*, socklen_t*, int);
extern "C" int __wrap_accept4(int fd, sockaddr* address, socklen_t* length, int flags) {
    const bool resources = enabled("api_resources");
    const bool worker = enabled("api_worker");
    if (resources || worker) {
        int domain{};
        socklen_t size = sizeof(domain);
        if (::getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) == 0 && domain == AF_UNIX) {
            static unsigned calls{};
            constexpr std::array resource_errors{EMFILE, ENFILE, ENOBUFS, ENOMEM};
            if (resources && calls < resource_errors.size()) {
                errno = resource_errors[calls++];
                return -1;
            }
            if (worker && calls < 2) {
                ++calls;
                errno = EBADF;
                return -1;
            }
        }
    }
    return __real_accept4(fd, address, length, flags);
}

extern "C" int __real_SSL_shutdown(SSL*);
extern "C" int __wrap_SSL_shutdown(SSL* connection) {
    if (enabled("drain")) { pause_at("drain\n"); }
    return __real_SSL_shutdown(connection);
}

extern "C" ssize_t __real_send(int, const void*, size_t, int);
extern "C" ssize_t __wrap_send(int fd, const void* data, size_t size, int flags) {
    // Let the reactor discover a pending ADC response when it enters drain.
    static std::atomic<bool> paused{false};
    const auto bytes = std::string_view(static_cast<const char*>(data), size);
    const bool stalled = enabled("adc_stalled");
    if ((stalled || enabled("adc_output")) && bytes.starts_with("ISUP ")) {
        const bool first = !paused.exchange(true);
        if (first) { pause_at("adc_output\n"); }
        if (!first && !stalled) { return __real_send(fd, data, size, flags); }
        errno = EAGAIN;
        return -1;
    }
    return __real_send(fd, data, size, flags);
}

extern "C" int __real_renameat2(int, const char*, int, const char*, unsigned int);
extern "C" int __wrap_renameat2(int from_dir, const char* from, int to_dir, const char* to, unsigned int flags) {
    if (std::string_view(from) == "admin.sock") {
        if (enabled("restart")) { pause_at("restart\n"); }
        if (enabled("api_replacement")) { pause_at("api_replacement\n"); }
    }
    return __real_renameat2(from_dir, from, to_dir, to, flags);
}

extern "C" int __real_close(int);
extern "C" int __wrap_close(int fd) {
    if (enabled("bind_failure")) {
        const int error = errno;
        sockaddr_storage address{};
        socklen_t address_size = sizeof(address);
        int listening{};
        socklen_t size = sizeof(listening);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &address_size) == 0 && address.ss_family == AF_INET &&
            ::getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &size) == 0 && listening) {
            pause_at("listener_cleanup\n");
        }
        errno = error;
    }
    return __real_close(fd);
}

extern "C" int __real_openat(int, const char*, int, ...);
extern "C" int __wrap_openat(int directory, const char* name, int flags, ...) {
    if (enabled("ini_directory") && std::string_view(name) == "hub.ini") { pause_at("ini_directory\n"); }
    if ((flags & O_CREAT) == 0) { return __real_openat(directory, name, flags); }
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, int);
    va_end(arguments);
    return __real_openat(directory, name, flags, mode);
}

extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" ssize_t __wrap_write(int fd, const void* data, size_t size) {
    if (enabled("fatal_blocked_stderr") &&
        std::string_view(static_cast<const char*>(data), size).find("Hub failure: ") != std::string_view::npos) {
        ::sleep(10);
    }
    return __real_write(fd, data, size);
}
