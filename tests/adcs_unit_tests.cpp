#include "dc24h/adcs/tls.hpp"
#include "process_test_support.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <memory>

#include <cstdlib>
#include <ctime>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace {
struct KeyUpdate {
    const char* path{};
    dev_t device{};
    ino_t inode{};
    bool appended{};
};
thread_local KeyUpdate key_update;

ssize_t update_key_after_read(int fd, ssize_t count) noexcept {
    struct stat status{};
    if (count > 0 && key_update.path && ::fstat(fd, &status) == 0 &&
        status.st_dev == key_update.device && status.st_ino == key_update.inode) {
        const auto* path = std::exchange(key_update.path, nullptr);
        const int file = ::open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
        if (file >= 0) {
            key_update.appended = ::write(file, "\n", 1) == 1;
            ::close(file);
        }
    }
    return count;
}

void require(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}

void rejects_in_place_key_update(const std::string& cert, const std::string& key) {
    struct stat status{};
    require(::stat(key.c_str(), &status) == 0, "cannot inspect the test PEM");
    key_update = {key.c_str(), status.st_dev, status.st_ino};
    bool rejected = false;
    try { (void)dc24h::adcs::Context(cert, key); }
    catch (const std::runtime_error& error) { rejected = std::string_view(error.what()) == "Cannot load TLS private key"; }
    key_update.path = nullptr;
    require(key_update.appended && rejected, "ADCS did not reject a key that grew while being read");
}
}

extern "C" ssize_t __real_read(int, void*, size_t);
extern "C" ssize_t __real___read_chk(int, void*, size_t, size_t);
extern "C" ssize_t __wrap_read(int fd, void* buffer, size_t size) {
    return update_key_after_read(fd, __real_read(fd, buffer, size));
}
extern "C" ssize_t __wrap___read_chk(int fd, void* buffer, size_t size, size_t capacity) {
    return update_key_after_read(fd, __real___read_chk(fd, buffer, size, capacity));
}

int main(int argc, char** argv) {
    try {
        require(argc == 2, "expected OpenSSL executable");
        const process_test::TestDirectory fixture("dc24h-adcs-unit");
        const auto cert = fixture.path / "cert.pem";
        const auto key = fixture.path / "key.pem";
        const auto verification_time = std::time(nullptr) - 60;
        process_test::create_loopback_certificate(argv[1], cert, key, fixture.path / "openssl.log");
        rejects_in_place_key_update(cert, key);
        dc24h::adcs::Context context(cert, key);
        int pair[2];
        require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0,
                "socketpair failed");
        struct ClosePair { int* fds; ~ClosePair() { close(fds[0]); close(fds[1]); } } cleanup{pair};
        dc24h::adcs::Connection server(context, pair[0]);
        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> client_context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        require(client_context != nullptr, "client TLS context failed");
        SSL_CTX_set_verify(client_context.get(), SSL_VERIFY_PEER, nullptr);
        X509_VERIFY_PARAM_set_time(SSL_CTX_get0_param(client_context.get()), verification_time);
        require(SSL_CTX_load_verify_locations(client_context.get(), cert.c_str(), nullptr) == 1,
                "could not load the test certificate");
        std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(client_context.get()), SSL_free);
        require(client != nullptr, "client TLS session failed");
        require(SSL_set_fd(client.get(), pair[1]) == 1 && SSL_set1_host(client.get(), "localhost") == 1,
                "could not configure the TLS client");
        SSL_set_connect_state(client.get());
        bool client_complete = false, server_complete = false;
        for (int i = 0; i < 100 && !(client_complete && server_complete); ++i) {
            if (!client_complete) {
                const auto status = SSL_connect(client.get());
                if (status == 1) { client_complete = true; }
                else {
                    const auto error = SSL_get_error(client.get(), status);
                    require(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE,
                            "client handshake failed");
                }
            }
            if (!server_complete) {
                // An unrelated operation on this thread may have left errors.
                ERR_put_error(ERR_LIB_USER, 0, 1, __FILE__, __LINE__);
                const auto result = server.handshake();
                if (result.status == dc24h::adcs::IoStatus::complete) { server_complete = true; }
                else {
                    require(result.status == dc24h::adcs::IoStatus::want_read ||
                            result.status == dc24h::adcs::IoStatus::want_write,
                            "server handshake failed");
                }
            }
        }
        require(client_complete && server_complete, "handshake did not complete");
        require(SSL_version(client.get()) >= TLS1_2_VERSION, "legacy TLS was negotiated");
        const char payload[] = "HSUP ADBASE\n";
        require(SSL_write(client.get(), payload, sizeof(payload) - 1) == sizeof(payload) - 1,
                "client write failed");
        char buffer[100]{};
        ERR_put_error(ERR_LIB_USER, 0, 1, __FILE__, __LINE__);
        const auto result = server.receive(buffer, sizeof(buffer));
        require(result.status == dc24h::adcs::IoStatus::complete, "server read failed");
        require(std::string(buffer, result.bytes) == payload, "decrypted bytes differ");
        const int tiny = 1024;
        require(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &tiny, sizeof(tiny)) == 0, "send buffer limit failed");
        const std::string output(512 * 1024, 'x');
        using dc24h::adcs::IoStatus;
        const auto first = server.send(output.data(), output.size());
        require(first.status == IoStatus::want_write, "The first write must fill the nonblocking send buffer");
        std::string received;
        bool sent = false;
        char decoded[16384]{};
        for (int i=0; i<10000 && (!sent || received.size()!=output.size()); ++i) {
            pollfd ready{pair[0], POLLOUT, 0};
            if (!sent && poll(&ready, 1, 0) == 1 && (ready.revents & POLLOUT) != 0) {
                ERR_put_error(ERR_LIB_USER, 0, 1, __FILE__, __LINE__);
                const auto write = server.send(output.data(), output.size());
                if (write.status == IoStatus::complete) {
                    require(write.bytes == output.size(), "TLS write completion length");
                    sent = true;
                } else {
                    require(write.status == IoStatus::want_write, "TLS write retry failed");
                }
            }
            const int count = SSL_read(client.get(), decoded, sizeof(decoded));
            if (count > 0) { received.append(decoded, static_cast<std::size_t>(count)); }
            else {
                const int error = SSL_get_error(client.get(), count);
                require(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE, "Client read failed");
            }
        }
        require(sent && received == output, "TLS backpressure lost/duplicated bytes");
        require(server.send(output.data(), 0).status == IoStatus::error, "Empty TLS write accepted");
        require(server.send_close_notify().status == IoStatus::complete, "Server did not send close_notify");
        ERR_clear_error();
        const int eof = SSL_read(client.get(), decoded, sizeof(decoded));
        require(eof == 0 && SSL_get_error(client.get(), eof) == SSL_ERROR_ZERO_RETURN,
                "The client did not receive an authenticated TLS EOF");
        require(SSL_shutdown(client.get()) == 1, "The client did not reply with close_notify");
        require(server.receive(buffer, sizeof(buffer)).status == IoStatus::closed, "The server did not receive close_notify");
        std::cout << "ADCS handshake, receive, write retry and close_notify exchange OK\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return EXIT_FAILURE;
    }
}
