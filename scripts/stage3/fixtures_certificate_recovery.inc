void check_pair_recovery(const fs::path& binary, const fs::path& config, const TlsCredentials& original,
                         const TlsCredentials& replacement) {
    const auto root = config.parent_path();
    const TlsCredentials backup{root / "backup.pem", root / "backup.key"};
    const TlsCredentials installed{root / "installed.pem", root / "installed.key"};
    const auto copy = [](const TlsCredentials& source, const TlsCredentials& destination) {
        write_private_file(destination.cert, read_file(source.cert));
        write_private_file(destination.key, read_file(source.key));
    };
    const auto config_accepts = [&](const TlsCredentials& pair, bool expected) {
        write_config(config, pair);
        const auto result = command({binary.string(), "--config", config.string(), "--check-config"}, 10s, root);
        expect((result.status == 0) == expected, "C++ configuration accepted the wrong TLS pair state");
    };
    copy(original, backup);
    copy(original, installed);
    check_pair(installed);
    config_accepts(installed, true);
    config_accepts({installed.cert, replacement.key}, false);
    check_pair(replacement);
    copy(replacement, installed);
    config_accepts(installed, true);
    copy(backup, installed);
    expect(file_sha256(installed.cert) == file_sha256(original.cert) &&
           file_sha256(installed.key) == file_sha256(original.key), "Restored pair differed from the backup");
    check_pair(installed);
    config_accepts(installed, true);
}

std::string verification_rejection(const TlsContext& context, const TlsCredentials& pair, long expected,
                                   const std::string& category) {
    const TlsContext server(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    require(server && SSL_CTX_use_certificate_chain_file(server.get(), pair.cert.c_str()) == 1 &&
            SSL_CTX_use_PrivateKey_file(server.get(), pair.key.c_str(), SSL_FILETYPE_PEM) == 1,
            "Cannot load synthetic certificate fixture");
    const auto listener = bind_ipv4_loopback();
    require(::listen(listener.get(), 1) == 0, "Cannot listen for TLS fixture");
    std::exception_ptr server_error;
    std::jthread peer([&] {
        try {
            require(wait_socket(listener.get(), POLLIN, Clock::now() + 4s), "TLS fixture did not receive a connection");
            const Fd socket(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
            const timeval timeout{4, 0};
            require(socket.get() >= 0 &&
                    ::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                    ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0, "Cannot accept TLS fixture");
            const TlsSession session(SSL_new(server.get()), SSL_free);
            require(session && SSL_set_fd(session.get(), socket.get()) == 1, "Cannot configure TLS fixture session");
            // A client-side verification failure ends the server handshake.
            SSL_accept(session.get());
        } catch (...) {
            server_error = std::current_exception();
        }
    });
    long rejected = X509_V_OK;
    try {
        const Tls client(context, {loopback, ipv4_socket_port(listener), "localhost"});
    } catch (const CertificateError& error) {
        rejected = error.code;
    }
    peer.join();
    if (server_error) {
        std::rethrow_exception(server_error);
    }
    expect(rejected == expected, "TLS did not reject the synthetic certificate for the expected reason");
    return "OpenSSL verification code " + std::to_string(rejected) + " (" + category + ")";
}
