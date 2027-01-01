void replace_text(std::string& text, std::string_view from, std::string_view to) {
    for (std::size_t offset = 0; (offset = text.find(from, offset)) != text.npos; offset += to.size()) {
        text.replace(offset, from.size(), to);
    }
}

TlsCredentials make_preview_certificate(const fs::path& directory, const std::string& openssl) {
    TlsCredentials credentials{directory / "preview.pem", directory / "preview.key"};
    create_loopback_certificate(openssl, credentials.cert, credentials.key, directory / "openssl.log",
                                "DNS:dc24h.eu,IP:127.0.0.1", apache_hostname);
    return credentials;
}

Fd reserve_apache_port(bool ipv6, unsigned port) {
    Fd socket(::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    check_socket(socket.get(), "Open loopback reservation");
    if (ipv6) {
        const int yes = 1;
        check_socket(::setsockopt(socket.get(), IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)), "Set IPv6-only socket");
        const auto address = ipv6_address(port);
        check_socket(::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Bind IPv6 loopback");
    } else {
        const auto address = ipv4_address(port);
        check_socket(::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Bind IPv4 loopback");
    }
    return socket;
}

unsigned socket_port(const Fd& socket) {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    check_socket(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &size), "Read IPv4 loopback port");
    return ntohs(address.sin_port);
}

Fd connect_apache(unsigned port, bool ipv6) {
    Fd socket(::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    check_socket(socket.get(), "Open Apache client");
    const timeval timeout{3, 0};
    check_socket(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), "Set read timeout");
    check_socket(::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)), "Set write timeout");
    if (ipv6) {
        const auto address = ipv6_address(port);
        check_socket(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Connect to Apache");
    } else {
        const auto address = ipv4_address(port);
        check_socket(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Connect to Apache");
    }
    return socket;
}

TlsSession apache_tls_session(const TlsContext& context, const Fd& socket, const char* hostname) {
    TlsSession session(SSL_new(context.get()), SSL_free);
    require(session && SSL_set_fd(session.get(), socket.get()) == 1 &&
            SSL_set_tlsext_host_name(session.get(), hostname) == 1 &&
            SSL_set1_host(session.get(), hostname) == 1, "Cannot configure Apache TLS client");
    return session;
}

std::string_view HttpResponse::header(std::string_view name) const {
    const auto found = headers.find(lower(name));
    return found == headers.end() ? std::string_view{} : std::string_view(found->second);
}
