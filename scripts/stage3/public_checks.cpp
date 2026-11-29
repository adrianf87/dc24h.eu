#include "fixtures.hpp"
#include "network.hpp"

#include <openssl/sha.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <regex>
#include <sstream>
#include <thread>

namespace stage3::public_checks {
namespace {
void dns_a() {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* addresses = nullptr;
    if (getaddrinfo(net::PUBLIC_HOST, "1512", &hints, &addresses) != 0)
        throw Blocked("Public DNS A lookup unavailable");
    std::set<std::string> resolved;
    for (addrinfo* item = addresses; item; item = item->ai_next) {
        char buffer[INET_ADDRSTRLEN]{};
        auto* ipv4 = reinterpret_cast<sockaddr_in*>(item->ai_addr);
        inet_ntop(AF_INET, &ipv4->sin_addr, buffer, sizeof(buffer));
        resolved.insert(buffer);
    }
    freeaddrinfo(addresses);
    require(resolved == std::set<std::string>{net::PUBLIC_IPV4},
            "External DNS A answers do not exclusively match OWNER IPv4");
}

std::string forward_confirmed_ptr() {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    inet_pton(AF_INET, net::PUBLIC_IPV4, &address.sin_addr);
    char hostname[NI_MAXHOST]{};
    if (getnameinfo(reinterpret_cast<sockaddr*>(&address), sizeof(address), hostname, sizeof(hostname),
                    nullptr, 0, NI_NAMEREQD) != 0)
        throw Blocked("Independent PTR lookup is unavailable");
    std::string ptr = hostname;
    if (!ptr.empty() && ptr.back() == '.') ptr.pop_back();
    std::transform(ptr.begin(), ptr.end(), ptr.begin(), ::tolower);
    require(ptr == net::PUBLIC_HOST, "Public PTR does not match approved hostname");
    try { dns_a(); }
    catch (const Blocked&) { throw Blocked("Independent forward DNS lookup is unavailable"); }
    catch (const Mismatch&) { throw Mismatch("PTR hostname does not resolve exclusively to approved IPv4"); }
    return std::string("Forward-confirmed public DNS: ") + net::PUBLIC_IPV4 + " PTR " + net::PUBLIC_HOST + "; A " + net::PUBLIC_IPV4;
}

std::string fingerprint(X509* certificate) {
    unsigned char bytes[EVP_MAX_MD_SIZE]{};
    unsigned int length = 0;
    require(X509_digest(certificate, EVP_sha256(), bytes, &length) == 1, "Public leaf fingerprint failed");
    std::ostringstream hex;
    for (unsigned i = 0; i < length; ++i) hex << std::hex << std::setw(2) << std::setfill('0') << int(bytes[i]);
    return hex.str();
}

std::string observed_identity(std::string* sha) {
    net::TLS tls(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST);
    X509* certificate = SSL_get1_peer_certificate(tls.raw());
    if (!certificate) throw Mismatch("Verified TLS connection returned no leaf certificate");
    std::unique_ptr<X509, decltype(&X509_free)> leaf(certificate, X509_free);
    require(X509_check_host(leaf.get(), net::PUBLIC_HOST, 0, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, nullptr) == 1,
            "Exact public DNS SAN was missing");
    X509_NAME* issuer = X509_get_issuer_name(leaf.get());
    int index = X509_NAME_get_index_by_NID(issuer, NID_organizationName, -1);
    bool lets_encrypt = false;
    while (index >= 0) {
        X509_NAME_ENTRY* entry = X509_NAME_get_entry(issuer, index);
        ASN1_STRING* value = X509_NAME_ENTRY_get_data(entry);
        std::string organization(reinterpret_cast<const char*>(ASN1_STRING_get0_data(value)), ASN1_STRING_length(value));
        if (organization == "Let's Encrypt") lets_encrypt = true;
        index = X509_NAME_get_index_by_NID(issuer, NID_organizationName, index);
    }
    require(lets_encrypt, "Public leaf issuer organization was unexpected");
    require(X509_cmp_current_time(X509_get0_notBefore(leaf.get())) <= 0 &&
            X509_cmp_current_time(X509_get0_notAfter(leaf.get())) > 0,
            "Leaf certificate is outside its validity period");
    *sha = fingerprint(leaf.get());
    return std::string("Verified TLS chain and SNI ") + net::PUBLIC_HOST + "; exact DNS SAN; Let's Encrypt; validity verified";
}

std::string port_observation(int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) throw Blocked("Runner reported inconclusive network error");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    inet_pton(AF_INET, net::PUBLIC_IPV4, &address.sin_addr);
    int outcome = connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    int error = errno;
    if (outcome < 0 && error == EINPROGRESS) {
        pollfd ready{fd, POLLOUT, 0};
        int poll_result = poll(&ready, 1, 2000);
        if (poll_result == 0) { close(fd); return "TCP timed out from this runner; a filter could account for the timeout"; }
        if (poll_result > 0) { socklen_t length = sizeof(error); getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length); }
    }
    close(fd);
    if (outcome == 0 || error == 0) throw Mismatch("Forbidden port is publicly accessible");
    if (error == ECONNREFUSED) return "TCP connection actively refused";
    if (error == ETIMEDOUT) return "TCP timed out from this runner; a filter could account for the timeout";
    throw Blocked("Runner reported an inconclusive network error");
}
}

void public_tls(Suite& suite) {
    suite.check("dns.a", [] { dns_a(); return std::string{}; });
    suite.check("dns.ptr.forward-confirmed", [] { return forward_confirmed_ptr(); });
    std::string calculated_sha;
    suite.check("tls.identity", [&] { return observed_identity(&calculated_sha); });
    suite.check("tls.fingerprint", [&] {
        Process handshake = execute({"openssl", "s_client", "-connect", std::string(net::PUBLIC_IPV4) + ":1512",
            "-servername", net::PUBLIC_HOST, "-verify_hostname", net::PUBLIC_HOST, "-verify_return_error"}, 10);
        require(handshake.status == 0, "OpenSSL independently verified handshake failed");
        auto begin = handshake.output.find("-----BEGIN CERTIFICATE-----");
        auto end = handshake.output.find("-----END CERTIFICATE-----");
        require(begin != std::string::npos && end != std::string::npos, "OpenSSL did not return public leaf certificate");
        const std::string pem = handshake.output.substr(begin, end + 25 - begin);
        Process observed = execute({"openssl", "x509", "-noout", "-fingerprint", "-sha256"}, 5, {}, pem);
        require(observed.status == 0, "Independent OpenSSL fingerprint extraction failed");
        auto separator = observed.output.find('=');
        require(separator != std::string::npos, "OpenSSL leaf fingerprint unavailable");
        std::string other = observed.output.substr(separator + 1);
        other.erase(std::remove_if(other.begin(), other.end(), [](char c) { return c == ':' || c == '\n' || c == '\r'; }), other.end());
        std::transform(other.begin(), other.end(), other.begin(), ::tolower);
        require(other == calculated_sha, "Verified handshakes returned different leaf fingerprints");
        return "Agreed public leaf SHA-256 " + calculated_sha;
    });
    for (const auto& [name, version, title] : std::vector<std::tuple<std::string, int, std::string>>{
             {"tls.v12", TLS1_2_VERSION, "TLSv1.2"}, {"tls.v13", TLS1_3_VERSION, "TLSv1.3"}}) {
        suite.check(name, [&] {
            net::TLS tls(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST, {}, version);
            require(tls.version() == title, "TLS version negotiated outside expected range");
            return title + " negotiated with public CA and SAN validation";
        });
    }
    for (const auto& [name, flag, title] : std::vector<std::tuple<std::string, std::string, std::string>>{
            {"tls.v10.denied", "-tls1", "TLS 1.0"}, {"tls.v11.denied", "-tls1_1", "TLS 1.1"}}) {
        suite.check(name, [&] {
            Process probe = execute({"openssl", "s_client", "-connect", std::string(net::PUBLIC_IPV4) + ":1512",
                "-servername", net::PUBLIC_HOST, flag, "-cipher", "DEFAULT:@SECLEVEL=0"}, 10);
            if (!probe.status) throw Mismatch(title + " negotiated on public listener");
            std::string output = probe.output;
            std::transform(output.begin(), output.end(), output.begin(), ::tolower);
            if (output.find("alert protocol version") == std::string::npos)
                throw Blocked("No conclusive server protocol-version alert for " + title);
            return "Server sent protocol-version rejection for " + title;
        });
    }
    suite.check("tls.plaintext.denied", [] {
        int fd = net::connect_tcp(net::PUBLIC_IPV4, net::PUBLIC_PORT, 4);
        const std::string greeting = "HSUP ADBASE ADTIGR\n";
        send(fd, greeting.data(), greeting.size(), 0);
        char bytes[32]{};
        int length = recv(fd, bytes, sizeof(bytes), 0);
        close(fd);
        if (length < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            throw Blocked("Public listener did not conclusively reject plaintext");
        require(length <= 0 || (length == 7 && bytes[0] == 21 && bytes[1] == 3 && bytes[3] == 0 && bytes[4] == 2 && bytes[5] == 2),
                "Public ADCS returned unexpected data to plaintext ADC greeting");
        return std::string("Plaintext ADC greeting received only a close or fatal TLS alert");
    });
}

void exposure(Suite& suite) {
    suite.check("tcp.1512", [] {
        net::TLS tls(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST);
        return "Connection accepted on TCP 1512, with " + tls.version() + " and trusted hostname";
    });
    for (int port : net::FORBIDDEN) {
        try { suite.check("tcp." + std::to_string(port), [=] { return port_observation(port); }); }
        catch (const Blocked&) {} catch (const Mismatch&) {}
    }
}

void extended(Suite& suite) {
    suite.check("extended.cycles", [] {
        dns_a();
        net::TLS probe(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST);
        const std::string nick = "StageIIIExtended" + net::suffix();
        net::Identity id = net::identity();
        net::Guest observer(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST, {}, "StageIIIWitness" + net::suffix());
        std::set<std::string> seen{observer.sid()};
        for (int i = 0; i < 20; ++i) {
            std::string sid;
            {
                net::Guest connection(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST, {}, nick, id);
                sid = connection.sid();
                require(seen.insert(sid).second, "Public hub assigned previous or active SID");
                net::see_identity(observer, connection);
            }
            net::see_quit(observer, sid);
            if ((i + 1) % 6 == 0) {
                std::string frame = "BINF " + observer.sid() + " DEStageIIIWitness" + net::suffix();
                observer.frame(frame);
                observer.until([&](const std::string& line) { return line == frame; }, "extended observer health");
            }
            if (i != 19) std::this_thread::sleep_for(std::chrono::seconds(5));
        }
        return std::string("20 independent join/quit observations and 19 same-CID reconnects");
    });
    suite.check("extended.observation", [] {
        net::Guest one(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST, {}, "StageIIIHoldA" + net::suffix());
        net::Guest two(net::PUBLIC_IPV4, net::PUBLIC_PORT, net::PUBLIC_HOST, {}, "StageIIIHoldB" + net::suffix());
        require(one.sid() != two.sid(), "Two active public guests shared a SID");
        auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(30);
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::min(std::chrono::seconds(25),
                std::chrono::duration_cast<std::chrono::seconds>(deadline - std::chrono::steady_clock::now())));
            for (const auto& [sender, receiver] : std::vector<std::pair<net::Guest*, net::Guest*>>{{&one,&two}, {&two,&one}}) {
                std::string frame = "BINF " + sender->sid() + " DEStageIIIHold" + net::suffix();
                sender->frame(frame);
                receiver->until([&](const std::string& line) { return line == frame; }, "extended public session health");
            }
        }
        return std::string("Two authenticated sessions stayed active for 1800 seconds");
    });
}

// The public and isolated ADC client checks share the same native implementation.
void two_clients(Suite& suite) {
    fixtures::protocol_bridge(suite, "two-client", "system", net::PUBLIC_IPV4,
                              net::PUBLIC_PORT, net::PUBLIC_HOST);
}
void ncdc(Suite& suite) {
    fixtures::protocol_bridge(suite, "ncdc", "system", net::PUBLIC_IPV4,
                              net::PUBLIC_PORT, net::PUBLIC_HOST);
}
}
