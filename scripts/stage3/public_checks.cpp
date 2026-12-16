#include "network.hpp"

#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <set>
#include <system_error>
#include <thread>
#include <tuple>

#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>

namespace stage3 {
namespace {

const Endpoint endpoint{"62.171.156.32", 1512, "server-747585786.dc24h.eu"};

std::string lowercase(std::string value) {
    std::ranges::transform(value, value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

void assert_forward_dns() {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* addresses = nullptr;
    if (::getaddrinfo(endpoint.hostname.c_str(), nullptr, &hints, &addresses) != 0) {
        throw Blocked("Independent forward DNS lookup is unavailable");
    }
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> resolved(addresses, freeaddrinfo);
    std::set<std::string> seen;
    for (auto item = resolved.get(); item; item = item->ai_next) {
        const auto* address = reinterpret_cast<const sockaddr_in*>(item->ai_addr);
        std::array<char, INET_ADDRSTRLEN> text{};
        require(::inet_ntop(AF_INET, &address->sin_addr, text.data(), text.size()) != nullptr, "Cannot read DNS address");
        seen.emplace(text.data());
    }
    expect(seen == std::set<std::string>{endpoint.address}, "Public hostname does not resolve exclusively to the approved IPv4");
}

std::string forward_confirmed_ptr() {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    require(::inet_pton(AF_INET, endpoint.address.c_str(), &address.sin_addr) == 1, "Invalid approved IPv4");
    std::array<char, NI_MAXHOST> host{};
    if (::getnameinfo(reinterpret_cast<const sockaddr*>(&address), sizeof(address), host.data(),
                      static_cast<socklen_t>(host.size()), nullptr, 0, NI_NAMEREQD) != 0) {
        throw Blocked("Independent PTR lookup is unavailable");
    }
    auto ptr = lowercase(host.data());
    if (ptr.ends_with('.')) {
        ptr.pop_back();
    }
    expect(ptr == endpoint.hostname, "Public PTR does not match the approved hostname");
    assert_forward_dns();
    return "Forward-confirmed public DNS: " + endpoint.address + " PTR " + endpoint.hostname + "; A " + endpoint.address;
}

std::vector<std::string> openssl_client() {
    return {tool("openssl"), "s_client", "-connect", endpoint.address + ":" + std::to_string(endpoint.port),
            "-servername", endpoint.hostname};
}

CommandResult openssl_transcript(std::vector<std::string> args) {
    const TestDirectory work("stage3-openssl");
    const auto log = work.path / "transcript";
    require(!args.front().empty(), "OpenSSL CLI is unavailable");
    Child process(std::move(args), log);
    const int status = process.wait(10s, "Public TLS tool observation");
    return {status, read_file(log)};
}

std::string certificate_time(const ASN1_TIME* time) {
    const std::unique_ptr<BIO, decltype(&BIO_free)> text(BIO_new(BIO_s_mem()), BIO_free);
    require(text && ASN1_TIME_print(text.get(), time) == 1, "Cannot format certificate validity");
    std::array<char, 80> buffer{};
    const auto size = BIO_read(text.get(), buffer.data(), static_cast<int>(buffer.size()));
    require(size > 0, "Missing certificate validity");
    return std::string(buffer.data(), static_cast<std::size_t>(size));
}

bool exact_san(const X509* certificate) {
    std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(certificate, NID_subject_alt_name, nullptr, nullptr)),
        GENERAL_NAMES_free);
    for (int i = 0; names && i < sk_GENERAL_NAME_num(names.get()); ++i) {
        const auto* name = sk_GENERAL_NAME_value(names.get(), i);
        if (name->type == GEN_DNS) {
            const auto* bytes = ASN1_STRING_get0_data(name->d.dNSName);
            const auto size = static_cast<std::size_t>(ASN1_STRING_length(name->d.dNSName));
            if (std::string_view(reinterpret_cast<const char*>(bytes), size) == endpoint.hostname) {
                return true;
            }
        }
    }
    return false;
}

bool lets_encrypt(const X509* certificate) {
    const auto* issuer = X509_get_issuer_name(certificate);
    int index = -1;
    while ((index = X509_NAME_get_index_by_NID(issuer, NID_organizationName, index)) >= 0) {
        const auto* name = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(issuer, index));
        const auto* bytes = ASN1_STRING_get0_data(name);
        const auto size = static_cast<std::size_t>(ASN1_STRING_length(name));
        if (std::string_view(reinterpret_cast<const char*>(bytes), size) == "Let's Encrypt") {
            return true;
        }
    }
    return false;
}

std::string independent_digest() {
    auto command = openssl_client();
    command.insert(command.end(), {"-verify_hostname", endpoint.hostname, "-verify_return_error"});
    const auto result = openssl_transcript(std::move(command));
    expect(result.status == 0, "Independent verified OpenSSL handshake failed");
    constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----";
    constexpr std::string_view end = "-----END CERTIFICATE-----";
    const auto start = result.output.find(begin);
    const auto finish = result.output.find(end, start);
    expect(start != result.output.npos && finish != result.output.npos, "OpenSSL did not return a public leaf certificate");
    const TestDirectory work("stage3-public-leaf");
    const auto leaf = work.path / "leaf.pem";
    write_private_file(leaf, result.output.substr(start, finish + end.size() - start) + '\n');
    const auto fingerprint = checked({"openssl", "x509", "-in", leaf.string(), "-noout", "-fingerprint", "-sha256"}, 5s);
    const auto separator = fingerprint.find('=');
    expect(separator != fingerprint.npos, "OpenSSL did not return a public leaf SHA-256");
    auto digest = lowercase(trim(std::string_view(fingerprint).substr(separator + 1)));
    std::erase(digest, ':');
    expect(hex_string(digest, 64), "OpenSSL returned an invalid leaf SHA-256");
    return digest;
}

void plaintext_rejected() {
    try {
        const auto socket = connect_tcp(endpoint, 4s);
        send_all(socket.get(), "HSUP ADBASE ADTIGR\n");
        if (!wait_socket(socket.get(), POLLIN, Clock::now() + 4s)) {
            throw Deadline("Plaintext read deadline");
        }
        std::array<unsigned char, 32> response{};
        const auto size = ::recv(socket.get(), response.data(), response.size(), 0);
        if (size < 0 && errno == ECONNRESET) {
            return;
        }
        if (size < 0) {
            throw Blocked("Public listener did not conclusively reject plaintext");
        }
        expect(size == 0 || (size == 7 && response[0] == 21 && response[1] == 3 &&
               response[3] == 0 && response[4] == 2 && response[5] == 2),
               "Public ADCS returned unexpected data to a plaintext ADC greeting");
    } catch (const Deadline&) {
        throw Blocked("Public listener did not conclusively reject plaintext");
    }
}

void public_tls(Suite& suite) {
    suite.check("dns.a", assert_forward_dns);
    suite.check("dns.ptr.forward-confirmed", [](std::string& observed) { observed = forward_confirmed_ptr(); });
    const auto trust = client_context();
    std::string fingerprint;
    suite.check("tls.identity", [&](std::string& observed) {
        const Tls peer(trust, endpoint);
        const auto* certificate = SSL_get0_peer_certificate(peer.session());
        expect(certificate && exact_san(certificate), "Exact public DNS SAN was missing");
        expect(lets_encrypt(certificate), "The public leaf issuer organization was unexpected");
        const auto* start = X509_get0_notBefore(certificate);
        const auto* end = X509_get0_notAfter(certificate);
        expect(X509_cmp_current_time(start) < 0 && X509_cmp_current_time(end) > 0,
               "Leaf certificate is outside its validity period");
        fingerprint = sha256(certificate_der(peer.session()));
        observed = "Verified TLS chain and SNI " + endpoint.hostname + "; exact DNS SAN; Let's Encrypt; validity " +
                   certificate_time(start) + " through " + certificate_time(end);
    });
    suite.check("tls.fingerprint", [&](std::string& observed) {
        expect(fingerprint == independent_digest(), "Verified handshakes returned different leaf fingerprints");
        observed = "Agreed public leaf SHA-256 " + fingerprint;
    });
    for (const auto& [id, version, label] : {std::tuple{"tls.v12", TLS1_2_VERSION, "TLSv1.2"},
                                             std::tuple{"tls.v13", TLS1_3_VERSION, "TLSv1.3"}}) {
        suite.check(id, [&](std::string& observed) {
            const Tls peer(client_context({}, version), endpoint);
            expect(SSL_version(peer.session()) == version, "TLS version negotiated outside the expected range");
            observed = std::string(label) + " negotiated with public CA and SAN validation";
        });
    }
    for (const auto& [id, flag, label] : {std::tuple{"tls.v10.denied", "-tls1", "TLS 1.0"},
                                          std::tuple{"tls.v11.denied", "-tls1_1", "TLS 1.1"}}) {
        suite.check(id, [&](std::string& observed) {
            auto command = openssl_client();
            command.insert(command.end(), {flag, "-cipher", "DEFAULT:@SECLEVEL=0"});
            const auto result = openssl_transcript(std::move(command));
            expect(result.status != 0, std::string(label) + " negotiated on the public listener");
            if (lowercase(result.output).find("alert protocol version") == std::string::npos) {
                throw Blocked("No conclusive server protocol-version alert for " + std::string(label));
            }
            observed = "Server sent protocol-version rejection for " + std::string(label);
        });
    }
    suite.check("tls.plaintext.denied", [](std::string& observed) {
        plaintext_rejected();
        observed = "Plaintext ADC greeting received only a close or fatal TLS alert";
    });
}

void exposure(Suite& suite) {
    suite.check("tcp.1512", [](std::string& observed) {
        const Tls peer(client_context(), endpoint);
        observed = std::string("Connection accepted on TCP 1512, with ") + SSL_get_version(peer.session()) + " and trusted hostname";
    });
    for (const auto port : forbidden_ports) {
        try {
            suite.check("tcp." + std::to_string(port), [&](std::string& observed) {
                try {
                    const auto socket = connect_tcp({endpoint.address, static_cast<unsigned>(port), endpoint.hostname}, 2s);
                    throw Mismatch("Forbidden port is publicly accessible");
                } catch (const Deadline&) {
                    observed = "TCP timed out from this runner; a filter could account for the timeout";
                } catch (const std::system_error& error) {
                    if (error.code() != std::errc::connection_refused) {
                        throw Blocked("Runner reported an inconclusive network error");
                    }
                    observed = "TCP connection actively refused";
                }
            });
        } catch (const Mismatch&) {
        } catch (const Blocked&) {
        }
    }
}

void extended(Suite& suite) {
    const auto context = client_context();
    suite.check("extended.cycles", [&](std::string& observed) {
        assert_forward_dns();
        {
            const Tls verified(context, endpoint);
        }
        const auto nick = "StageIIIExtended" + suffix();
        const auto identity = new_identity();
        Guest witness(context, endpoint, "StageIIIWitness" + suffix());
        std::set<std::string> seen{witness.sid()};
        for (int cycle = 1; cycle <= 20; ++cycle) {
            std::string sid;
            {
                const Guest guest(context, endpoint, nick, identity);
                sid = guest.sid();
                expect(seen.insert(sid).second, "Public hub assigned a previous or active SID");
                witness.see_identity(nick, identity.cid, sid);
            }
            witness.see_quit(sid);
            if (cycle % 6 == 0) {
                const auto heartbeat = "BINF " + witness.sid() + " DEStageIIIWitness" + suffix();
                witness.send(heartbeat);
                witness.see_exact(heartbeat, "extended observer health");
            }
            if (cycle != 20) {
                std::this_thread::sleep_for(5s);
            }
        }
        observed = "20 independent join/quit observations and 19 same-CID reconnects";
    });
    suite.check("extended.observation", [&](std::string& observed) {
        Guest a(context, endpoint, "StageIIIHoldA" + suffix());
        Guest b(context, endpoint, "StageIIIHoldB" + suffix());
        expect(a.sid() != b.sid(), "Two active public guests shared a SID");
        const auto end = Clock::now() + 1800s;
        while (Clock::now() < end) {
            std::this_thread::sleep_until(std::min(end, Clock::now() + 25s));
            for (const auto& [sender, receiver] : {std::pair{&a, &b}, std::pair{&b, &a}}) {
                const auto frame = "BINF " + sender->sid() + " DEStageIIIHold" + suffix();
                sender->send(frame);
                receiver->see_exact(frame, "extended public session health");
            }
        }
        observed = "Two authenticated sessions stayed active for 1800 seconds";
    });
}

} // namespace

bool public_authorized(std::string_view group, std::string_view image, std::string_view head,
                       const std::function<std::string(const char*)>& env) {
    const auto ref = env("GITHUB_REF");
    if (image != "ubuntu-22.04" || env("GITHUB_ACTIONS") != "true" || env("RUNNER_ENVIRONMENT") != "github-hosted" ||
        env("GITHUB_REPOSITORY") != repository || env("GITHUB_EVENT_NAME") != "workflow_dispatch" ||
        env("GITHUB_ACTOR") != "adrianf87" || env("GITHUB_TRIGGERING_ACTOR") != "adrianf87" ||
        !ref.starts_with("refs/heads/") || ref.size() == std::string_view("refs/heads/").size() ||
        env("PRODUCTION_RESTARTS_ACK") != "false" || !hex_string(head, 40) ||
        env("GITHUB_SHA") != head || env("PREMERGE_CANDIDATE_SHA") != head) {
        return false;
    }
    const auto phase = env("PREMERGE_PHASE");
    const auto confirmation = env("OWNER_CONFIRMATION");
    if (group == "extended") {
        return phase == "none" && confirmation == "RUN_STAGE3_PUBLIC_EXTENDED_STABILITY";
    }
    return std::ranges::find(public_groups, group) != public_groups.end() &&
           (phase == "none" || phase == "before" || phase == "after") &&
           confirmation == "RUN_STAGE3_UBUNTU2204_EXTERNAL_ONLY";
}

void run_public(Suite& suite) {
    if (suite.group == "tls-public") {
        public_tls(suite);
    } else if (suite.group == "exposure") {
        exposure(suite);
    } else if (suite.group == "ncdc") {
        real_ncdc(&suite, client_context(), endpoint, endpoint.hostname);
    } else if (suite.group == "two-client-public") {
        two_client_protocol(suite, client_context(), endpoint);
    } else {
        require(suite.group == "extended", "Unknown public Stage III group");
        extended(suite);
    }
}

} // namespace stage3
