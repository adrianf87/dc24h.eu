#include "network.hpp"

#include "tls_test_credentials.hpp"

#include <algorithm>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <set>
#include <system_error>
#include <thread>

#include <sys/socket.h>

namespace stage3 {
namespace {

constexpr auto loopback = "127.0.0.1";

void write_config(const fs::path& config, const TlsCredentials& credentials, unsigned idle = 25,
                  unsigned port = 0, std::string_view policy = {}) {
    write_private_file(config,
        "[network]\nlisten=none\nadcs_listen=127.0.0.1:" + std::to_string(port) +
        "\nidle_timeout=" + std::to_string(idle) + "\nmax_connections=8\n"
        "\n[tls]\ncertificate=" + credentials.cert.string() + "\nprivate_key=" + credentials.key.string() +
        "\n\n[database]\nenabled=off\n\n[authentication]\nenabled=off\n\n[api]\nenabled=off\n\n" +
        std::string(policy) + "\n");
}

class Hub {
public:
    Hub(const fs::path& binary, const fs::path& config) {
        const auto log = config.parent_path() / "hub.log";
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600));
        child_ = std::make_unique<Child>(std::vector<std::string>{binary.string(), "--config", config.string()},
                                         input.get(), output.get(), output.get(), std::vector<std::string>{},
                                         false, config.parent_path());
        endpoint.port = wait_hub_listener(*child_, log, "ADCS listening on 127.0.0.1:");
        const auto transcript = read_file(log);
        expect(transcript.find("Network listening on") == transcript.npos &&
               transcript.find("Local API listening") == transcript.npos, "An undeclared plaintext or API listener started");
    }

    ~Hub() {
        try {
            if (!child_->poll()) {
                child_->signal(SIGTERM, "Stage III loopback hub");
                child_->wait(3s, "Stage III loopback hub shutdown");
            }
        } catch (const std::exception&) {
            // Child destroys and reaps a process that exceeds its grace period.
        }
    }

    pid_t pid() const { return child_->pid(); }
    Endpoint endpoint{loopback, 0, "localhost"};

private:
    std::unique_ptr<Child> child_;
};

struct LocalCredentials {
    explicit LocalCredentials(const fs::path& path)
        : factory(tool("openssl"), path), issuer(factory.authority("trusted", "Stage III synthetic trusted CA")),
          original(factory.server("original", issuer, "localhost")), context(client_context(issuer.cert)) {}

    TlsTestCredentials factory;
    TlsCredentials issuer;
    TlsCredentials original;
    TlsContext context;
};

void check_pair(const TlsCredentials& pair) {
    const TlsContext ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    expect(ctx && SSL_CTX_use_certificate_chain_file(ctx.get(), pair.cert.c_str()) == 1 &&
           SSL_CTX_use_PrivateKey_file(ctx.get(), pair.key.c_str(), SSL_FILETYPE_PEM) == 1 &&
           SSL_CTX_check_private_key(ctx.get()) == 1, "Certificate and key did not match");
}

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

void tls_fixtures(Suite& suite, const fs::path& binary, const fs::path& work) {
    const LocalCredentials trust(work);
    const auto config = work / "hub.ini";
    write_config(config, trust.original);
    suite.check("tls.control", [&] {
        const Hub hub(binary, config);
        const Tls peer(trust.context, hub.endpoint);
    });
    const auto foreign = trust.factory.authority("foreign", "Stage III synthetic foreign CA");
    struct Invalid {
        const char* id;
        const TlsCredentials& issuer;
        const char* host;
        CertificateValidity validity;
        long code;
        const char* reason;
    };
    const std::array invalid{
        Invalid{"tls.untrusted", foreign, "localhost", CertificateValidity::current, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                "local issuer not found"},
        Invalid{"tls.san", trust.issuer, "wrong.invalid", CertificateValidity::current, X509_V_ERR_HOSTNAME_MISMATCH,
                "DNS hostname mismatch"},
        Invalid{"tls.expired", trust.issuer, "localhost", CertificateValidity::expired, X509_V_ERR_CERT_HAS_EXPIRED,
                "certificate expired"},
        Invalid{"tls.future", trust.issuer, "localhost", CertificateValidity::future, X509_V_ERR_CERT_NOT_YET_VALID,
                "certificate not yet valid"},
    };
    for (const auto& fixture : invalid) {
        suite.check(fixture.id, [&](std::string& observed) {
            const auto pair = trust.factory.server(fixture.id, fixture.issuer, fixture.host, false, fixture.validity);
            observed = verification_rejection(trust.context, pair, fixture.code, fixture.reason);
        });
    }

    const auto replacement = trust.factory.server("replacement", trust.issuer, "localhost");
    unsigned port = 0;
    std::string url;
    {
        const Hub hub(binary, config);
        port = hub.endpoint.port;
        suite.check("keyp.correct", [&] {
            url = keyprint_url(trust.context, hub.endpoint, loopback);
            check_pin(trust.context, hub.endpoint, url, true);
        });
        suite.check("keyp.incorrect", [&] {
            const auto offset = url.find("SHA256/");
            const auto bogus = url.substr(0, offset) + "SHA256/" + keyprint("unrelated synthetic certificate");
            check_pin(trust.context, hub.endpoint, bogus, false);
        });
    }
    write_config(config, replacement, 25, port);
    {
        const Hub hub(binary, config);
        suite.check("keyp.stale", [&] {
            expect(hub.endpoint.port == port, "Rotation did not reuse the same isolated endpoint");
            check_pin(trust.context, hub.endpoint, url, false);
        });
        suite.check("keyp.rotation", [&] {
            const auto next = keyprint_url(trust.context, hub.endpoint, loopback);
            expect(next != url, "Replacement certificate reused the previous pin");
            check_pin(trust.context, hub.endpoint, next, true);
        });
    }
    suite.check("tls.pair.rollback", [&] { check_pair_recovery(binary, config, trust.original, replacement); });
}

void two_clients(Suite& suite, const fs::path& binary, const fs::path& work) {
    const LocalCredentials trust(work);
    const auto config = work / "hub.ini";
    write_config(config, trust.original);
    {
        const Hub hub(binary, config);
        two_client_protocol(suite, trust.context, hub.endpoint);
    }
    suite.check("guests.permissions", [&] {
        write_config(config, trust.original, 25, 0, "[chat]\npublic_enabled=off\nprivate_enabled=off\n"
                                                  "[search]\nguest_queries=off\n");
        const Hub hub(binary, config);
        Guest a(trust.context, hub.endpoint, "StageIIIPermissionA");
        Guest b(trust.context, hub.endpoint, "StageIIIPermissionB");
        a.see_identity("StageIIIPermissionB", {}, b.sid());
        b.see_identity("StageIIIPermissionA", {}, a.sid());
        const std::array denied{std::pair{"BMSG", std::string(" stage3-denied")},
            std::pair{"DMSG", " " + b.sid() + " stage3-denied PM" + a.sid()},
            std::pair{"DSCH", " " + b.sid() + " ANStageIIIDenied"}};
        for (const auto& [command, parameters] : denied) {
            const auto frame = std::string(command) + " " + a.sid() + parameters;
            a.send(frame);
            a.until([&](const auto& response) {
                const auto parts = fields(response);
                return has_prefix(response, "ISTA", "125") && std::ranges::find(parts, std::string("FC") + command) != parts.end();
            }, "guest permission confirmation");
            const auto fence = "BINF " + a.sid() + " DEAllowed" + suffix();
            a.send(fence);
            expect(b.until([&](const auto& response) { return response == fence || response == frame; }, "permission relay fence") == fence,
                   "A denied guest command reached its target");
        }
    });
}

void stability(Suite& suite, const fs::path& binary, const fs::path& work) {
    const LocalCredentials trust(work);
    const auto config = work / "hub.ini";
    write_config(config, trust.original);
    suite.check("stability.config", [&] {
        checked({binary.string(), "--config", config.string(), "--check-config"}, 30s, work);
        const auto generated = read_file(config);
        expect(generated.find("\nlisten=none\nadcs_listen=127.0.0.1:0\n") != generated.npos &&
               generated.find("[database]\nenabled=off\n") != generated.npos &&
               generated.find("[authentication]\nenabled=off\n") != generated.npos &&
               generated.find("[api]\nenabled=off\n") != generated.npos,
               "Configuration permitted a Stage III-excluded facility");
    });
    {
        const Hub hub(binary, config);
        suite.check("stability.cycles", [&](std::string& observed) {
            Guest witness(trust.context, hub.endpoint, "StageIIILoopObserver");
            const auto descriptors = [&] {
                const auto path = fs::path("/proc") / std::to_string(hub.pid()) / "fd";
                return std::distance(fs::directory_iterator(path), fs::directory_iterator());
            };
            const auto baseline = descriptors();
            const auto identity = new_identity();
            std::set<std::string> used{witness.sid()};
            for (int i = 0; i < 20; ++i) {
                std::string sid;
                {
                    const Guest peer(trust.context, hub.endpoint, "StageIIICycle", identity);
                    sid = peer.sid();
                    expect(used.insert(sid).second, "Hub assigned a previous or active SID");
                    witness.see_identity("StageIIICycle", identity.cid, sid);
                }
                witness.see_quit(sid);
            }
            const auto deadline = Clock::now() + 2s;
            while (descriptors() > baseline && Clock::now() < deadline) {
                std::this_thread::sleep_for(20ms);
            }
            expect(descriptors() <= baseline, "Hub descriptors accumulated across guest cycles");
            observed = "20 join/quit cycles with unique SIDs, one reused CID, and no descriptor growth";
        });
        suite.check("stability.refusal", [&](std::string& observed) {
            const auto bound = bind_ipv4_loopback();
            const Endpoint refused{loopback, ipv4_socket_port(bound), "localhost"};
            const auto identity = new_identity();
            std::set<std::string> seen;
            for (int i = 0; i < 10; ++i) {
                try {
                    const auto connection = connect_tcp(refused, 1s);
                    throw Mismatch("Intentional refusal fixture accepted TCP");
                } catch (const std::system_error& error) {
                    expect(error.code() == std::errc::connection_refused, "Intentional fixture did not generate TCP refusal");
                }
                const Guest peer(trust.context, hub.endpoint, "StageIIIRefused", identity);
                expect(seen.insert(peer.sid()).second, "Repeated return reused a SID");
            }
            observed = "10 intentional TCP refusals followed by verified same-CID ADCS logins";
        });
        suite.check("stability.interruption", [&] {
            const auto identity = new_identity();
            Guest observer(trust.context, hub.endpoint, "StageIIIAbortWitness");
            std::string dropped;
            {
                Guest peer(trust.context, hub.endpoint, "StageIIIAbort", identity);
                dropped = peer.sid();
                observer.see_identity("StageIIIAbort", identity.cid, dropped);
                peer.tls().write("BMSG " + dropped + " staged-partial");
                peer.tls().reset_on_close();
            }
            observer.until([&](const auto& frame) {
                return has_prefix(frame, "IQUI", dropped) || has_prefix(frame, "BMSG", dropped);
            }, "interrupted message");
            expect(observer.message_frames() == 0, "An incomplete message was delivered");
            const Guest returned(trust.context, hub.endpoint, "StageIIIAbort", identity);
            expect(returned.sid() != dropped, "Interrupted guest reused its SID");
            observer.see_identity("StageIIIAbort", identity.cid, returned.sid());
        });
        suite.check("stability.observation", [&](std::string& observed) {
            Guest a(trust.context, hub.endpoint, "StageIIIMulti1");
            Guest b(trust.context, hub.endpoint, "StageIIIMulti2");
            Guest c(trust.context, hub.endpoint, "StageIIIMulti3");
            expect(std::set{a.sid(), b.sid(), c.sid()}.size() == 3, "Concurrent guests shared a SID");
            for (int i = 0; i < 4; ++i) {
                for (const auto& [sender, receiver] : {std::pair{&a, &b}, std::pair{&b, &c}, std::pair{&c, &a}}) {
                    const auto frame = "BMSG " + sender->sid() + " stage3-live-" + suffix();
                    sender->send(frame);
                    receiver->see_exact(frame, "concurrent guest chat");
                }
                std::this_thread::sleep_for(1s);
            }
            observed = "Three simultaneous guests exchanged attributed chat over four seconds";
        });
        suite.check("stability.ncdc", [&] { real_ncdc(nullptr, trust.context, hub.endpoint, loopback); });
    }

    write_config(config, trust.original, 2);
    suite.check("stability.idle", [&](std::string& observed) {
        const Hub hub(binary, config);
        const auto identity = new_identity();
        std::string old_sid;
        {
            Guest guest(trust.context, hub.endpoint, "StageIIIIdle", identity);
            old_sid = guest.sid();
            const auto started = Clock::now();
            guest.until([](const auto& frame) { return has_prefix(frame, "ISTA", "230"); }, "server idle status", 5s);
            guest.until([&](const auto& frame) { return has_prefix(frame, "IQUI", old_sid); }, "server idle quit", 3s);
            guest.expect_closed();
            const auto elapsed = Clock::now() - started;
            expect(elapsed >= 1s && elapsed <= 5s, "Idle deadline was outside the expected fixture bound");
        }
        const Guest returned(trust.context, hub.endpoint, "StageIIIIdle", identity);
        expect(returned.sid() != old_sid, "Idle-disconnected guest reused its SID");
        observed = "Server emitted idle status and quit, closed TLS, and admitted the same CID under a new SID";
    });
}

} // namespace

void run_fixture(Suite& suite, const fs::path& binary, const fs::path& work) {
    if (suite.group == "two-client") {
        two_clients(suite, binary, work);
    } else if (suite.group == "tls-fixtures") {
        tls_fixtures(suite, binary, work);
    } else {
        require(suite.group == "stability", "Unknown Stage III loopback group");
        stability(suite, binary, work);
    }
}

} // namespace stage3
