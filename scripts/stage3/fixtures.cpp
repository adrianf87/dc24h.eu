#include "fixtures.hpp"
#include "network.hpp"

#include <openssl/sha.h>
#include <openssl/x509.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <atomic>
#include <regex>
#include <thread>
#include <chrono>

namespace stage3::fixtures {
namespace {
struct Pair { fs::path cert, key; };

void successful(const std::vector<std::string>& cmd, int seconds = 30, const std::string& input = {}) {
    if (execute(cmd, seconds, {}, input).status) throw Mismatch("Isolated OpenSSL or hub fixture command failed");
}

fs::path authority(const fs::path& root) {
    fs::create_directory(root);
    fs::path config = root / "openssl.cnf";
    write_file(config, "[ca]\ndefault_ca = stage3\n[stage3]\ndatabase = " + (root / "index").string() +
        "\nserial = " + (root / "serial").string() + "\nnew_certs_dir = " + root.string() +
        "\ncertificate = " + (root / "ca.pem").string() + "\nprivate_key = " + (root / "ca.key").string() +
        "\ndefault_md = sha256\npolicy = stage3_dn\n[stage3_dn]\ncommonName = supplied\n");
    write_file(root / "index", "");
    write_file(root / "index.attr", "unique_subject = no\n");
    write_file(root / "serial", "1000\n");
    successful({"openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "7",
        "-subj", "/CN=Stage III synthetic " + root.filename().string() + " CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", (root / "ca.pem").string(), "-keyout", (root / "ca.key").string()});
    return config;
}

std::string openssl_date(int offset) {
    auto now = std::chrono::system_clock::now() + std::chrono::hours(24 * offset);
    std::time_t time = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_r(&time, &tm);
    char buffer[32];
    strftime(buffer, sizeof(buffer), "%Y%m%d%H%M%SZ", &tm);
    return buffer;
}

Pair issue(const fs::path& root, const fs::path& issuer, const std::string& name,
           const std::string& san = "localhost", int start = -1, int end = 1) {
    Pair pair{root / (name + ".pem"), root / (name + ".key")};
    fs::path request = root / (name + ".csr"), extension = root / (name + ".ext");
    write_file(extension, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + san + "\n");
    successful({"openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
        "-out", request.string(), "-keyout", pair.key.string()});
    successful({"openssl", "ca", "-config", issuer.string(), "-batch", "-notext", "-in", request.string(),
        "-out", pair.cert.string(), "-extfile", extension.string(), "-startdate", openssl_date(start),
        "-enddate", openssl_date(end)});
    return pair;
}

void config(const fs::path& path, Pair pair, int idle = 25, int port = 0, const std::string& policy = {}) {
    write_file(path, "[network]\nlisten=none\nadcs_listen=127.0.0.1:" + std::to_string(port) +
        "\nidle_timeout=" + std::to_string(idle) + "\nmax_connections=8\n\n[tls]\ncertificate=" + pair.cert.string() +
        "\nprivate_key=" + pair.key.string() + "\n\n[database]\nenabled=off\n\n[authentication]\nenabled=off\n"
        "\n[api]\nenabled=off\n\n" + policy + "\n");
}

struct Credentials { Pair pair; fs::path ca, issuer; };
Credentials local_credentials(const fs::path& work) {
    auto issuer = authority(work / "trusted");
    auto pair = issue(work, issuer, "original");
    return {pair, issuer.parent_path() / "ca.pem", issuer};
}

class Hub {
public:
    Hub(const std::string& binary, const fs::path& config) {
        const fs::path log = config.parent_path() / (config.stem().string() + ".log");
        int fd = open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) throw Blocked("Isolated hub log unavailable");
        pid_ = fork();
        if (pid_ < 0) { close(fd); throw Blocked("Could not launch loopback hub"); }
        if (pid_ == 0) {
            setpgid(0, 0);
            chdir(config.parent_path().c_str());
            int null = open("/dev/null", O_RDONLY);
            dup2(null, STDIN_FILENO);
            dup2(fd, STDERR_FILENO);
            dup2(fd, STDOUT_FILENO);
            close(null); close(fd);
            execl(binary.c_str(), binary.c_str(), "--config", config.c_str(), nullptr);
            _exit(127);
        }
        close(fd);
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
        std::regex ready("ADCS listening on 127\\.0\\.0\\.1:([0-9]+)");
        while (std::chrono::steady_clock::now() < deadline) {
            int status = 0;
            if (waitpid(pid_, &status, WNOHANG) == pid_) { pid_ = -1; break; }
            const std::string transcript = read_file(log);
            std::smatch match;
            if (std::regex_search(transcript, match, ready)) {
                require(transcript.find("Network listening on") == std::string::npos &&
                        transcript.find("Local API listening") == std::string::npos,
                        "An undeclared plaintext or API listener started");
                port_ = std::stoi(match[1]);
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        throw Mismatch("ADCS-only loopback hub did not become ready");
    }
    ~Hub() {
        if (pid_ > 0) {
            kill(pid_, SIGTERM);
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            int status = 0;
            while (std::chrono::steady_clock::now() < deadline) {
                if (waitpid(pid_, &status, WNOHANG) == pid_) { pid_ = -1; break; }
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
            }
            if (pid_ > 0) { kill(pid_, SIGKILL); waitpid(pid_, &status, 0); }
        }
    }
    int port() const { return port_; }
    pid_t pid() const { return pid_; }
private:
    pid_t pid_ = -1;
    int port_ = 0;
};

std::string pin_url(const fs::path& ca, int port) {
    net::TLS client(net::LOOPBACK, port, "localhost", ca.string());
    X509* leaf = SSL_get1_peer_certificate(client.raw());
    require(leaf != nullptr, "Test hub did not provide a certificate");
    unsigned char bytes[EVP_MAX_MD_SIZE]{};
    unsigned int size = 0;
    int result = X509_digest(leaf, EVP_sha256(), bytes, &size);
    X509_free(leaf);
    require(result == 1, "Failed to hash synthetic leaf");
    return "adcs://127.0.0.1:" + std::to_string(port) + "/?kp=SHA256/" + net::base32(bytes, size);
}

void pair_hash(Pair pair) {
    std::string leaf = execute({"openssl", "x509", "-in", pair.cert.string(), "-pubkey", "-noout"}).output;
    auto certificate_der = execute({"openssl", "pkey", "-pubin", "-outform", "DER"}, 10, {}, leaf);
    auto key_der = execute({"openssl", "pkey", "-in", pair.key.string(), "-pubout", "-outform", "DER"});
    require(certificate_der.status == 0 && key_der.status == 0 && certificate_der.output == key_der.output,
            "Certificate and key did not match");
}

void pair_recovery(const std::string& binary, const fs::path& config_file, Pair original, Pair replacement) {
    fs::path root = config_file.parent_path();
    Pair backup{root / "backup.pem", root / "backup.key"}, installed{root / "installed.pem", root / "installed.key"};
    for (const auto& [src, bak, dst] : std::vector<std::tuple<fs::path,fs::path,fs::path>>{
            {original.cert,backup.cert,installed.cert}, {original.key,backup.key,installed.key}}) {
        fs::copy_file(src, bak, fs::copy_options::overwrite_existing);
        fs::copy_file(src, dst, fs::copy_options::overwrite_existing);
        chmod(bak.c_str(), 0600); chmod(dst.c_str(), 0600);
    }
    auto valid = [&](Pair pair, bool expected) {
        config(config_file, pair);
        bool accepted = execute({binary, "--config", config_file.string(), "--check-config"}, 10).status == 0;
        require(accepted == expected, "C++ configuration accepted wrong TLS pair state");
    };
    pair_hash(installed); valid(installed, true);
    valid({installed.cert, replacement.key}, false);
    pair_hash(replacement);
    fs::copy_file(replacement.cert, installed.cert, fs::copy_options::overwrite_existing);
    fs::copy_file(replacement.key, installed.key, fs::copy_options::overwrite_existing);
    valid(installed, true);
    fs::copy_file(backup.cert, installed.cert, fs::copy_options::overwrite_existing);
    fs::copy_file(backup.key, installed.key, fs::copy_options::overwrite_existing);
    require(read_file(installed.cert) == read_file(original.cert) && read_file(installed.key) == read_file(original.key),
            "Restored pair differed from backup");
    pair_hash(installed); valid(installed, true);
}

class CertificateServer {
public:
    explicit CertificateServer(Pair pair) {
        ctx_ = SSL_CTX_new(TLS_server_method());
        require(ctx_ && SSL_CTX_use_certificate_file(ctx_, pair.cert.c_str(), SSL_FILETYPE_PEM) == 1 &&
                SSL_CTX_use_PrivateKey_file(ctx_, pair.key.c_str(), SSL_FILETYPE_PEM) == 1,
                "Synthetic TLS server cannot load certificate pair");
        fd_ = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{}; address.sin_family = AF_INET; address.sin_port = 0;
        inet_pton(AF_INET, net::LOOPBACK, &address.sin_addr);
        require(bind(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0 && listen(fd_, 1) == 0,
                "Synthetic TLS server cannot bind loopback");
        socklen_t length = sizeof(address);
        getsockname(fd_, reinterpret_cast<sockaddr*>(&address), &length);
        port_ = ntohs(address.sin_port);
        worker_ = std::thread([this] {
            pollfd p{fd_, POLLIN, 0};
            if (poll(&p, 1, 4000) <= 0) return;
            int client = accept(fd_, nullptr, nullptr);
            if (client < 0) return;
            timeval timeout{4, 0}; setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            SSL* session = SSL_new(ctx_);
            SSL_set_fd(session, client);
            SSL_accept(session); // Client verification may terminate the handshake.
            SSL_free(session);
            close(client);
        });
    }
    ~CertificateServer() {
        if (worker_.joinable()) worker_.join();
        if (fd_ >= 0) close(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }
    int port() const { return port_; }
private:
    SSL_CTX* ctx_ = nullptr;
    int fd_ = -1, port_ = 0;
    std::thread worker_;
};

std::string verification_rejection(const fs::path& trusted, int port, int expected) {
    const std::map<int,std::string> descriptions = {{9,"certificate not yet valid"}, {10,"certificate expired"},
        {20,"local issuer not found"}, {30,"authority and subject key identifier mismatch"},
        {62,"DNS hostname mismatch"}};
    try { net::TLS session(net::LOOPBACK, port, "localhost", trusted.string()); }
    catch (const Mismatch& mismatch) {
        std::smatch code;
        const std::string diagnostic = mismatch.what();
        require(std::regex_search(diagnostic, code, std::regex("code (\\d+)")),
                "TLS verification did not provide required OpenSSL code");
        int observed = std::stoi(code[1]);
        require(observed == expected, "OpenSSL verification code " + std::to_string(observed) + " (" +
                (descriptions.count(observed) ? descriptions.at(observed) : "other certificate verification error") +
                "). Expected " + std::to_string(expected) + " (" + descriptions.at(expected) + ")");
        return "OpenSSL verification code " + std::to_string(observed) + " (" + descriptions.at(observed) + ")";
    }
    throw Mismatch("TLS accepted deliberately invalid certificate");
}

int fds(pid_t pid) {
    int count = 0;
    for (const auto& _ : fs::directory_iterator("/proc/" + std::to_string(pid) + "/fd")) { (void)_; ++count; }
    return count;
}
}

void protocol_bridge(Suite& suite, const std::string& mode, const std::string& ca,
                     const std::string& address, int port, const std::string& hostname,
                     const std::string& url_host, const std::string& single_id) {
    fs::path result_file = fs::temp_directory_path() / ("stage3-bridge-" + net::suffix() + ".json");
    Process process = execute({"python3", "scripts/public_stage3_qualification_external.py", "--cpp-bridge", mode,
        ca, address, std::to_string(port), hostname, url_host, result_file.string(), single_id}, 300);
    Json rows;
    try { rows = Json::parse(read_file(result_file)); }
    catch (const std::exception&) { fs::remove(result_file); throw Mismatch("Independent ADC protocol probe did not provide sanitized case results"); }
    fs::remove(result_file);
    if (!rows.is_array() || rows.empty()) throw Mismatch("Independent ADC protocol probe returned no cases");
    bool failed = process.status != 0;
    for (const auto& row : rows) {
        const std::string id = row.at("id"), status = row.at("result"), observed = row.at("observed");
        if (status != "PASS" && status != "FAIL" && status != "BLOCKED")
            throw Mismatch("Independent ADC probe returned invalid case status");
        suite.record(id, status, observed, {}, row.value("started_at", now()), row.value("ended_at", now()));
        if (status != "PASS") failed = true;
    }
    if (failed) throw Mismatch("Independent ADC protocol probe failed");
}

void two_clients(Suite& suite, const std::string& binary, const fs::path& work) {
    auto credentials = local_credentials(work);
    fs::path conf = work / "hub.ini";
    config(conf, credentials.pair);
    {
        Hub hub(binary, conf);
        protocol_bridge(suite, "two-client", credentials.ca.string(), net::LOOPBACK, hub.port(), "localhost");
    }
    suite.check("guests.permissions", [&] {
        fs::path denied = work / "denied.ini";
        config(denied, credentials.pair, 25, 0, "[chat]\npublic_enabled=off\nprivate_enabled=off\n"
            "[search]\nguest_queries=off\n");
        Hub hub(binary, denied);
        net::Guest a(net::LOOPBACK, hub.port(), "localhost", credentials.ca.string(), "StageIIIPermissionA");
        net::Guest b(net::LOOPBACK, hub.port(), "localhost", credentials.ca.string(), "StageIIIPermissionB");
        net::see_identity(a, b);
        net::see_identity(b, a);
        for (const std::string& frame : std::vector<std::string>{
                "BMSG " + a.sid() + " stage3-denied",
                "DMSG " + a.sid() + " " + b.sid() + " stage3-denied PM" + a.sid(),
                "DSCH " + a.sid() + " " + b.sid() + " ANStageIIIDenied"}) {
            a.frame(frame);
            std::string cmd = frame.substr(0, 4);
            a.until([&](const std::string& line) { return line.rfind("ISTA 125 ", 0) == 0 &&
                line.find("FC" + cmd) != std::string::npos; }, "guest permission confirmation");
            std::string fence = "BINF " + a.sid() + " DEAllowed" + net::suffix();
            a.frame(fence);
            auto seen = b.until([&](const std::string& line) { return line == frame || line == fence; }, "permission relay fence");
            require(seen == fence, "Denied guest command reached its target");
        }
        return std::string{};
    });
}

void tls_fixtures(Suite& suite, const std::string& binary, const fs::path& work) {
    auto credentials = local_credentials(work);
    fs::path conf = work / "hub.ini";
    config(conf, credentials.pair);
    suite.check("tls.control", [&] {
        Hub hub(binary, conf);
        net::TLS peer(net::LOOPBACK, hub.port(), "localhost", credentials.ca.string());
        return std::string{};
    });
    fs::path other = authority(work / "other");
    for (const auto& [id, issuer, san, start, end, expected] :
         std::vector<std::tuple<std::string,fs::path,std::string,int,int,int>>{
            {"tls.untrusted",other,"localhost",-1,1,20},
            {"tls.san",credentials.issuer,"wrong.invalid",-1,1,62},
            {"tls.expired",credentials.issuer,"localhost",-3,-2,10},
            {"tls.future",credentials.issuer,"localhost",2,3,9}}) {
        suite.check(id, [&] {
            Pair pair = issue(work, issuer, id, san, start, end);
            CertificateServer server(pair);
            return verification_rejection(credentials.ca, server.port(), expected);
        });
    }
    Pair replacement = issue(work, credentials.issuer, "replacement");
    std::string pinned;
    int port = 0;
    {
        Hub hub(binary, conf);
        port = hub.port();
        pinned = pin_url(credentials.ca, port);
        protocol_bridge(suite, "pin-accepted", credentials.ca.string(), net::LOOPBACK, port,
                        "localhost", pinned, "keyp.correct");
        const auto marker = pinned.find("SHA256/");
        static constexpr char unrelated[] = "unrelated synthetic certificate";
        unsigned char incorrect_digest[SHA256_DIGEST_LENGTH]{};
        SHA256(reinterpret_cast<const unsigned char*>(unrelated), sizeof(unrelated) - 1, incorrect_digest);
        protocol_bridge(suite, "pin-rejected", credentials.ca.string(), net::LOOPBACK, port,
            "localhost", pinned.substr(0, marker + 7) + net::base32(incorrect_digest, sizeof(incorrect_digest)),
            "keyp.incorrect");
    }
    config(conf, replacement, 25, port);
    {
        Hub hub(binary, conf);
        require(port == hub.port(), "Rotation did not reuse isolated endpoint");
        protocol_bridge(suite, "pin-rejected", credentials.ca.string(), net::LOOPBACK, port,
                        "localhost", pinned, "keyp.stale");
        suite.check("keyp.rotation", [&] {
            auto updated = pin_url(credentials.ca, port);
            require(updated != pinned, "Replacement certificate reused previous pin");
            // The external interoperability client confirms the newly accepted pin.
            protocol_bridge(suite, "pin-accepted", credentials.ca.string(), net::LOOPBACK, port,
                            "localhost", updated, "keyp.rotation.accepted");
            return std::string{};
        });
    }
    suite.check("tls.pair.rollback", [&] { pair_recovery(binary, conf, credentials.pair, replacement); return std::string{}; });
}

void stability(Suite& suite, const std::string& binary, const fs::path& work) {
    auto credentials = local_credentials(work);
    fs::path conf = work / "hub.ini";
    config(conf, credentials.pair);
    suite.check("stability.config", [&] {
        successful({binary, "--config", conf.string(), "--check-config"});
        const auto text = read_file(conf);
        require(text.find("listen=none") != std::string::npos && text.find("adcs_listen=127.0.0.1:0") != std::string::npos &&
                text.find("[api]\nenabled=off") != std::string::npos &&
                text.find("[database]\nenabled=off") != std::string::npos &&
                text.find("[authentication]\nenabled=off") != std::string::npos,
                "Configuration permitted Stage III-excluded facility");
        return std::string{};
    });
    {
        Hub hub(binary, conf);
        const int port = hub.port();
        const auto guest = [&](std::string nick, net::Identity id = net::identity()) {
            return std::make_unique<net::Guest>(net::LOOPBACK, port, "localhost", credentials.ca.string(), nick, id);
        };
        suite.check("stability.cycles", [&] {
            auto observer = guest("StageIIILoopObserver");
            int baseline = fds(hub.pid());
            std::set<std::string> used{observer->sid()};
            net::Identity id = net::identity();
            for (int i = 0; i < 20; ++i) {
                std::string sid;
                {
                    auto peer = guest("StageIIICycle", id);
                    sid = peer->sid();
                    require(used.insert(sid).second, "Hub assigned previous or active SID");
                    net::see_identity(*observer, *peer);
                }
                net::see_quit(*observer, sid);
            }
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (fds(hub.pid()) > baseline && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            require(fds(hub.pid()) <= baseline, "Hub descriptors accumulated across guest cycles");
            return std::string("20 join/quit cycles with unique SIDs, one reused CID, and no descriptor growth");
        });
        suite.check("stability.refusal", [&] {
            int bound = socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in address{}; address.sin_family = AF_INET; inet_pton(AF_INET, net::LOOPBACK, &address.sin_addr);
            require(bind(bound, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "Local refusal bind failed");
            socklen_t size = sizeof(address); getsockname(bound, reinterpret_cast<sockaddr*>(&address), &size);
            net::Identity id = net::identity();
            std::set<std::string> used;
            for (int i = 0; i < 10; ++i) {
                int probe = socket(AF_INET, SOCK_STREAM, 0);
                int rc = connect(probe, reinterpret_cast<sockaddr*>(&address), sizeof(address));
                int code = errno;
                close(probe);
                require(rc != 0 && code == ECONNREFUSED, "Intentional refusal fixture accepted TCP");
                auto peer = guest("StageIIIRefused", id);
                require(used.insert(peer->sid()).second, "Repeated return reused SID");
            }
            close(bound);
            return std::string("10 intentional TCP refusals followed by verified same-CID ADCS logins");
        });
        suite.check("stability.interruption", [&] {
            net::Identity id = net::identity();
            auto observer = guest("StageIIIAbortWitness");
            std::string sid;
            {
                auto peer = guest("StageIIIAbort", id);
                sid = peer->sid(); net::see_identity(*observer, *peer);
                peer->send("BMSG " + sid + " staged-partial");
                linger reset{1, 0};
                setsockopt(peer->tls().fd(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset));
            }
            auto frame = observer->until([&](const std::string& line) {
                return line.rfind("IQUI " + sid, 0) == 0 || line.rfind("BMSG " + sid + " ", 0) == 0;
            }, "interrupted message");
            require(frame.rfind("IQUI " + sid, 0) == 0, "Incomplete message was delivered");
            auto returned = guest("StageIIIAbort", id);
            require(returned->sid() != sid, "Interrupted guest reused SID");
            net::see_identity(*observer, *returned);
            return std::string{};
        });
        suite.check("stability.observation", [&] {
            auto a = guest("StageIIIMulti1"), b = guest("StageIIIMulti2"), c = guest("StageIIIMulti3");
            require(std::set<std::string>{a->sid(), b->sid(), c->sid()}.size() == 3,
                    "Concurrent guests shared SID");
            for (int i = 0; i < 4; ++i) {
                for (const auto& [sender, receiver] : std::vector<std::pair<net::Guest*,net::Guest*>>{
                        {a.get(),b.get()}, {b.get(),c.get()}, {c.get(),a.get()}}) {
                    auto frame = "BMSG " + sender->sid() + " stage3-live-" + net::suffix();
                    sender->frame(frame);
                    receiver->until([&](const std::string& line) { return line == frame; }, "concurrent guest chat");
                }
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
            return std::string("Three simultaneous guests exchanged attributed chat over four seconds");
        });
        protocol_bridge(suite, "stability-ncdc", credentials.ca.string(), net::LOOPBACK, port, "localhost", net::LOOPBACK);
    }
    config(conf, credentials.pair, 2);
    suite.check("stability.idle", [&] {
        Hub hub(binary, conf);
        net::Identity id = net::identity();
        std::string sid;
        {
            net::Guest peer(net::LOOPBACK, hub.port(), "localhost", credentials.ca.string(), "StageIIIIdle", id);
            sid = peer.sid();
            auto start = std::chrono::steady_clock::now();
            // Login may leave valid server-info frames buffered. Match the
            // terminal sequence instead of assuming it occupies the next two
            // frames (as the former Python qualification fixture did).
            peer.until([](const std::string& line) {
                return line.rfind("ISTA 230 ", 0) == 0;
            }, "server idle status");
            peer.until([&](const std::string& line) {
                return line.rfind("IQUI " + sid, 0) == 0;
            }, "server idle quit");
            require(peer.tls().closed(), "TLS connection remained open after idle quit");
            require(std::chrono::steady_clock::now() - start >= std::chrono::seconds(1) &&
                    std::chrono::steady_clock::now() - start <= std::chrono::seconds(5),
                    "Idle deadline outside fixture bound");
        }
        net::Guest returned(net::LOOPBACK, hub.port(), "localhost", credentials.ca.string(), "StageIIIIdle", id);
        require(returned.sid() != sid, "Idle-disconnected guest reused SID");
        return std::string("Server emitted idle status and quit, closed TLS, and admitted same CID under new SID");
    });
}
}
