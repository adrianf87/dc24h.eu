#include "adc_process_test_peer.hpp"

#include <cerrno>
#include <chrono>
#include <iostream>
#include <thread>

#include <signal.h>
#include <sys/socket.h>

namespace {

using namespace process_test;

void exercise(const std::string& binary, const fs::path& config, const MariaDb& database) {
    const auto owner = database.sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='BanOwner'");
    require(!owner.empty() && owner.find_first_not_of("0123456789") == owner.npos, "Invalid fixture owner ID");
    const auto permanent = adc_identity(91);
    const auto temporary = adc_identity(93);
    const auto live = adc_identity(94);
    const auto expires = std::chrono::time_point_cast<std::chrono::seconds>(
        std::chrono::system_clock::now()) + 3s;
    database.sql("INSERT INTO dc24h.dc24h_bans(kind,subject,reason,created_at,created_by) VALUES "
                 "('ip','127.0.0.2/31','PrivateIpReason',1," + owner + "),"
                 "('cid','" + permanent.cid + "','PrivateCidReason',1," + owner + ")");
    database.sql("INSERT INTO dc24h.dc24h_bans(kind,subject,reason,created_at,expires_at,created_by) VALUES "
                 "('cid','" + temporary.cid + "','TemporaryReason',1," +
                 std::to_string(expires.time_since_epoch().count()) + ',' + owner + ')');

    const TestDirectory directory("dc24h-bans");
    const auto output = directory.path / "hub.log";
    Child child({binary, "--config", config.string(), "--log-connections", "on"}, output);
    const auto port = wait_hub_listener(child, output, "Network listening on 127.0.0.1:");
    {
        const auto denied = connect_ipv4_loopback(port, 3s, "127.0.0.3");
        constexpr std::string_view greeting = "HSUP ADBASE ADTIGR\n";
        const auto sent = ::send(denied.get(), greeting.data(), greeting.size(), MSG_NOSIGNAL);
        if (sent < 0) {
            require(errno == ECONNRESET || errno == EPIPE, "Unexpected IP ban write failure");
        } else {
            char byte = 0;
            const auto received = ::recv(denied.get(), &byte, 1, 0);
            require(received == 0 || (received < 0 && errno == ECONNRESET), "Network ban admitted an ADC peer");
        }
    }
    {
        AdcPeer peer(connect_ipv4_loopback(port));
        peer.handshake();
        peer.send(peer.identity("BlockedCID", permanent));
        require(peer.line() == R"(ISTA 231 Access\sblocked)");
        require(peer.line() == "IQUI " + peer.sid + R"( TL-1 MSAccess\sblocked)");
        peer.expect_eof();
    }
    {
        AdcPeer peer(connect_ipv4_loopback(port));
        (void)peer.login("AllowedAfterBan", 92);
    }
    {
        AdcPeer peer(connect_ipv4_loopback(port));
        peer.handshake();
        peer.send(peer.identity("TemporaryCID", temporary));
        require(peer.line().starts_with(R"(ISTA 232 Access\sblocked TL)"));
        require(peer.line().starts_with("IQUI " + peer.sid + " TL"));
        peer.expect_eof();
    }
    std::this_thread::sleep_until(expires + 100ms);
    {
        AdcPeer peer(connect_ipv4_loopback(port));
        (void)peer.login("TemporaryCID", 93);
    }
    {
        AdcPeer peer(connect_ipv4_loopback(port, 10s));
        (void)peer.login("LiveBan", 94);
        database.sql("INSERT INTO dc24h.dc24h_bans(kind,subject,reason,created_at,created_by) VALUES "
                     "('cid','" + live.cid + "','LivePrivateReason',1," + owner + ')');
        require(peer.line() == R"(ISTA 231 Access\sblocked)");
        require(peer.line().starts_with("IQUI " + peer.sid + " TL-1"));
        peer.expect_eof();
        database.sql("UPDATE dc24h.dc24h_bans SET revoked_at=UNIX_TIMESTAMP(),revoked_by=" + owner +
                     ",revision=revision+1 WHERE subject='" + live.cid + "'");
    }
    const auto deadline = std::chrono::steady_clock::now() + 12s;
    for (;;) {
        AdcPeer peer(connect_ipv4_loopback(port));
        peer.handshake();
        peer.send(peer.identity("LiveBan", live));
        const auto first = peer.line();
        if (first.starts_with("IINF ")) {
            break;
        }
        require(first == R"(ISTA 231 Access\sblocked)" && std::chrono::steady_clock::now() < deadline,
                "Live unban not observed");
        std::this_thread::sleep_for(250ms);
    }
    child.signal(SIGTERM, "ban fixture hub");
    require(child.wait(5s, "ban fixture shutdown") == 0, "Ban fixture shutdown failed");
    const auto log = read_file(output);
    for (const std::string_view value : {"PrivateIpReason", "PrivateCidReason", "LivePrivateReason"}) {
        require(log.find(value) == log.npos, "Private ban reason appeared in logs");
    }
    require(log.find(permanent.cid) == log.npos, "Private CID appeared in logs");
}

} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 6, "Expected hub binary and four MariaDB fixture tools");
        MariaDb database({argv[2], argv[3], argv[4], argv[5]});
        const auto config = database.directory.path / "hub.ini";
        const auto log = database.directory.path / "migrate.log";
        write_private_file(config, "[network]\nlisten=127.0.0.1:0\n" + database.config());
        run_command({argv[1], "--config", config.string(), "--migrate-database"}, log, "Ban fixture migrations");
        database.sql("INSERT INTO dc24h.dc24h_accounts(name,role,status,created_at,updated_at) "
                     "VALUES ('BanOwner','owner','active',1,1)");
        exercise(argv[1], config, database);
        database.stop();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
