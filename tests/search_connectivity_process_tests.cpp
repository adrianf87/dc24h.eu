#include "search_process_test_support.hpp"

#include <arpa/inet.h>

namespace {
using namespace search_process_test;

class UdpLoopback {
public:
    explicit UdpLoopback(bool ipv6)
        : family_(ipv6 ? AF_INET6 : AF_INET), socket_(::socket(family_, SOCK_DGRAM | SOCK_CLOEXEC, 0)) {
        require(socket_.get() >= 0, "Cannot open loopback datagram socket");
        sockaddr_in6 endpoint6{};
        endpoint6.sin6_family = AF_INET6;
        endpoint6.sin6_addr = in6addr_loopback;
        sockaddr_in endpoint4{};
        endpoint4.sin_family = AF_INET;
        endpoint4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        const auto* address = ipv6 ? reinterpret_cast<const sockaddr*>(&endpoint6)
                                   : reinterpret_cast<const sockaddr*>(&endpoint4);
        const auto length = static_cast<socklen_t>(ipv6 ? sizeof(endpoint6) : sizeof(endpoint4));
        require(::bind(socket_.get(), address, length) == 0, "Cannot bind loopback datagram socket");
        const timeval timeout{2, 0};
        require(::setsockopt(socket_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set datagram receive deadline");
        size_ = sizeof(endpoint_);
        require(::getsockname(socket_.get(), reinterpret_cast<sockaddr*>(&endpoint_), &size_) == 0,
                "Cannot read datagram endpoint");
    }

    unsigned port() const {
        return ntohs(family_ == AF_INET6 ? reinterpret_cast<const sockaddr_in6*>(&endpoint_)->sin6_port
                                       : reinterpret_cast<const sockaddr_in*>(&endpoint_)->sin_port);
    }

    void expect_datagram(const std::string& data) const {
        const Fd sender(::socket(family_, SOCK_DGRAM | SOCK_CLOEXEC, 0));
        require(sender.get() >= 0, "Cannot open datagram sender");
        require(::sendto(sender.get(), data.data(), data.size(), 0,
                         reinterpret_cast<const sockaddr*>(&endpoint_), size_) == static_cast<ssize_t>(data.size()),
                "Cannot send loopback datagram");
        std::array<char, 16384> received{};
        const auto size = ::recv(socket_.get(), received.data(), received.size(), 0);
        require(size >= 0 && std::string_view(received.data(), static_cast<std::size_t>(size)) == data,
                "Unexpected loopback datagram");
    }

private:
    int family_;
    Fd socket_;
    sockaddr_storage endpoint_{};
    socklen_t size_ = 0;
};

void connectivity(const char* binary, const char* openssl, bool encrypted, bool ipv6) {
    auto settings = options(high_frame_budget);
    settings.ipv6 = ipv6;
    AdcHub hub(binary, openssl, "dc24h-search-paths", settings);
    auto seeker = hub.connect(encrypted);
    login(*seeker, "PathUser0", 1, {}, ipv6);
    auto responder = hub.connect(encrypted);
    login(*responder, "PathUser1", 2, {seeker.get()}, ipv6);
    auto other = hub.connect(encrypted);
    login(*other, "PathUser2", 3, {seeker.get(), responder.get()}, ipv6);
    const auto peers = {seeker.get(), responder.get(), other.get()};
    const UdpLoopback udp(ipv6);
    const auto before = hub.status().at("chat");
    const std::string ip = ipv6 ? "I6" : "I4";
    const std::string udp_field = ipv6 ? "U6" : "U4";
    const std::string feature = ipv6 ? "SUUDP6" : "SUUDP4";
    const auto wildcard = ip + (ipv6 ? "::" : "0.0.0.0");
    const auto loopback = ip + (ipv6 ? "::1" : "127.0.0.1");
    const auto port = udp_field + std::to_string(udp.port());

    const auto exchange = [&](const std::string& state, const std::string& fields, const std::string& published, bool active) {
        const auto prefix = "BINF " + seeker->sid + ' ';
        seeker->send(prefix + fields);
        expect_all(peers, prefix + published);
        const auto query = "DSCH " + seeker->sid + ' ' + responder->sid + " ANPathPrivate TOPath" + state;
        seeker->send(query);
        expect_line(*responder, query);
        const auto result = "FN/PathPrivate.txt SI0 TR" + tth + " TOPath" + state;
        if (active) {
            // The clients exchange URES directly after the hub routes SCH.
            udp.expect_datagram("URES " + adc_identity(2).cid + ' ' + result + '\n');
        } else {
            const auto frame = "DRES " + responder->sid + ' ' + seeker->sid + ' ' + result;
            responder->send(frame);
            expect_line(*seeker, frame);
        }
        fence(*responder, "PathFence", peers);
    };
    exchange("active", feature + ' ' + port, feature + ' ' + port, true);
    exchange("address-canceled", ip, ip + ' ' + udp_field + '0', false);
    exchange("address-restored", wildcard, loopback + ' ' + port, true);
    exchange("zero", udp_field + '0', udp_field + '0', false);
    exchange("port-canceled", udp_field, udp_field, false);

    require(hub.status().at("chat") == before, "Search traffic changed chat counters");
    const auto address = ipv6 ? "2001:db8::123" : "192.0.2.123";
    seeker->send("BINF " + seeker->sid + ' ' + ip + address + ' ' + udp_field + "12345 " + feature);
    expect_closed_with(*seeker, "ISTA 246 ");
    expect_all({responder.get(), other.get()}, "IQUI " + seeker->sid);
    expect_private(hub, {"PathPrivate", "TOPath"});
}
} // namespace

int main(int argc, char** argv) {
    return search_process_test::run(argc, argv, [](const char* binary, const char* openssl, bool encrypted) {
        for (const bool ipv6 : {false, true}) {
            connectivity(binary, openssl, encrypted, ipv6);
        }
    });
}
