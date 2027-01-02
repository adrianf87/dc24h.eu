BridgeServer::~BridgeServer() { (void)::unlink(paths_.socket.c_str()); }

void BridgeServer::run(std::stop_token stop, bool automatic_updates) {
    struct Slot {
        std::atomic<bool> busy{false};
        std::jthread worker;
    };
    std::array<Slot, 8> slots{};
    std::jthread updater;
    if (automatic_updates) {
        updater = std::jthread([&](std::stop_token shutdown) { databases_.run(shutdown); });
    }
    while (!stop.stop_requested()) {
        pollfd ready{listener_.get(), POLLIN, 0};
        const auto received = ::poll(&ready, 1, 200);
        if (received == 0 || (received < 0 && errno == EINTR)) {
            continue;
        }
        if (received < 0 || !(ready.revents & POLLIN)) {
            throw std::runtime_error("Stage IV bridge listener failed");
        }
        FileDescriptor socket(::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
        if (!socket || !allowed_peer(socket.get(), webadmin_uid_)) {
            continue;
        }
        const auto available = std::ranges::find_if(slots, [](auto& slot) { return !slot.busy.load(); });
        if (available != slots.end()) {
            auto& slot = *available;
            slot.busy = true;
            slot.worker = std::jthread([this, &slot, peer = std::move(socket)] {
                serve(peer.get());
                slot.busy = false;
            });
        }
    }
}

void BridgeServer::serve(int socket) {
    http::Input input(socket);
    http::Response response{400, no_service};
    std::size_t upload_remaining = 0;
    try {
        const auto request = input.request();
        if (request.method != "GET" && request.method != "POST") {
            response = {501, no_service};
        } else if (request.target == maxmind_route || request.target == automatic_route) {
            response = maxmind_response(request, input, databases_, paths_.authority, authority_token_, upload_remaining);
        } else {
            response = forward(request, input, paths_, authority_token_);
        }
    } catch (const std::exception&) {}
    try {
        http::reply(socket, response.status, response.body);
        if (upload_remaining != 0 && response.status >= 400 && ::shutdown(socket, SHUT_WR) == 0) {
            // Let the gateway read an early refusal before closing with unread upload bytes.
            pollfd peer{socket, POLLRDHUP, 0};
            (void)::poll(&peer, 1, 1000);
        }
    } catch (const std::exception&) {}
}
