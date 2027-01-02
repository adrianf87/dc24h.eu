#pragma once

#include <cstdint>
#include <optional>

namespace dc24h::network {

// Inline links keep one queue entry per client and allow constant-time removal
// on disconnect, including when a token has not reached the front yet.
class ClientQueue final {
public:
    struct Link {
        std::uint64_t token{};
        Link* next{};
        Link* previous{};
    };

    ClientQueue() noexcept { end_.next = end_.previous = &end_; }
    ClientQueue(const ClientQueue&) = delete;
    ClientQueue& operator=(const ClientQueue&) = delete;

    void push(Link& link) noexcept {
        if (link.next) { return; }
        link.next = &end_;
        link.previous = end_.previous;
        link.previous->next = &link;
        end_.previous = &link;
    }
    static void erase(Link& link) noexcept {
        if (!link.next) { return; }
        link.previous->next = link.next;
        link.next->previous = link.previous;
        link.next = link.previous = nullptr;
    }
    [[nodiscard]] bool empty() const noexcept { return end_.next == &end_; }
    [[nodiscard]] std::optional<std::uint64_t> pop() noexcept {
        if (empty()) { return std::nullopt; }
        auto& link = *end_.next;
        erase(link);
        return link.token;
    }

private:
    Link end_;
};

} // namespace dc24h::network
