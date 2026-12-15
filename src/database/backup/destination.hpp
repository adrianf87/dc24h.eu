#pragma once

#include "internal.hpp"

namespace dc24h::database::backup_detail {

struct Destination {
    int dir{-1};
    int file{-1};
    std::string leaf;
    bool created{false};
    bool commit{false};
    bool hashing{true};
    EVP_MD_CTX* digest{nullptr};
    std::uint64_t written{0};
    explicit Destination(const std::string& path);
    ~Destination();
    Destination(const Destination&) = delete;
    Destination& operator=(const Destination&) = delete;
    void abandon() noexcept;
    void emit(const void* data, std::size_t size);
    void emit_u8(unsigned char value);
    void emit_u16(std::uint16_t value);
    void emit_u32(std::uint32_t value);
    void emit_text(std::string_view value);
    void finish();
};

} // namespace dc24h::database::backup_detail
