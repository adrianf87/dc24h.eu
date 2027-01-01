#pragma once

#include "internal.hpp"

#include <memory>

#ifndef _WIN32
#include "dc24h/storage/file.hpp"
#endif

namespace dc24h::database::backup_detail {

struct Destination {
#ifdef _WIN32
    struct Native;
    std::unique_ptr<Native> native;
#else
    storage::FileDescriptor dir;
    storage::FileDescriptor file;
    std::string leaf;
    std::string staged_name;
    bool staged{false};
    bool published{false};
#endif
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
    void publish();

private:
    void write(std::string_view bytes);
    void flush();
};

} // namespace dc24h::database::backup_detail
