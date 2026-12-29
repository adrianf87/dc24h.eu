#pragma once

#ifdef _WIN32
#include "dc24h/platform/windows.hpp"
#else
#include "dc24h/storage/file.hpp"
#endif

#include <filesystem>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace dc24h::stage4::maxmind::files {
#ifdef _WIN32
class Descriptor final {
public:
    explicit Descriptor(int descriptor) noexcept : descriptor_(descriptor) {}
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&& other) noexcept : descriptor_(std::exchange(other.descriptor_, -1)) {}
    ~Descriptor();
    [[nodiscard]] int get() const noexcept { return descriptor_; }

private:
    int descriptor_;
};
using DatabasePin = windows::LocalPath;
#else
using Descriptor = storage::FileDescriptor;
using DatabasePin = Descriptor;
#endif

struct Mapping {
    DatabasePin pin;
    std::string filename;
    std::uintmax_t size;
};

[[nodiscard]] Descriptor spool(const std::filesystem::path& directory);
[[nodiscard]] Descriptor create_file(const std::filesystem::path& path);
void rewind(int file);
void reset(int file);
void sync_file(int file);
std::size_t read_block(int file, std::span<char> buffer);
void write_all(int file, std::string_view bytes);
[[nodiscard]] std::optional<Mapping> map_database(const std::filesystem::path& path, std::size_t limit);
void retain_database(const std::filesystem::path& source, const std::filesystem::path& target);

[[nodiscard]] bool private_directory(const std::filesystem::path& path);
[[nodiscard]] bool create_directory(const std::filesystem::path& path);
void remove_generation(const std::filesystem::path& path) noexcept;
void sync_directory(const std::filesystem::path& path);
[[nodiscard]] std::optional<std::string> read_private_file(const std::filesystem::path& path, std::size_t limit);
void replace_private_file(const std::filesystem::path& path, std::string_view bytes);
[[nodiscard]] std::optional<std::string> read_current(const std::filesystem::path& root);
void write_current(const std::filesystem::path& root, const std::filesystem::path& generation);
[[nodiscard]] std::string random_hex(std::size_t length);

[[nodiscard]] inline bool valid_generation_name(std::string_view name) noexcept {
    return name.size() == 36 && name.starts_with("set-") && name.find_first_not_of("0123456789abcdef", 4) == name.npos;
}
} // namespace dc24h::stage4::maxmind::files
