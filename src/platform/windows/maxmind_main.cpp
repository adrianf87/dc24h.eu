#include "../../operations/stage4/maxminddb.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/security/secret_file.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <openssl/crypto.h>
#include <stdexcept>
#include <string_view>

namespace {
namespace fs = std::filesystem;
namespace windows = dc24h::windows;
namespace maxmind = dc24h::stage4::maxmind;

constexpr std::array names{L"ASN", L"City", L"Country"};

class Archives final {
public:
    explicit Archives(wchar_t** paths) {
        for (std::size_t index = 0; index < names.size(); ++index) {
            auto path = windows::open_local(fs::path(paths[index]), false, false);
            const auto length = path->information.nFileSizeLow;
            if (path->information.nFileSizeHigh || !length || length > maxmind::upload_bytes - size_) {
                throw std::invalid_argument("Invalid GeoLite2 archive size");
            }
            inputs_[index] = std::move(*path);
            remaining_[index] = length;
            size_ += length;
            for (std::size_t byte = 0; byte < 4; ++byte) {
                header_[index * 4 + byte] = static_cast<char>((length >> ((3U - byte) * 8U)) & 0xffU);
            }
        }
    }

    [[nodiscard]] std::size_t size() const noexcept { return size_; }

    std::size_t read(std::span<char> output) {
        if (header_offset_ < header_.size()) {
            const auto size = std::min(output.size(), header_.size() - header_offset_);
            std::copy_n(header_.data() + header_offset_, size, output.data());
            header_offset_ += size;
            return size;
        }
        while (index_ < names.size() && !remaining_[index_]) { ++index_; }
        if (index_ == names.size()) { return 0; }
        const auto size = static_cast<DWORD>(std::min<std::size_t>(output.size(), remaining_[index_]));
        DWORD received{};
        if (!ReadFile(inputs_[index_].get(), output.data(), size, &received, nullptr) || !received) {
            throw std::runtime_error("Cannot read GeoLite2 archive");
        }
        remaining_[index_] -= received;
        return received;
    }

private:
    std::array<windows::LocalPath, names.size()> inputs_;
    std::array<DWORD, names.size()> remaining_{};
    std::array<char, maxmind::frame_header_bytes> header_{};
    std::size_t size_{header_.size()}, header_offset_{}, index_{};
};

class MaintenanceLock final {
public:
    MaintenanceLock() {
        std::array<BYTE, SECURITY_MAX_SID_SIZE> administrators{};
        DWORD size = static_cast<DWORD>(administrators.size());
        BOOL elevated = FALSE;
        if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(), &size) ||
            !CheckTokenMembership(nullptr, administrators.data(), &elevated) || !elevated) {
            throw std::runtime_error("Run GeoLite2 maintenance as a Windows administrator");
        }
        mutex_.reset(CreateMutexW(nullptr, FALSE, L"Global\\dc24h-install-v1"));
        if (!mutex_) { throw std::runtime_error("Cannot open the dc24h installation lock"); }
        const auto result = WaitForSingleObject(mutex_.get(), 0);
        if (result == WAIT_ABANDONED) {
            (void)ReleaseMutex(mutex_.get());
            throw std::runtime_error("Previous dc24h maintenance was interrupted. Retry the command.");
        }
        if (result == WAIT_TIMEOUT) {
            throw std::runtime_error("Another dc24h maintenance process owns the installation lock");
        }
        if (result != WAIT_OBJECT_0) { throw std::runtime_error("Cannot acquire the dc24h installation lock"); }
    }
    ~MaintenanceLock() { (void)ReleaseMutex(mutex_.get()); }

private:
    windows::Handle mutex_;
};

int cli(int argc, wchar_t** argv) {
    if (argc < 2) { throw std::invalid_argument("Usage: dc24h-maxmind status|disable|check|configure ACCOUNT_ID LICENSE_FILE|install ASN.tar.gz CITY.tar.gz COUNTRY.tar.gz"); }
    const MaintenanceLock lock;
    const auto* program_data = _wgetenv(L"ProgramData");
    if (!program_data || !*program_data) { throw std::runtime_error("Cannot locate Windows ProgramData"); }
    maxmind::Databases databases(fs::path(program_data) / "dc24h" / "maxminddb");
    const std::wstring_view action(argv[1]);
    if (action == L"status" && argc == 2) {
        std::cout << databases.status().dump() << '\n';
    } else if (action == L"install" && argc == 5) {
        Archives archives(argv + 2);
        std::cout << databases.install([&](auto output) { return archives.read(output); }, archives.size(), [] {}).dump() << '\n';
    } else if (action == L"configure" && argc == 4) {
        maxmind::Fields fields{{"action", "save"}, {"account_id", windows::utf8(argv[2])},
            {"license_key", dc24h::security::read_private_secret(windows::utf8(argv[3]))}};
        auto& key = fields.at("license_key");
        const auto scrub = [&key](void*) { OPENSSL_cleanse(key.data(), key.size()); };
        const std::unique_ptr<void, decltype(scrub)> guard(&key, scrub);
        std::cout << databases.configure(fields).dump() << '\n';
    } else if (action == L"disable" && argc == 2) {
        std::cout << databases.configure({{"action", "disable"}}).dump() << '\n';
    } else if (action == L"check" && argc == 2) {
        (void)databases.configure({{"action", "check"}});
        databases.check_updates();
        const auto result = databases.status();
        std::cout << result.dump() << '\n';
        const auto& outcome = result.at("automatic").at("result");
        return outcome == "updated" || outcome == "up_to_date" ? 0 : 1;
    } else {
        throw std::invalid_argument("Invalid GeoLite2 maintenance command");
    }
    return 0;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try { return cli(argc, argv); }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; }
    return 1;
}
