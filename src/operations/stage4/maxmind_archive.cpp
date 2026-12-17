#include "maxmind_archive.hpp"

#include "bridge_http.hpp"
#include "../private_files.hpp"
#include "dc24h/storage/file.hpp"

#include <algorithm>
#include <archive.h>
#include <archive_entry.h>
#include <cerrno>
#include <curl/curl.h>
#include <fcntl.h>
#include <maxminddb.h>
#include <memory>
#include <regex>
#include <unistd.h>
#include <zlib.h>

namespace dc24h::stage4::maxmind {
namespace {
namespace fs = std::filesystem;
using storage::FileDescriptor;
using nlohmann::json;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::size_t block_size = 64U << 10;
constexpr auto download_host = "download.maxmind.com";
constexpr auto storage_host = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";

FileDescriptor temporary_file(const fs::path& directory) {
    auto name = (directory / ".archive-XXXXXX").string();
    FileDescriptor file(::mkostemp(name.data(), O_CLOEXEC));
    if (!file || ::unlink(name.c_str()) != 0) {
        throw std::runtime_error("Cannot spool MaxMind data");
    }
    return file;
}

void rewind(int file) {
    if (::lseek(file, 0, SEEK_SET) != 0) {
        throw std::runtime_error("Cannot rewind MaxMind archive");
    }
}

std::size_t read_block(int source, std::span<char> buffer) {
    for (;;) {
        const auto count = ::read(source, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            throw std::runtime_error("Cannot read MaxMind data");
        }
        return static_cast<std::size_t>(count);
    }
}

class InvalidArchive : public std::runtime_error {
public:
    InvalidArchive() : std::runtime_error("Invalid MaxMind archive") {}
};

void valid_archive(bool valid) {
    if (!valid) {
        throw InvalidArchive();
    }
}

void decompress(int source, std::size_t length, int target, std::size_t limit) {
    z_stream gzip{};
    if (inflateInit2(&gzip, 16 + MAX_WBITS) != Z_OK) {
        throw std::runtime_error("Cannot initialize gzip decoder");
    }
    const auto finish = [](z_stream* stream) { (void)inflateEnd(stream); };
    const std::unique_ptr<z_stream, decltype(finish)> guard(&gzip, finish);
    std::array<char, block_size> input{}, output{};
    std::size_t expanded = 0;
    for (;;) {
        if (gzip.avail_in == 0 && length != 0) {
            const auto count = read_block(source, std::span(input).first(std::min(length, input.size())));
            valid_archive(count != 0);
            length -= count;
            gzip.next_in = reinterpret_cast<Bytef*>(input.data());
            gzip.avail_in = static_cast<uInt>(count);
        }
        gzip.next_out = reinterpret_cast<Bytef*>(output.data());
        gzip.avail_out = static_cast<uInt>(output.size());
        const auto state = inflate(&gzip, Z_NO_FLUSH);
        const auto bytes = output.size() - gzip.avail_out;
        valid_archive(bytes <= limit - expanded && (state == Z_OK || state == Z_STREAM_END));
        expanded += bytes;
        operations::write_all(target, {output.data(), bytes});
        if (state == Z_STREAM_END) {
            if (gzip.avail_in == 0 && length == 0) {
                return;
            }
            // Gzip permits concatenated members. Each member has its own CRC and the
            // combined expansion is still subject to the same limit.
            auto* next = gzip.next_in;
            const auto remaining = gzip.avail_in;
            valid_archive(inflateReset(&gzip) == Z_OK);
            gzip.next_in = next;
            gzip.avail_in = remaining;
        }
    }
}

bool valid_path(std::string_view path) {
    if (path.empty() || path.size() > 200) {
        return false;
    }
    while (!path.empty()) {
        const auto slash = path.find('/');
        const auto part = path.substr(0, slash);
        if (part.empty() || part == "." || part == ".." ||
            part.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != part.npos) {
            return false;
        }
        if (slash == path.npos) {
            return true;
        }
        path.remove_prefix(slash + 1);
    }
    return false;
}

void extract(int compressed, std::size_t length, const Edition& edition, const fs::path& destination) {
    const auto tar = temporary_file(destination.parent_path());
    decompress(compressed, length, tar.get(), edition.limit);
    rewind(tar.get());
    const std::unique_ptr<archive, decltype(&archive_read_free)> package(archive_read_new(), archive_read_free);
    valid_archive(package && archive_read_support_format_tar(package.get()) == ARCHIVE_OK &&
                  archive_read_open_fd(package.get(), tar.get(), block_size) == ARCHIVE_OK);
    bool found = false;
    std::size_t entries = 0;
    archive_entry* entry = nullptr;
    for (;;) {
        const auto code = archive_read_next_header(package.get(), &entry);
        if (code == ARCHIVE_EOF) {
            break;
        }
        valid_archive(code == ARCHIVE_OK && ++entries <= 32 && archive_entry_pathname(entry) &&
            !archive_entry_hardlink(entry) && !archive_entry_symlink(entry) && archive_entry_sparse_count(entry) == 0);
        std::string_view name = archive_entry_pathname(entry);
        const auto kind = archive_entry_filetype(entry);
        const auto size = archive_entry_size(entry);
        if (name.starts_with("./")) {
            name.remove_prefix(2);
        }
        if (kind == AE_IFDIR && name.ends_with('/')) {
            name.remove_suffix(1);
        }
        if (kind == AE_IFDIR && (name.empty() || name == ".")) {
            continue;
        }
        valid_archive(valid_path(name) && (kind == AE_IFREG || kind == AE_IFDIR) &&
                      size >= 0 && static_cast<std::uintmax_t>(size) <= edition.limit);
        std::string extension(name.substr(name.size() - std::min<std::size_t>(5, name.size())));
        std::ranges::transform(extension, extension.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        if (extension != ".mmdb") {
            continue;
        }
        const auto base = name.substr(name.find_last_of('/') == name.npos ? 0 : name.find_last_of('/') + 1);
        valid_archive(!found && base == destination.filename().string() && kind == AE_IFREG && size > 0);
        const FileDescriptor output(::open(destination.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600));
        if (!output) {
            throw std::runtime_error("Cannot create staged MaxMind database");
        }
        std::array<char, block_size> data{};
        std::size_t written = 0;
        for (;;) {
            const auto count = archive_read_data(package.get(), data.data(), data.size());
            valid_archive(count >= 0);
            if (count == 0) {
                break;
            }
            written += static_cast<std::size_t>(count);
            valid_archive(written <= static_cast<std::size_t>(size));
            operations::write_all(output.get(), {data.data(), static_cast<std::size_t>(count)});
        }
        valid_archive(written == static_cast<std::size_t>(size));
        if (::fsync(output.get()) != 0) {
            throw std::runtime_error("Cannot sync staged MaxMind database");
        }
        found = true;
    }
    valid_archive(found);
}

struct Download {
    int file;
    std::size_t remaining;
    const Check& check;
    std::size_t received = 0;
    std::exception_ptr failure;
};

std::size_t download_body(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& download = *static_cast<Download*>(context);
    const auto bytes = size * count;
    if (bytes > download.remaining - download.received) {
        return 0;
    }
    try {
        if (download.file >= 0) {
            operations::write_all(download.file, {data, bytes});
        }
        download.received += bytes;
        return bytes;
    } catch (...) {
        download.failure = std::current_exception();
        return 0;
    }
}

int download_progress(void* context, curl_off_t, curl_off_t, curl_off_t, curl_off_t) noexcept {
    auto& download = *static_cast<Download*>(context);
    try {
        download.check();
        return 0;
    } catch (...) {
        download.failure = std::current_exception();
        return 1;
    }
}

std::string url_part(CURLU* url, CURLUPart part) {
    char* value = nullptr;
    if (curl_url_get(url, part, &value, 0) != CURLUE_OK) {
        return {};
    }
    const std::unique_ptr<char, decltype(&curl_free)> managed(value, curl_free);
    return value;
}

struct Response {
    std::int64_t stamp;
    std::size_t bytes;
};

DownloadReply curl_request(const std::string& address, const std::string& credentials, bool head,
                           int output, std::chrono::seconds timeout, std::size_t limit, const Check& check) {
    http::initialize_curl();
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> client(curl_easy_init(), curl_easy_cleanup);
    if (!client) {
        throw Error(503, "download_failed");
    }
    Download data{output, limit, check, 0, {}};
    curl_easy_setopt(client.get(), CURLOPT_URL, address.c_str());
    curl_easy_setopt(client.get(), CURLOPT_USERAGENT, "dc24h.eu GeoLite2 updater");
    curl_easy_setopt(client.get(), CURLOPT_NOPROXY, "*");
    curl_easy_setopt(client.get(), CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(client.get(), CURLOPT_TIMEOUT, static_cast<long>(timeout.count()));
    curl_easy_setopt(client.get(), CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(client.get(), CURLOPT_NOBODY, head ? 1L : 0L);
    curl_easy_setopt(client.get(), CURLOPT_FILETIME, 1L);
    curl_easy_setopt(client.get(), CURLOPT_WRITEFUNCTION, download_body);
    curl_easy_setopt(client.get(), CURLOPT_WRITEDATA, &data);
    curl_easy_setopt(client.get(), CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(client.get(), CURLOPT_XFERINFOFUNCTION, download_progress);
    curl_easy_setopt(client.get(), CURLOPT_XFERINFODATA, &data);
    if (!credentials.empty()) {
        curl_easy_setopt(client.get(), CURLOPT_HTTPAUTH, static_cast<long>(CURLAUTH_BASIC));
        curl_easy_setopt(client.get(), CURLOPT_USERPWD, credentials.c_str());
    }
    const auto result = curl_easy_perform(client.get());
    if (data.failure) {
        std::rethrow_exception(data.failure);
    }
    long status = 0;
    curl_easy_getinfo(client.get(), CURLINFO_RESPONSE_CODE, &status);
    if (result != CURLE_OK && status != 429 && status != 401 && status != 403) {
        throw Error(503, "download_failed");
    }
    char* redirect = nullptr;
    curl_easy_getinfo(client.get(), CURLINFO_REDIRECT_URL, &redirect);
    curl_off_t date = -1;
    curl_easy_getinfo(client.get(), CURLINFO_FILETIME_T, &date);
    return {status, redirect ? redirect : "", date > 0 && date <= maximum_epoch ? date : 0, data.received};
}

Response request(bool head, const Edition& edition, const std::string& credentials, Clock::time_point deadline,
                 int output, std::size_t limit, const Check& check, const DownloadRequest& transport) {
    auto address = std::string("https://") + download_host + "/geoip/databases/" + edition.name + "/download?suffix=tar.gz";
    for (int attempt = 0; attempt < 4; ++attempt) {
        check();
        const auto time_left = std::min(15s, std::chrono::ceil<std::chrono::seconds>(deadline - Clock::now()));
        const std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> url(curl_url(), curl_url_cleanup);
        if (time_left <= 0s || !url || curl_url_set(url.get(), CURLUPART_URL, address.c_str(), CURLU_DISALLOW_USER) != CURLUE_OK) {
            break;
        }
        const auto host = url_part(url.get(), CURLUPART_HOST);
        const auto port = url_part(url.get(), CURLUPART_PORT);
        if (url_part(url.get(), CURLUPART_SCHEME) != "https" || (host != download_host && host != storage_host) ||
            (!port.empty() && port != "443") || !url_part(url.get(), CURLUPART_FRAGMENT).empty()) {
            break;
        }
        const auto auth = host == download_host ? credentials : std::string{};
        const auto response = transport ? transport(address, auth, head, output, time_left, limit, check) :
            curl_request(address, auth, head, output, time_left, limit, check);
        const auto status = response.status;
        if (status == 429 || status == 401 || status == 403) {
            throw Error(503, status == 429 ? "download_limited" :
                host == download_host ? "credentials_refused" : "download_failed");
        }
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            if (response.redirect.empty()) {
                break;
            }
            address = response.redirect;
            if (output >= 0) {
                if (::ftruncate(output, 0) != 0) {
                    throw std::runtime_error("Cannot reset download spool");
                }
                rewind(output);
            }
            continue;
        }
        if (status != 200 || (!head && !response.bytes) || response.bytes > limit) {
            break;
        }
        return {response.modified, response.bytes};
    }
    throw Error(503, "download_failed");
}
} // namespace

json metadata(const fs::path& path, const Edition& edition) {
    const FileDescriptor descriptor(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat status{};
    valid_archive(descriptor && ::fstat(descriptor.get(), &status) == 0 && S_ISREG(status.st_mode) &&
                  status.st_uid == ::geteuid() && !(status.st_mode & 0077) && status.st_size > 0 &&
                  static_cast<std::uintmax_t>(status.st_size) <= edition.limit);
    const std::string mapped = "/proc/self/fd/" + std::to_string(descriptor.get());
    MMDB_s database{};
    valid_archive(MMDB_open(mapped.c_str(), MMDB_MODE_MMAP, &database) == MMDB_SUCCESS);
    const std::unique_ptr<MMDB_s, decltype(&MMDB_close)> handle(&database, MMDB_close);
    const auto& details = database.metadata;
    valid_archive(details.database_type && std::string_view(details.database_type) == edition.name &&
                  details.binary_format_major_version == 2 && (details.ip_version == 4 || details.ip_version == 6) &&
                  details.build_epoch > 0 && details.build_epoch <= maximum_epoch);
    for (const auto* address : {"0.0.0.0", "::"}) {
        if (details.ip_version == 4 && *address == ':') {
            break;
        }
        int lookup = 0, error = 0;
        auto result = MMDB_lookup_string(&database, address, &lookup, &error);
        valid_archive(lookup == 0 && error == MMDB_SUCCESS);
        if (result.found_entry) {
            MMDB_entry_data_list_s* records = nullptr;
            const auto code = MMDB_get_entry_data_list(&result.entry, &records);
            const std::unique_ptr<MMDB_entry_data_list_s, decltype(&MMDB_free_entry_data_list)>
                data(records, MMDB_free_entry_data_list);
            valid_archive(code == MMDB_SUCCESS);
        }
    }
    return {{"edition", edition.name}, {"build_epoch", details.build_epoch}, {"size", status.st_size}};
}

void prepare_archives(const Read& read, std::size_t length, const fs::path& generation) {
    if (length <= frame_header_bytes || length > upload_bytes) {
        throw Error(400, "invalid_archives");
    }
    const auto payload = temporary_file(generation);
    std::array<char, block_size> block{};
    const auto deadline = Clock::now() + upload_timeout;
    for (auto remaining = length; remaining != 0;) {
        if (Clock::now() >= deadline) {
            throw Error(503, "maxminddb_unavailable");
        }
        const auto bytes = read(std::span(block).first(std::min(remaining, block.size())));
        if (!bytes || bytes > remaining) {
            throw Error(400, "invalid_archives");
        }
        operations::write_all(payload.get(), {block.data(), bytes});
        remaining -= bytes;
    }
    rewind(payload.get());
    std::array<char, frame_header_bytes> header{};
    if (read_block(payload.get(), header) != header.size()) {
        throw Error(400, "invalid_archives");
    }
    std::array<std::size_t, editions.size()> lengths{};
    auto total = frame_header_bytes;
    for (std::size_t frame = 0; frame < lengths.size(); ++frame) {
        for (std::size_t byte = 0; byte < 4; ++byte) {
            lengths[frame] = (lengths[frame] << 8U) | static_cast<unsigned char>(header[frame * 4 + byte]);
        }
        if (lengths[frame] == 0 || lengths[frame] > length - total) {
            throw Error(400, "invalid_archives");
        }
        total += lengths[frame];
    }
    if (total != length) {
        throw Error(400, "invalid_archives");
    }
    for (std::size_t i = 0; i < editions.size(); ++i) {
        const auto& edition = editions[i];
        const auto destination = generation / (std::string(edition.name) + ".mmdb");
        try {
            extract(payload.get(), lengths[i], edition, destination);
            (void)metadata(destination, edition);
        } catch (const InvalidArchive&) {
            throw Error(400, edition.invalid_archive);
        }
    }
}

std::pair<bool, bool> prepare_downloads(const json& settings, const fs::path& current, const fs::path& generation,
                                       const Check& check, const DownloadRequest& download) {
    const auto credentials = settings.at("account_id").get<std::string>() + ':' + settings.at("license_key").get<std::string>();
    const auto deadline = Clock::now() + upload_timeout;
    auto cached = current.empty() ? json::object() : read_json(current / "download-dates.json");
    if (!cached.is_object()) {
        cached = json::object();
    }
    json dates = json::object();
    bool changed = false;
    std::size_t remaining = upload_bytes;
    for (const auto& edition : editions) {
        check();
        const auto name = std::string(edition.name) + ".mmdb";
        const auto previous = current / name;
        const auto destination = generation / name;
        json installed;
        if (!current.empty()) {
            try {
                installed = metadata(previous, edition);
            } catch (const InvalidArchive&) {}
        }
        const auto stamp = request(true, edition, credentials, deadline, -1, 0, check, download).stamp;
        const auto recorded = cached.value(edition.name, json{});
        if (!installed.is_null() && recorded.is_number_integer() && stamp && stamp <= recorded) {
            fs::create_hard_link(previous, destination);
            dates[edition.name] = recorded;
            continue;
        }
        const auto payload = temporary_file(generation);
        const auto downloaded = request(false, edition, credentials, deadline, payload.get(), remaining, check, download);
        remaining -= downloaded.bytes;
        const auto date = downloaded.stamp ? downloaded.stamp : stamp;
        dates[edition.name] = date ? json(date) : json{};
        rewind(payload.get());
        json candidate;
        try {
            extract(payload.get(), downloaded.bytes, edition, destination);
            candidate = metadata(destination, edition);
        } catch (const InvalidArchive&) {
            throw Error(503, "invalid_database");
        }
        if (!installed.is_null() && candidate.at("build_epoch") < installed.at("build_epoch")) {
            fs::remove(destination);
            fs::create_hard_link(previous, destination);
        } else {
            changed = true;
        }
    }
    const bool publish = changed || dates != cached;
    if (publish) {
        operations::replace_private_file(generation / "download-dates.json", dates.dump());
    }
    return {changed, publish};
}
} // namespace dc24h::stage4::maxmind
