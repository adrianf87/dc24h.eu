#include "maxmind_archive.hpp"
#include "maxmind_files.hpp"
#ifndef _WIN32
#include "bridge_http.hpp"
#endif

#include <algorithm>
#include <archive.h>
#include <archive_entry.h>
#include <curl/curl.h>
#include <maxminddb.h>
#include <memory>
#include <vector>
#include <zlib.h>

namespace dc24h::stage4::maxmind {
namespace {
namespace fs = std::filesystem;
using nlohmann::json;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::size_t block_size = 64U << 10;
constexpr auto download_host = "download.maxmind.com";
constexpr auto storage_host = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";

class InvalidArchive : public std::runtime_error {
public:
    InvalidArchive() : std::runtime_error("Invalid MaxMind archive") {}
};

void valid_archive(bool valid) {
    if (!valid) {
        throw InvalidArchive();
    }
}

void decompress(const Read& read, std::size_t length, int target, std::size_t limit) {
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
            const auto buffer = std::span(input).first(std::min(length, input.size()));
            const auto count = read(buffer);
            valid_archive(count != 0 && count <= buffer.size());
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
        files::write_all(target, {output.data(), bytes});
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

struct ArchiveSource {
    int file;
    std::array<char, block_size> bytes{};
};

la_ssize_t archive_block(archive* package, void* context, const void** content) noexcept {
    auto& source = *static_cast<ArchiveSource*>(context);
    try {
        *content = source.bytes.data();
        return static_cast<la_ssize_t>(files::read_block(source.file, source.bytes));
    } catch (const std::exception&) {
        archive_set_error(package, 0, "Cannot read the staged tar archive");
        return -1;
    }
}

#include "maxmind_archive_extract_and_download.inc"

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
            if (output >= 0) { files::reset(output); }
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
    const auto mapping = files::map_database(path, edition.limit);
    valid_archive(mapping.has_value());
    MMDB_s database{};
    valid_archive(MMDB_open(mapping->filename.c_str(), MMDB_MODE_MMAP, &database) == MMDB_SUCCESS);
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
    return {{"edition", edition.name}, {"build_epoch", details.build_epoch}, {"size", mapping->size}};
}

void prepare_archives(const Read& read, std::size_t length, const fs::path& generation) {
    if (length <= frame_header_bytes || length > upload_bytes) {
        throw Error(400, "invalid_archives");
    }
    auto remaining = length;
    const auto deadline = Clock::now() + upload_timeout;
    const Read upload = [&](std::span<char> buffer) {
        if (Clock::now() >= deadline) {
            throw Error(503, "maxminddb_unavailable");
        }
        buffer = buffer.first(std::min(remaining, buffer.size()));
        const auto bytes = read(buffer);
        if (!bytes || bytes > buffer.size()) {
            throw Error(400, "invalid_archives");
        }
        remaining -= bytes;
        return bytes;
    };
    const auto reject = [&](const char* reason) {
        // The gateway can finish sending the request before receiving an archive error.
        std::array<char, block_size> discarded{};
        while (remaining != 0) {
            upload(discarded);
        }
        throw Error(400, reason);
    };
    std::array<char, frame_header_bytes> header{};
    for (std::size_t offset = 0; offset < header.size();) {
        offset += upload(std::span(header).subspan(offset));
    }
    std::array<std::size_t, editions.size()> lengths{};
    auto total = frame_header_bytes;
    for (std::size_t frame = 0; frame < lengths.size(); ++frame) {
        for (std::size_t byte = 0; byte < 4; ++byte) {
            lengths[frame] = (lengths[frame] << 8U) | static_cast<unsigned char>(header[frame * 4 + byte]);
        }
        if (lengths[frame] == 0 || lengths[frame] > length - total) {
            reject("invalid_archives");
        }
        total += lengths[frame];
    }
    if (total != length) {
        reject("invalid_archives");
    }
    for (std::size_t i = 0; i < editions.size(); ++i) {
        const auto& edition = editions[i];
        const auto destination = generation / (std::string(edition.name) + ".mmdb");
        try {
            extract(upload, lengths[i], edition, destination);
            (void)metadata(destination, edition);
        } catch (const InvalidArchive&) {
            reject(edition.invalid_archive);
        }
    }
}

std::pair<bool, bool> prepare_downloads(const json& settings, const fs::path& current, const fs::path& generation,
                                       const Check& check, const DownloadRequest& download) {
    const auto credentials = settings.at("account_id").get<std::string>() + ':' + settings.at("license_key").get<std::string>();
    const auto deadline = Clock::now() + upload_timeout;
    json cached = json::object();
    if (!current.empty()) {
        try {
            if (auto dates = read_json(current / "download-dates.json"); dates.is_object()) {
                cached = std::move(dates);
            }
        } catch (const json::exception&) {
            // The optional HTTP cache can be rebuilt from the next successful download.
        } catch (const std::runtime_error&) {
            // A private read also rejects empty, oversized or untrusted files. Never use their dates.
        }
    }
    json dates = json::object();
    std::vector<std::string> retained;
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
        const auto recorded = download_date(cached.value(edition.name, json{}));
        // Last-Modified can move backwards after the provider replaces an object.
        if (!installed.is_null() && recorded != 0 && stamp == recorded) {
            retained.push_back(name);
            dates[edition.name] = recorded;
            continue;
        }
        const auto payload = files::spool(generation);
        const auto downloaded = request(false, edition, credentials, deadline, payload.get(), remaining, check, download);
        remaining -= downloaded.bytes;
        const auto date = downloaded.stamp ? downloaded.stamp : stamp;
        files::rewind(payload.get());
        json candidate;
        try {
            extract([&](std::span<char> buffer) { return files::read_block(payload.get(), buffer); },
                    downloaded.bytes, edition, destination);
            candidate = metadata(destination, edition);
        } catch (const InvalidArchive&) {
            throw Error(503, "invalid_database");
        }
        if (!installed.is_null() && candidate.at("build_epoch") < installed.at("build_epoch")) {
            fs::remove(destination);
            retained.push_back(name);
            dates[edition.name] = recorded ? json(recorded) : json{};
        } else {
            dates[edition.name] = date ? json(date) : json{};
            changed = true;
        }
    }
    const bool publish = changed || dates != cached;
    if (publish) {
        for (const auto& name : retained) {
            check();
            files::retain_database(current / name, generation / name);
        }
        files::replace_private_file(generation / "download-dates.json", dates.dump());
    }
    return {changed, publish};
}
} // namespace dc24h::stage4::maxmind
