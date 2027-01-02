void extract(const Read& read, std::size_t length, const Edition& edition, const fs::path& destination) {
    const auto tar = files::spool(destination.parent_path());
    decompress(read, length, tar.get(), edition.limit);
    files::rewind(tar.get());
    // CRT descriptors belong to the runtime which opened the staging file.
    ArchiveSource source{tar.get()};
    const std::unique_ptr<archive, decltype(&archive_read_free)> package(archive_read_new(), archive_read_free);
    valid_archive(package && archive_read_support_format_tar(package.get()) == ARCHIVE_OK &&
                  archive_read_open(package.get(), &source, nullptr, archive_block, nullptr) == ARCHIVE_OK);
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
        const auto output = files::create_file(destination);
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
            files::write_all(output.get(), {data.data(), static_cast<std::size_t>(count)});
        }
        valid_archive(written == static_cast<std::size_t>(size));
        files::sync_file(output.get());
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
            files::write_all(download.file, {data, bytes});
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

std::int64_t download_date(const json& value) {
    if (!value.is_number_integer()) {
        return 0;
    }
    const auto date = value.get<std::uint64_t>();
    return date <= maximum_epoch ? static_cast<std::int64_t>(date) : 0;
}

DownloadReply curl_request(const std::string& address, const std::string& credentials, bool head,
                           int output, std::chrono::seconds timeout, std::size_t limit, const Check& check) {
#ifdef _WIN32
    static const auto initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (initialized != CURLE_OK) { throw Error(503, "download_failed"); }
#else
    http::initialize_curl();
#endif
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
#ifdef _WIN32
    curl_easy_setopt(client.get(), CURLOPT_SSL_OPTIONS, static_cast<long>(CURLSSLOPT_NATIVE_CA));
#endif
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
