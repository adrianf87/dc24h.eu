template<typename Number>
Number parse_number(std::string_view text) {
    Number value{};
    if constexpr (std::is_floating_point_v<Number>) {
        std::istringstream input{std::string(text)};
        input.imbue(std::locale::classic());
        require(!text.starts_with('+') && (input >> std::noskipws >> value) && input.eof(), "Invalid probe argument");
    } else {
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
        require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size(), "Invalid probe argument");
    }
    return value;
}

void validate(const ProbeOptions& options) {
    require(std::find(performance_profiles.begin(), performance_profiles.end(), options.profile) != performance_profiles.end(),
            "Invalid probe profile");
    require(options.port > 0 && options.port <= 65535 && options.requests >= 1 && options.requests <= 1000 &&
            options.rate >= 1 && options.rate <= 20 && options.concurrency >= 1 && options.concurrency <= 8 &&
            options.timeout >= 0.2 && options.timeout <= 5, "Unsafe load profile");
    require(!options.target_pid || *options.target_pid > 0, "Invalid target PID");
    require((options.profile == "api") == !options.cookie_file.empty(), "Private cookie file required for API only");
    require(options.profile == "adc" || !options.ca_file.empty(), "Certificate-verified TLS requires --ca-file");
}

double rounded(double value, double scale = 1000.0) { return std::round(value * scale) / scale; }

template<typename Number>
Json nullable(std::optional<Number> value) {
    return value ? Json(*value) : Json();
}

Json percentile(const std::vector<double>& sorted, double fraction) {
    if (sorted.empty()) {
        return nullptr;
    }
    const auto rank = static_cast<std::size_t>(std::ceil(static_cast<double>(sorted.size()) * fraction));
    return sorted.at(rank - 1);
}

std::optional<double> probe_cpu(std::optional<pid_t> pid) {
    if (!pid) {
        return {};
    }
    std::ifstream input("/proc/" + std::to_string(*pid) + "/stat");
    std::string line;
    std::getline(input, line);
    const auto end = line.rfind(") ");
    const auto ticks = ::sysconf(_SC_CLK_TCK);
    if (end == line.npos || ticks <= 0) {
        return {};
    }
    std::istringstream fields(line.substr(end + 2));
    std::string skipped;
    for (int field = 3; field < 14; ++field) {
        fields >> skipped;
    }
    double user = 0, system = 0;
    if (!(fields >> user >> system)) {
        return {};
    }
    return (user + system) / static_cast<double>(ticks);
}

std::optional<long> probe_rss(std::optional<pid_t> pid) {
    if (!pid) {
        return {};
    }
    try {
        const auto rss = rss_kib(*pid);
        return rss > 0 ? std::optional<long>(rss) : std::nullopt;
    } catch (const std::runtime_error&) {
        return {};
    }
}

std::size_t read_http_body(char* data, std::size_t size, std::size_t count, void* context) {
    auto& body = *static_cast<std::string*>(context);
    const auto length = size * count;
    if (length > 65536 - body.size()) {
        return 0;
    }
    body.append(data, length);
    return length;
}

std::string http_probe(const ProbeOptions& options, const std::string& cookie) {
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    require(static_cast<bool>(handle), "Cannot initialize loopback HTTP probe");
    const auto port = std::to_string(options.port);
    const auto host = "localhost:" + port;
    const auto url = "https://" + host + (options.profile == "api" ? "/remote/v1/summary" : "/remote.html");
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>
        resolution(curl_slist_append(nullptr, (host + ":127.0.0.1").c_str()), curl_slist_free_all);
    auto* raw_headers = curl_slist_append(nullptr, "Cache-Control: no-store");
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(raw_headers, curl_slist_free_all);
    require(resolution && headers, "Cannot configure loopback HTTP probe");
    require(curl_slist_append(raw_headers, "Connection: close") != nullptr, "Cannot set loopback HTTP headers");
    std::string body;
    auto* curl = handle.get();
    const auto set = [curl](CURLoption option, auto value) {
        require(curl_easy_setopt(curl, option, value) == CURLE_OK, "Cannot configure loopback HTTP client");
    };
    set(CURLOPT_URL, url.c_str());
    set(CURLOPT_RESOLVE, resolution.get());
    set(CURLOPT_PROXY, "");
    set(CURLOPT_FOLLOWLOCATION, 0L);
    set(CURLOPT_NOSIGNAL, 1L);
    set(CURLOPT_TIMEOUT_MS, static_cast<long>(options.timeout * 1000));
    set(CURLOPT_CAINFO, options.ca_file.c_str());
    set(CURLOPT_SSL_VERIFYPEER, 1L);
    set(CURLOPT_SSL_VERIFYHOST, 2L);
    set(CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
    set(CURLOPT_HTTPHEADER, headers.get());
    set(CURLOPT_WRITEFUNCTION, read_http_body);
    set(CURLOPT_WRITEDATA, &body);
    if (!cookie.empty()) {
        set(CURLOPT_COOKIE, cookie.c_str());
    }
    const auto result = curl_easy_perform(curl);
    if (result == CURLE_OPERATION_TIMEDOUT) {
        return "timeout";
    }
    if (result == CURLE_SSL_CONNECT_ERROR || result == CURLE_PEER_FAILED_VERIFICATION) {
        return "tls_failure";
    }
    if (result == CURLE_WRITE_ERROR) {
        return "http_unexpected";
    }
    if (result != CURLE_OK) {
        return "transport_failure";
    }
    long status = 0;
    char* mime = nullptr;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &mime);
    return valid_http_response(options.profile, status, mime ? mime : "", body) ? "ok" : "http_unexpected";
}

struct ProbeTimeout {};
