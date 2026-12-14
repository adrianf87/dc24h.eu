#include "stage4_performance.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <curl/curl.h>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace beta_test {
namespace {
using Clock = std::chrono::steady_clock;

template<typename Number>
Number parse_number(std::string_view text) {
    Number value{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size(), "Invalid probe argument");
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

void socket_timeout(int fd, Clock::duration duration) {
    const auto us = std::max(1us, std::chrono::duration_cast<std::chrono::microseconds>(duration));
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(us);
    const timeval window{seconds.count(), (us - seconds).count()};
    require(::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &window, sizeof(window)) == 0 &&
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &window, sizeof(window)) == 0,
            "Cannot configure the loopback probe timeout");
}

std::string adc_probe(const ProbeOptions& options, const TlsContext& context) {
    const auto timeout = std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(options.timeout));
    const auto socket = connect_ipv4_loopback(options.port, std::chrono::ceil<std::chrono::seconds>(timeout));
    socket_timeout(socket.get(), timeout);
    TlsSession tls(nullptr, SSL_free);
    constexpr std::string_view greeting("HSUP ADBASE ADTIGR\n");
    if (context) {
        try {
            tls = connect_loopback_tls(context, socket.get());
        } catch (const std::runtime_error&) {
            return "tls_failure";
        }
        if (SSL_write(tls.get(), greeting.data(), static_cast<int>(greeting.size())) !=
            static_cast<int>(greeting.size())) {
            return "tls_failure";
        }
    } else {
        send_all(socket.get(), greeting);
    }
    const auto deadline = Clock::now() + timeout;
    std::string reason = "invalid_protocol";
    const auto valid = adc_greeting([&](std::size_t maximum) {
        if (Clock::now() >= deadline) {
            reason = "timeout";
            return std::string{};
        }
        socket_timeout(socket.get(), deadline - Clock::now());
        std::string data(maximum, '\0');
        const auto count = tls ? SSL_read(tls.get(), data.data(), static_cast<int>(data.size()))
                               : ::recv(socket.get(), data.data(), data.size(), 0);
        if (count < 0) {
            reason = errno == EAGAIN || errno == EWOULDBLOCK ? "timeout" : "transport_failure";
        }
        data.resize(count > 0 ? static_cast<std::size_t>(count) : 0);
        return data;
    });
    return valid ? "ok" : reason;
}

ProbeSample sample(const ProbeOptions& options, const TlsContext& context, const std::string& cookie) {
    const auto start = Clock::now();
    std::string reason;
    try {
        reason = options.profile == "adc" || options.profile == "adcs" ? adc_probe(options, context)
                                                                      : http_probe(options, cookie);
    } catch (const std::runtime_error&) {
        reason = "transport_failure";
    }
    return {reason == "ok", std::chrono::duration<double, std::milli>(Clock::now() - start).count(), reason};
}
} // namespace

ProbeOptions probe_arguments(const std::vector<std::string>& arguments) {
    ProbeOptions options;
    std::set<std::string> seen;
    for (auto argument = arguments.begin(); argument != arguments.end();) {
        const auto name = *argument++;
        require(seen.insert(name).second, "Duplicate probe argument");
        if (name == "--ack-isolated") {
            continue;
        }
        require(argument != arguments.end(), "Missing probe argument value");
        const auto& value = *argument++;
        if (name == "--profile") options.profile = value;
        else if (name == "--port") options.port = parse_number<unsigned>(value);
        else if (name == "--requests") options.requests = parse_number<int>(value);
        else if (name == "--rate") options.rate = parse_number<int>(value);
        else if (name == "--concurrency") options.concurrency = parse_number<int>(value);
        else if (name == "--timeout") options.timeout = parse_number<double>(value);
        else if (name == "--target-pid") options.target_pid = parse_number<pid_t>(value);
        else if (name == "--ca-file") options.ca_file = value;
        else if (name == "--cookie-file") options.cookie_file = value;
        else require(false, "Unknown probe argument");
    }
    require(seen.contains("--ack-isolated"), "Explicit --ack-isolated required");
    validate(options);
    return options;
}

bool adc_greeting(const std::function<std::string(std::size_t)>& receive) {
    std::string message;
    while (message.size() < 2048) {
        const auto chunk = receive(std::min<std::size_t>(2048 - message.size(), 512));
        require(chunk.size() <= 2048 - message.size(), "ADC response exceeded receive bound");
        if (chunk.empty()) {
            return false;
        }
        message += chunk;
        if (const auto end = message.find('\n'); end != message.npos) {
            const std::string_view line(message.data(), end);
            return line.starts_with("ISUP ") && (line.ends_with(" ADBASE") || line.find(" ADBASE ") != line.npos);
        }
    }
    return false;
}

bool valid_http_response(std::string_view profile, long status, std::string_view mime, std::string_view body) {
    if (status != 200 || body.empty() || body.size() > 65536) {
        return false;
    }
    std::string content_type(mime);
    std::transform(content_type.begin(), content_type.end(), content_type.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    if (profile == "webadmin") {
        return trim(std::string_view(content_type).substr(0, content_type.find(';'))) == "text/html";
    }
    if (content_type != "application/json" && content_type != "application/json; charset=utf-8") {
        return false;
    }
    const auto payload = Json::parse(body, nullptr, false);
    if (!payload.is_object() || !payload.contains("schema") || !payload.at("schema").is_number_integer() ||
        payload.at("schema") != 1 || !payload.contains("mode") || payload.at("mode") != "read-only" ||
        !payload.contains("server") || !payload.at("server").is_object()) {
        return false;
    }
    const auto& server = payload.at("server");
    static const std::regex version(R"(beta-[0-9]+\.[0-9]+\.[0-9]+)");
    return server.contains("version") && server.at("version").is_string() &&
           std::regex_match(server.at("version").get_ref<const std::string&>(), version) &&
           server.contains("running") && server.at("running") == true;
}

std::string private_probe_cookie(const fs::path& path) {
    require(path.is_absolute(), "Absolute cookie file required");
    const Fd file(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat status{};
    require(::fstat(file.get(), &status) == 0 && S_ISREG(status.st_mode) && status.st_uid == ::geteuid() &&
            status.st_nlink == 1 && !(status.st_mode & 0077) && status.st_size >= 77 && status.st_size <= 128,
            "Unsafe private cookie file");
    std::array<char, 129> buffer{};
    const auto count = ::read(file.get(), buffer.data(), buffer.size());
    require(count >= 77 && count <= 128, "Invalid private cookie file size");
    const auto value = trim({buffer.data(), static_cast<std::size_t>(count)});
    require(value.starts_with("dc24h_remote=") && hex_string(std::string_view(value).substr(13), 64),
            "Invalid private session cookie");
    return value;
}

Json summarize_probe(const ProbeOptions& options, const std::vector<ProbeSample>& samples, double elapsed,
                     std::optional<long> rss_before, std::optional<long> rss_after,
                     std::optional<double> cpu_before, std::optional<double> cpu_after) {
    std::vector<double> latency;
    std::map<std::string, unsigned> errors;
    for (const auto& entry : samples) {
        if (entry.success) {
            latency.push_back(rounded(entry.milliseconds));
        } else {
            ++errors[entry.reason];
        }
    }
    std::sort(latency.begin(), latency.end());
    const auto failed = samples.size() - latency.size();
    return {{"schema", 1}, {"profile", options.profile}, {"target", "127.0.0.1 only"}, {"requests", samples.size()},
            {"success", latency.size()}, {"failure", failed}, {"error_kinds", errors},
            {"error_rate", samples.empty() ? Json() : Json(rounded(static_cast<double>(failed) / static_cast<double>(samples.size()), 1000000))},
            {"elapsed_seconds", rounded(elapsed)},
            {"successful_requests_per_second", elapsed > 0 ? Json(rounded(static_cast<double>(latency.size()) / elapsed)) : Json()},
            {"p50_ms", percentile(latency, 0.50)}, {"p95_ms", percentile(latency, 0.95)},
            {"p99_ms", percentile(latency, 0.99)}, {"max_ms", latency.empty() ? Json() : Json(latency.back())},
            {"latency_samples_ms", latency}, {"configured_rate_per_second", options.rate}, {"concurrency", options.concurrency},
            {"target_rss_before_kib", nullable(rss_before)}, {"target_rss_after_kib", nullable(rss_after)},
            {"target_cpu_mean_percent_one_core", cpu_before && cpu_after && *cpu_after >= *cpu_before && elapsed > 0
                ? Json(rounded(100 * (*cpu_after - *cpu_before) / elapsed)) : Json()},
            {"capacity_claim", false}};
}

Json run_stage4_probe(const ProbeOptions& options) {
    validate(options);
    const auto cookie = options.profile == "api" ? private_probe_cookie(options.cookie_file) : std::string{};
    TlsContext context(nullptr, SSL_CTX_free);
    if (options.profile == "adcs") {
        context = trust_loopback_certificate(options.ca_file);
    } else if (options.profile != "adc") {
        static const auto curl_initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
        require(curl_initialized == CURLE_OK, "Cannot initialize HTTPS probe");
    }
    const auto before = probe_rss(options.target_pid);
    const auto cpu_before = probe_cpu(options.target_pid);
    const auto started = Clock::now();
    std::vector<ProbeSample> samples(static_cast<std::size_t>(options.requests));
    std::vector<std::jthread> workers;
    for (int worker = 0; worker < std::min(options.concurrency, options.requests); ++worker) {
        workers.emplace_back([&, worker] {
            for (int n = worker; n < options.requests; n += options.concurrency) {
                std::this_thread::sleep_until(started + std::chrono::duration_cast<Clock::duration>(
                    std::chrono::duration<double>(static_cast<double>(n) / options.rate)));
                samples[static_cast<std::size_t>(n)] = sample(options, context, cookie);
            }
        });
    }
    for (auto& worker : workers) {
        worker.join();
    }
    return summarize_probe(options, samples, std::chrono::duration<double>(Clock::now() - started).count(),
                           before, probe_rss(options.target_pid), cpu_before, probe_cpu(options.target_pid));
}
} // namespace beta_test
