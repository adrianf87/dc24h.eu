#include "beta09_artifact_evidence.hpp"

#include <curl/curl.h>

#include <charconv>

using namespace beta_test;

namespace {
struct Response {
    std::string body;
    std::size_t limit;
    long status = 0;
};

std::size_t read_response(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& response = *static_cast<Response*>(context);
    if (size == 0 || count > (response.limit - response.body.size()) / size) {
        return 0;
    }
    const auto bytes = size * count;
    try {
        response.body.append(data, bytes);
    } catch (...) {
        return 0;
    }
    return bytes;
}

struct HttpHeaders {
    ~HttpHeaders() { curl_slist_free_all(value); }
    void add(const std::string& header) {
        const auto next = curl_slist_append(value, header.c_str());
        require(next != nullptr, "Cannot build HTTP headers");
        value = next;
    }
    curl_slist* value = nullptr;
};

struct Request {
    explicit Request(std::string_view url, std::size_t limit)
        : handle(curl_easy_init(), curl_easy_cleanup), response{{}, limit} {
        require(handle != nullptr, "Cannot initialize GitHub transport");
        const auto address = std::string(url);
        set(CURLOPT_URL, address.c_str());
        set(CURLOPT_USERAGENT, "dc24h-native-evidence");
        set(CURLOPT_FOLLOWLOCATION, 0L);
#if LIBCURL_VERSION_NUM >= 0x075500
        set(CURLOPT_PROTOCOLS_STR, "https");
#else
        set(CURLOPT_PROTOCOLS, static_cast<long>(CURLPROTO_HTTPS));
#endif
        set(CURLOPT_TIMEOUT, 30L);
        set(CURLOPT_CONNECTTIMEOUT, 10L);
        set(CURLOPT_WRITEFUNCTION, read_response);
        set(CURLOPT_WRITEDATA, &response);
    }

    template<typename T>
    void set(CURLoption option, T value) {
        require(curl_easy_setopt(handle.get(), option, value) == CURLE_OK, "Cannot configure GitHub transport");
    }

    void execute() {
        require(curl_easy_perform(handle.get()) == CURLE_OK &&
                curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &response.status) == CURLE_OK,
                "Bounded HTTPS request failed");
    }

    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle;
    Response response;
};

std::string artifact_redirect(const Request& request) {
    char* redirect = nullptr;
    require(curl_easy_getinfo(request.handle.get(), CURLINFO_REDIRECT_URL, &redirect) == CURLE_OK && redirect,
            "Missing artifact download redirect");
    const std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> url(curl_url(), curl_url_cleanup);
    require(url && curl_url_set(url.get(), CURLUPART_URL, redirect, CURLU_DISALLOW_USER) == CURLUE_OK,
            "Malformed artifact download URL");
    const auto part = [&](CURLUPart key) {
        char* text = nullptr;
        require(curl_url_get(url.get(), key, &text, 0) == CURLUE_OK && text, "Missing artifact download host or scheme");
        const std::unique_ptr<char, decltype(&curl_free)> stored(text, curl_free);
        return std::string(stored.get());
    };
    const auto host = part(CURLUPART_HOST);
    require(part(CURLUPART_SCHEME) == "https" && (host.ends_with(".blob.core.windows.net") ||
            host.ends_with(".amazonaws.com") || host.ends_with(".githubusercontent.com")), "Untrusted artifact redirect");
    return redirect;
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc >= 2 && argc % 2 == 0, "Invalid native evidence options");
        const std::string_view tool_name(argv[1]);
        std::map<std::string, std::string> options;
        for (int i = 2; i < argc; i += 2) {
            require(options.emplace(argv[i], argv[i + 1]).second, "Duplicate evidence option");
        }
        const auto option = [&](const char* name, std::string_view fallback) -> std::string_view {
            const auto it = options.find(name);
            return it == options.end() ? fallback : std::string_view(it->second);
        };
        const auto& sha = options.at("--sha");
        const auto head = trim(checked({"git", "-C", options.at("--root"), "rev-parse", "HEAD"}, 10s));
        require(hex_string(sha, 40) && head == sha, "Wrong checkout");
        const auto repository = option("--repository", historical_repository);
        require(repository == historical_repository || repository == twilight_repository, "Unreviewed source repository");
        const auto token = environment("GITHUB_TOKEN");
        require(!token.empty() && token.size() <= 2048 && token.find_first_of("\r\n") == token.npos,
                "Read-only GitHub token required");
        require(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK, "Cannot initialize HTTPS");
        struct CurlCleanup { ~CurlCleanup() { curl_global_cleanup(); } } curl_cleanup;
        HttpHeaders headers;
        headers.add("Authorization: Bearer " + token);
        headers.add("Accept: application/vnd.github+json");
        headers.add("X-GitHub-Api-Version: 2022-11-28");

        const auto base = "https://api.github.com/repos/" + std::string(repository);
        const auto get = [&](const std::string& path) {
            Request request(base + path, 2 * 1024 * 1024);
            request.set(CURLOPT_HTTPHEADER, headers.value);
            request.execute();
            require(request.response.status == 200, "Missing GitHub API data");
            return Json::parse(request.response.body);
        };
        const auto download = [&](std::uint64_t id) {
            Request signed_url(base + "/actions/artifacts/" + std::to_string(id) + "/zip", 16384);
            signed_url.set(CURLOPT_HTTPHEADER, headers.value);
            signed_url.execute();
            const auto status = signed_url.response.status;
            require(status == 302 || status == 303 || status == 307, "Missing signed download redirect");
            Request storage(artifact_redirect(signed_url), artifact_max_archive);
            storage.execute();
            require(storage.response.status == 200, "Missing artifact ZIP");
            return std::move(storage.response.body);
        };

        Json report;
        if (tool_name == "github") {
            report = github_evidence(get, sha, option("--branch", beta08_branch), option("--event", "pull_request"), repository);
        } else {
            require(tool_name == "artifact", "Unknown evidence tool");
            std::uint64_t number = 0;
            if (const auto raw = option("--pr-number", ""); !raw.empty()) {
                const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), number);
                require(parsed.ec == std::errc{} && parsed.ptr == raw.data() + raw.size() && number > 0,
                        "Invalid pull request number");
            }
            report = artifact_evidence(get, download, sha, option("--mode", "pr"), repository, option("--branch", ""), number);
        }
        save(options.at("--output"), report);
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Final-head GitHub evidence unavailable or incomplete. NO-GO.\n";
        return 1;
    }
}
