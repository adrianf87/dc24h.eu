#include "remote_pilot_check.hpp"
#include "http_media_type.hpp"

#include <array>
#include <cctype>
#include <memory>

#include <curl/curl.h>

namespace dc24h::remote_pilot {
namespace {
struct Route {
    std::string_view path;
    long status;
    long alternative = 0;
    std::string_view media_type{};
};

constexpr std::array routes{
    Route{"/remote.html", 200, 0, "text/html"},
    Route{"/remote/v1/session", 401, 0, "application/json"},
    Route{"/remote/v1/summary", 401, 0, "application/json"},
    Route{"/admin-api", 403, 404}, Route{"/index.html", 403, 404},
};

std::string lowercase(std::string_view text) {
    std::string result;
    result.reserve(text.size());
    for (const unsigned char byte : text) {
        result += static_cast<char>(std::tolower(byte));
    }
    return result;
}

std::string_view trim(std::string_view text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    return first == text.npos ? std::string_view{} : text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

std::string header(const Response& response, std::string_view name, bool combine = false) {
    std::string result;
    bool found = false;
    for (const auto& [key, value] : response.headers) {
        if (lowercase(key) == name) {
            if (found) {
                if (!combine) { return {}; }
                result += ',';
            }
            result += lowercase(value);
            found = true;
        }
    }
    return result;
}

bool forbids_caching(std::string_view value) {
    std::size_t start = 0;
    bool quoted = false;
    bool no_store = false;
    const auto directive = [&](std::string_view item) {
        item = trim(item);
        const auto name = trim(item.substr(0, item.find('=')));
        // A cache that understands the status can ignore no-store under must-understand.
        if (name == "must-understand" || (name == "no-store" && item != name)) {
            return false;
        }
        no_store = no_store || item == "no-store";
        return true;
    };
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (quoted && value[i] == '\\') {
            ++i;
        } else if (value[i] == '"') {
            quoted = !quoted;
        } else if (!quoted && value[i] == ',') {
            if (!directive(value.substr(start, i - start))) {
                return false;
            }
            start = i + 1;
        }
    }
    return !quoted && directive(value.substr(start)) && no_store;
}

using CurlHandle = std::unique_ptr<CURL, decltype(&curl_easy_cleanup)>;
using HeaderList = std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>;

HeaderList curl_list(const std::string& value) {
    HeaderList result(curl_slist_append(nullptr, value.c_str()), curl_slist_free_all);
    if (!result) {
        throw CheckError("Cannot allocate HTTPS options");
    }
    return result;
}

void set_option(CURL* handle, CURLoption option, auto value) {
    if (curl_easy_setopt(handle, option, value) != CURLE_OK) {
        throw CheckError("Cannot enforce HTTPS options");
    }
}

struct HeaderReader {
    CURL* handle;
    Response response;
    std::size_t received = 0;
    bool complete = false;

    std::size_t read(std::string_view line) {
        received += line.size();
        if (received > 32 * 1024) {
            return 0;
        }
        if (line.starts_with("HTTP/")) {
            response = {};
        } else if (line == "\r\n" || line == "\n") {
            if (curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &response.status) != CURLE_OK) {
                return 0;
            }
            if (response.status < 100 || response.status == 101 || response.status >= 200) {
                // Deliberately abort after the final header block, before accepting any body bytes.
                complete = true;
                return 0;
            }
        } else if (const auto colon = line.find(':'); colon != line.npos) {
            if (line.front() == ' ' || line.front() == '\t') { return 0; }
            auto name = lowercase(line.substr(0, colon));
            if (name == "cache-control" || name == "content-type" || name == "x-content-type-options") {
                response.headers.emplace(std::move(name), trim(line.substr(colon + 1)));
            }
        } else {
            return 0;
        }
        return line.size();
    }
};

std::size_t receive_header(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    try {
        return static_cast<HeaderReader*>(context)->read({data, size * count});
    } catch (const std::exception&) {
        return 0;
    }
}

std::size_t reject_body(char*, std::size_t, std::size_t, void*) noexcept {
    return 0;
}

Response https_get(const Request& request, const std::filesystem::path& ca) {
    const auto host = std::string(request.host) + ':' + std::to_string(request.port);
    const auto url = "https://" + host + std::string(request.path);
    const auto resolve = curl_list(host + ":127.0.0.1");
    const auto accept = curl_list("Accept: " + std::string(request.accept));
    CurlHandle connection(curl_easy_init(), curl_easy_cleanup);
    if (!connection) {
        throw CheckError("Cannot initialize HTTPS connection");
    }

    auto* handle = connection.get();
    HeaderReader reader{handle, {}, 0, false};
    set_option(handle, CURLOPT_URL, url.c_str());
    set_option(handle, CURLOPT_RESOLVE, resolve.get());
    set_option(handle, CURLOPT_PROXY, "");
    set_option(handle, CURLOPT_NETRC, static_cast<long>(CURL_NETRC_IGNORED));
    set_option(handle, CURLOPT_FOLLOWLOCATION, 0L);
    set_option(handle, CURLOPT_HTTPGET, 1L);
    set_option(handle, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    set_option(handle, CURLOPT_HTTPHEADER, accept.get());
    set_option(handle, CURLOPT_TIMEOUT, request.timeout_seconds);
    set_option(handle, CURLOPT_NOSIGNAL, 1L);
    set_option(handle, CURLOPT_CAINFO, ca.c_str());
    set_option(handle, CURLOPT_CAPATH, static_cast<const char*>(nullptr));
    set_option(handle, CURLOPT_SSL_VERIFYPEER, 1L);
    set_option(handle, CURLOPT_SSL_VERIFYHOST, 2L);
    set_option(handle, CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
    set_option(handle, CURLOPT_HEADERFUNCTION, receive_header);
    set_option(handle, CURLOPT_HEADERDATA, &reader);
    set_option(handle, CURLOPT_WRITEFUNCTION, reject_body);

    const auto result = curl_easy_perform(handle);
    if (result != CURLE_WRITE_ERROR || !reader.complete) {
        throw CheckError("HTTPS verification failed");
    }
    return std::move(reader.response);
}

class CurlRuntime {
public:
    CurlRuntime() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw CheckError("Cannot initialize HTTPS");
        }
    }
    ~CurlRuntime() { curl_global_cleanup(); }
    CurlRuntime(const CurlRuntime&) = delete;
    CurlRuntime& operator=(const CurlRuntime&) = delete;
};
} // namespace

std::size_t check_endpoints(const Connector& connect) {
    for (const auto& route : routes) {
        const auto response = connect({"localhost", 8443, 4, "GET", route.path, "text/html, application/json"});
        if (response.status != route.status && (route.alternative == 0 || response.status != route.alternative)) {
            throw CheckError(std::string(route.path) + ": unexpected HTTP status");
        }
        if (!forbids_caching(header(response, "cache-control", true))) {
            throw CheckError(std::string(route.path) + ": missing no-store cache policy");
        }
        if (header(response, "x-content-type-options") != "nosniff") {
            throw CheckError(std::string(route.path) + ": missing nosniff header");
        }
        if (!route.media_type.empty()) {
            const auto type = header(response, "content-type");
            if (!operations::utf8_media_type(type, route.media_type)) {
                throw CheckError(std::string(route.path) + ": unexpected Content-Type");
            }
        }
    }
    return routes.size();
}

std::size_t check_https(const std::filesystem::path& ca) {
    const CurlRuntime runtime;
    return check_endpoints([&](const Request& request) { return https_get(request, ca); });
}

} // namespace dc24h::remote_pilot
