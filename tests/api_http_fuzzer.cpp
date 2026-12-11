#include "dc24h/api/http.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>
#include <tuple>

namespace {
auto fields(const dc24h::api::Request& request) {
    return std::tie(request.method, request.target, request.authorization, request.admin_grant,
        request.admin_session, request.admin_csrf, request.body);
}
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace dc24h::api;
    if (size == 0 || size > max_request_bytes + 1) { return 0; }
    const std::string_view bytes(reinterpret_cast<const char*>(data), size);
    const auto whole = parse_request(bytes, true);

    RequestParser parser;
    Request fragmented;
    ParseState state{ParseState::incomplete};
    for (std::size_t read = 0; read < size;) {
        read += std::min<std::size_t>((data[read] & 31U) + 1U, size - read);
        state = parser.parse(bytes.substr(0, read), fragmented, {true});
        if (state == ParseState::invalid || state == ParseState::too_large) { break; }
    }

    if ((state == ParseState::complete) != (whole.state == ParseState::complete) ||
        (state == ParseState::complete && fields(whole.request) != fields(fragmented))) {
        std::abort();
    }
    return 0;
}
