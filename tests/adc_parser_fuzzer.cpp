// Isolated libFuzzer entry point: no network, filesystem or identity material.
// Clang instrumented project libraries must be built with coverage enabled.
#include "dc24h/adc/parser.hpp"
#include "dc24h/adc/serializer.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > dc24h::adc::max_frame_bytes * 2) { return 0; }
    const auto bytes = std::string_view(reinterpret_cast<const char*>(data), size);
    // Exercise both bounded single-frame parsing and partial-stream handling.
    auto parsed = dc24h::adc::parse_line(bytes);
    if (const auto* message = std::get_if<dc24h::adc::Message>(&parsed)) {
        const auto serialized = dc24h::adc::serialize(*message);
        const auto* line = std::get_if<std::string>(&serialized);
        if (!line || line->empty() || line->back() != '\n' ||
            dc24h::adc::parse_line(std::string_view(*line).substr(0, line->size() - 1)) != parsed) {
            std::abort();
        }
    }
    dc24h::adc::StreamDecoder decoder;
    const std::size_t split = size / 2;
    auto sink = [](dc24h::adc::ParseResult) {};
    decoder.feed(bytes.substr(0, split), sink);
    decoder.feed(bytes.substr(split), sink);
    (void)decoder.finish();
    return 0;
}
