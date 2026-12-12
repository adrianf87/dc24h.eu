// Separate bounded coverage target for fine-grained interleaving and stream
// completion. No network, credentials, persistent state or imported corpus.
#include "dc24h/adc/parser.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>
#include <utility>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > dc24h::adc::max_frame_bytes * 2) { return 0; }
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    std::vector<dc24h::adc::ParseResult> expected, actual;
    dc24h::adc::StreamDecoder whole;
    whole.feed(input, [&](dc24h::adc::ParseResult result) { expected.push_back(std::move(result)); });
    dc24h::adc::StreamDecoder decoder;
    const auto sink = [&](dc24h::adc::ParseResult result) { actual.push_back(std::move(result)); };
    const std::size_t step = size ? (data[0] % 31) + 1 : 1;
    for (std::size_t at = 0; at < size;) {
        const std::size_t count = (size - at < step) ? (size - at) : step;
        decoder.feed(input.substr(at, count), sink);
        at += count;
    }
    if (whole.finish() != decoder.finish() || expected != actual) { std::abort(); }
    (void)dc24h::adc::parse_line(input);
    return 0;
}
