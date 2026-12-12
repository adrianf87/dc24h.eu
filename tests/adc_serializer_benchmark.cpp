#include "dc24h/adc/serializer.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <new>
#include <string_view>

namespace {
std::size_t allocations = 0;
}

void* operator new(std::size_t bytes) {
    if (void* memory = std::malloc(bytes == 0 ? 1 : bytes)) {
        ++allocations;
        return memory;
    }
    throw std::bad_alloc();
}

void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

int main() {
    using namespace dc24h::adc;
    constexpr std::string_view frames[]{
        "BMSG ABC2 The\\squick\\sbrown\\sfox\\sjumps\\sover\\sthe\\slazy\\sdog",
        "BMSG ABC2 Zażółć\\sgęślą\\sjaźń\\nSecond\\sline",
        "FSCH ABC2 +TCP4-UDP4 ANproject-documentation NOsample TOa-session-token",
        "DCTM ABC2 XYZ7 ADCS/1.0 43123 connection-token",
    };
    constexpr std::size_t runs = 200'000;
    for (const auto frame : frames) {
        const auto result = parse_line(frame);
        const auto* message = std::get_if<Message>(&result);
        if (!message) { return 1; }
        std::size_t bytes = 0;
        const auto start = std::chrono::steady_clock::now();
        const auto initial_allocations = allocations;
        for (std::size_t i = 0; i < runs; ++i) {
            const auto serialized = serialize(*message);
            const auto* line = std::get_if<std::string>(&serialized);
            if (!line) { return 1; }
            bytes += line->size();
        }
        const auto sample_allocations = allocations - initial_allocations;
        const auto ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - start);
        std::cout << frame.substr(0, 4) << " (" << frame.size() << " input bytes), "
                  << ns.count() / runs << " ns/call, " << static_cast<double>(sample_allocations) / runs
                  << " C++ allocations/call, " << bytes << " bytes serialized\n";
    }
}
