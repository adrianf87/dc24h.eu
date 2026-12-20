#include "dc24h/adc/inf.hpp"
#include "dc24h/adc/tiger_identity.hpp"

#include <gcrypt.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
using namespace dc24h::adc;

enum class Fault { none, initialization, algorithm, context, finalize, read };
Fault fault = Fault::none;
struct ProviderCalls {
    unsigned algorithms{}, opens{}, finalizes{}, reads{}, closes{};
    bool operator==(const ProviderCalls&) const = default;
};
ProviderCalls calls;
constexpr TigerDigest pid_bytes{};
constexpr std::string_view pid = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
constexpr std::string_view cid = "ZXO4VT7KPNYLJBLFLOR5YP3A33SPNOHYMEDJ4MY";

void require(bool value, const char* reason) { if (!value) { throw std::runtime_error(reason); } }
Message parse(std::string_view text) {
    auto result = parse_line(text);
    require(std::holds_alternative<Message>(result), "Failure fixture syntax");
    return std::get<Message>(std::move(result));
}
void expect_failed_hash(ProviderCalls expected) {
    calls = {};
    TigerDigest destination;
    destination.fill(0xa5);
    require(!tiger192_into(pid_bytes, destination) && destination == TigerDigest{}, "Failed hash retained output");
    require(calls == expected, "Provider calls or context cleanup after failure differed from expected");
}
void expect_unavailable_identity() {
    require(verify_tiger_identity(cid, pid) ==
            std::variant<VerifiedIdentity, IdentityError>{IdentityError::crypto_unavailable}, "Failure accepted identity");
}
} // namespace

// Executable-local GNU linker wrappers. Production targets and global crypto
// configuration are untouched; no injectable verifier is exposed to consumers.
extern "C" {
const char* __real_gcry_check_version(const char*);
gcry_error_t __real_gcry_md_algo_info(int, int, void*, std::size_t*);
gcry_error_t __real_gcry_md_open(gcry_md_hd_t*, int, unsigned int);
gcry_error_t __real_gcry_md_ctl(gcry_md_hd_t, int, void*, std::size_t);
unsigned char* __real_gcry_md_read(gcry_md_hd_t, int);
void __real_gcry_md_close(gcry_md_hd_t);
const char* __wrap_gcry_check_version(const char* version) {
    if (fault == Fault::initialization) { return nullptr; }
    return __real_gcry_check_version(version);
}
gcry_error_t __wrap_gcry_md_algo_info(int algorithm, int what, void* buffer, std::size_t* count) {
    ++calls.algorithms;
    if (fault == Fault::algorithm && algorithm == GCRY_MD_TIGER1 && what == GCRYCTL_TEST_ALGO) { return 1; }
    return __real_gcry_md_algo_info(algorithm, what, buffer, count);
}
gcry_error_t __wrap_gcry_md_open(gcry_md_hd_t* context, int algorithm, unsigned int flags) {
    ++calls.opens;
    if (fault == Fault::context) { *context = nullptr; return 1; }
    return __real_gcry_md_open(context, algorithm, flags);
}
gcry_error_t __wrap_gcry_md_ctl(gcry_md_hd_t context, int command, void* buffer, std::size_t size) {
    if (command == GCRYCTL_FINALIZE) {
        ++calls.finalizes;
        if (fault == Fault::finalize) { return 1; }
    }
    return __real_gcry_md_ctl(context, command, buffer, size);
}
unsigned char* __wrap_gcry_md_read(gcry_md_hd_t context, int algorithm) {
    ++calls.reads;
    if (fault == Fault::read) { return nullptr; }
    return __real_gcry_md_read(context, algorithm);
}
void __wrap_gcry_md_close(gcry_md_hd_t context) {
    ++calls.closes;
    __real_gcry_md_close(context);
}
}

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--initialization") {
            // Version initialization is cached, so inject this fault before the first call in a separate process.
            fault = Fault::initialization;
            expect_failed_hash({});
            expect_unavailable_identity();
            require(calls == ProviderCalls{}, "Initialization failure reached the hash provider");
            std::cout << "PASS: provider initialization failure and cleared output\n";
            return 0;
        }
        require(argc == 1, "Unexpected provider failure test arguments");
        require(std::holds_alternative<VerifiedIdentity>(verify_tiger_identity(cid, pid)), "Baseline Tiger pair rejected");
        auto line = std::string("BINF AAAB NIalice ID");
        line.append(cid).append(" PD").append(pid);
        const auto frame = parse(line);
        InfValidator validator("127.0.0.1");
        const std::pair<Fault, ProviderCalls> scenarios[]{
            {Fault::algorithm, {.algorithms = 1}},
            {Fault::context, {.algorithms = 1, .opens = 1}},
            {Fault::finalize, {.algorithms = 1, .opens = 1, .finalizes = 1, .closes = 1}},
            {Fault::read, {.algorithms = 1, .opens = 1, .finalizes = 1, .reads = 1, .closes = 1}},
        };
        for (const auto& [injected, expected] : scenarios) {
            fault = injected;
            expect_failed_hash(expected);
            expect_unavailable_identity();
            require(validator.validate(frame, *Sid::parse("AAAB"), SessionHash::tiger192) ==
                    std::variant<ClientInfo, InfError>{InfError::crypto_unavailable}, "INF hid provider failure");
            auto pool = std::make_shared<SidPool>(1);
            ClientSession session(pool, "127.0.0.1");
            require(!session.observe(Direction::from_client, parse("HSUP ADBASE ADTIGR")), "Failure fixture SUP");
            require(!session.observe(Direction::to_client, *session.support().initial_reply()), "Failure fixture ISUP");
            require(!session.prepare_sid() && !session.observe(Direction::to_client, *session.sid_reply()), "Failure fixture SID");
            require(session.observe(Direction::from_client, frame) == ClientSessionError{InfError::crypto_unavailable} &&
                    !session.info() && session.state() == ConnectionState::identify && pool->size() == 1,
                    "Provider failure committed session state");
            const auto previous_calls = calls;
            require(verify_tiger_identity(cid, "bad") ==
                    std::variant<VerifiedIdentity, IdentityError>{IdentityError::invalid_pid} && calls == previous_calls,
                    "Malformed PID reached the hash provider");
            fault = Fault::none;
            require(!session.observe(Direction::from_client, frame) && session.info() && session.info()->identity(),
                    "Recovery after failure");
            session.disconnect();
            require(pool->size() == 0, "Failed/recovered session leaked reservation");
        }
        std::cout << "PASS: algorithm/context/finalize/read failures, cleared buffers and transactional identity recovery\n";
    } catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << '\n'; return 1; }
}
