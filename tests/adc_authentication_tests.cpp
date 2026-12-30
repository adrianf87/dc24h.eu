#include "dc24h/adc/authentication.hpp"
#include "dc24h/adc/login.hpp"
#include <gcrypt.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <new>
#include <source_location>

namespace {
bool random_failure = false, hash_failure = false, deterministic = true, scrubbed = true;
int fail_after = -1; unsigned comparisons = 0;
std::size_t cleansed_bytes = 0;
}
[[gnu::noinline]] void* operator new(std::size_t size) {
    if (fail_after == 0) { fail_after = -1; throw std::bad_alloc(); }
    if (fail_after > 0) { --fail_after; }
    if (auto* p = std::malloc(size ? size : 1)) { return p; } throw std::bad_alloc();
}
[[gnu::noinline]] void* operator new[](std::size_t n) { return ::operator new(n); }
[[gnu::noinline]] void operator delete(void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete[](void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void* p,std::size_t) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete[](void* p,std::size_t) noexcept { std::free(p); }
extern "C" int __real_RAND_bytes(unsigned char*,int);
extern "C" int __wrap_RAND_bytes(unsigned char* data,int size) {
    if (random_failure) { return 0; }
    if (!deterministic) { return __real_RAND_bytes(data,size); }
    for (int i = 0; i < size; ++i) { data[i] = static_cast<unsigned char>(i); } return 1;
}
extern "C" gcry_error_t __real_gcry_md_open(gcry_md_hd_t*,int,unsigned int);
extern "C" gcry_error_t __wrap_gcry_md_open(gcry_md_hd_t* ctx,int algorithm,unsigned int flags) {
    if (hash_failure) { *ctx = nullptr; return 1; } return __real_gcry_md_open(ctx,algorithm,flags);
}
extern "C" int __real_CRYPTO_memcmp(const void*,const void*,std::size_t);
extern "C" int __wrap_CRYPTO_memcmp(const void* a,const void* b,std::size_t size) {
    ++comparisons; return __real_CRYPTO_memcmp(a,b,size);
}
extern "C" void __real_OPENSSL_cleanse(void*,std::size_t);
extern "C" void __wrap_OPENSSL_cleanse(void* p,std::size_t size) {
    __real_OPENSSL_cleanse(p,size);
    if (size == 0) { return; }
    cleansed_bytes += size;
    const auto* bytes = static_cast<const unsigned char*>(p);
    scrubbed = scrubbed && std::all_of(bytes,bytes+size,[](auto b) { return b == 0; });
}
namespace {
using namespace dc24h::adc;
constexpr std::string_view password = "ADC wire password 42!";
constexpr std::string_view response = "5P4QWFGBOLYMZ6DFRPDKS3FV7Y27NF7XSSZ4QNQ";
void require(bool value,std::source_location where = std::source_location::current()) {
    if (!value) { throw std::runtime_error("ADC authentication assertion at line "+std::to_string(where.line())); }
}
Message parse(std::string_view text) {
    auto parsed = parse_line(text); require(std::holds_alternative<Message>(parsed)); return std::get<Message>(std::move(parsed));
}
void codec() {
    const auto good = parse("HPAS "+std::string(response));
    PasswordChallenge challenge;
    const auto issued = challenge.issue(password,SessionHash::tiger192);
    require(std::holds_alternative<Message>(issued));
    require(std::get<Message>(issued).parameters[0] == "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFY");
    require(challenge.sent() && !challenge.sent());
    const auto before = comparisons; require(!challenge.verify(good)); require(comparisons == before+1);
    require(challenge.verify(good) == AuthenticationError::sequence);
    require(std::get<AuthenticationError>(challenge.issue(password,SessionHash::tiger192)) == AuthenticationError::sequence);
    for (const auto& wire : {std::string("HPAS AAA"),"HPAS "+std::string(39,'a'),
                            "HPAS "+std::string(38,'A')+'B',"HPAS "+std::string(response)+" XXextra"}) {
        PasswordChallenge candidate; require(std::holds_alternative<Message>(candidate.issue(password,SessionHash::tiger192)));
        require(candidate.sent()); require(candidate.verify(parse(wire)) == AuthenticationError::invalid_response);
        require(candidate.verify(good) == AuthenticationError::sequence);
    }
    { PasswordChallenge candidate; (void)candidate.issue(password,SessionHash::tiger192);
      require(candidate.verify(good) == AuthenticationError::sequence); require(!candidate.sent()); }
    { PasswordChallenge candidate; (void)candidate.issue(password,SessionHash::tiger192); require(candidate.sent());
      require(candidate.verify(parse("HPAS "+std::string(39,'A'))) == AuthenticationError::mismatch); }
    for (const auto& invalid : {std::string{},std::string(1025,'x'),std::string("bad\npassword"),std::string("bad\xffpassword")}) {
        PasswordChallenge candidate; require(std::get<AuthenticationError>(candidate.issue(invalid,SessionHash::tiger192)) == AuthenticationError::invalid_password);
    }
    for (int error = 0; error < 2; ++error) {
        random_failure = error == 0; hash_failure = error == 1;
        PasswordChallenge candidate; require(std::get<AuthenticationError>(candidate.issue(password,SessionHash::tiger192)) == AuthenticationError::crypto);
        require(!candidate.sent()); random_failure = hash_failure = false;
    }
    bool success = false;
    for (int index = 0; index < 32 && !success; ++index) {
        PasswordChallenge candidate; fail_after = index;
        try { auto value = candidate.issue(password,SessionHash::tiger192); fail_after = -1; require(std::holds_alternative<Message>(value)); success = true; }
        catch (const std::bad_alloc&) { fail_after = -1; require(!candidate.pending()); }
    }
    require(success);
    deterministic = false;
    PasswordChallenge a,b; const auto first = std::get<Message>(a.issue(password,SessionHash::tiger192));
    const auto second = std::get<Message>(b.issue(password,SessionHash::tiger192));
    require(first.parameters[0] != second.parameters[0]); deterministic = true; require(scrubbed);
}

void unfinished_input_is_cleansed() {
    constexpr std::string_view partial = "HPAS fixture-proof";
    const std::string full_frame(max_frame_bytes, 'x');
    const auto before = cleansed_bytes;
    StreamDecoder decoder;

    require(!decoder.feed_part(partial, false) && decoder.buffered_bytes() == partial.size());
    require(decoder.finish() == ParseError::truncated_frame);
    require(cleansed_bytes == before + partial.size() && decoder.buffered_bytes() == 0);

    require(!decoder.feed_part(partial, false));
    const auto rejected = decoder.feed_part(full_frame, true);
    require(rejected == ParseResult{ParseError::frame_too_long});
    require(cleansed_bytes == before + 2 * partial.size() && decoder.buffered_bytes() == 0);

    require(!decoder.feed_part(partial, false));
    bool allocation_failed = false;
    try {
        fail_after = 0;
        (void)decoder.feed_part(std::string_view(full_frame).substr(0, 512), true);
    } catch (const std::bad_alloc&) {
        allocation_failed = true;
    }
    fail_after = -1;
    require(allocation_failed && !decoder.in_progress());
    require(cleansed_bytes == before + 3 * partial.size());

    {
        StreamDecoder unfinished;
        require(!unfinished.feed_part(partial, false));
    }
    require(cleansed_bytes == before + 4 * partial.size() && scrubbed);
}

struct Source final : AuthenticationSource {
    std::string cid;
    bool bind_cid{true};
    dc24h::accounts::Role role{dc24h::accounts::Role::registered};
    Source() { TigerDigest pid{}; for (std::size_t i = 0; i < pid.size(); ++i) { pid[i] = static_cast<unsigned char>(i+7); } cid = tiger_base32(*tiger192(pid)); }
    AuthenticationPreparation prepare(std::string_view nick,std::string_view supplied,dc24h::users::Transport transport,PasswordChallenge& challenge) const override {
        const bool reserved_cid = bind_cid && supplied == cid;
        if (nick != "RegisteredADC" && !reserved_cid) { return GuestAuthentication{}; }
        if (nick != "RegisteredADC" || (bind_cid && !reserved_cid) || transport != dc24h::users::Transport::adcs) {
            return DeniedAuthentication{};
        }
        return PasswordAuthentication{42,std::get<Message>(challenge.issue(password,SessionHash::tiger192)),role};
    }
    bool allows_identity(std::string_view nick,std::string_view supplied,std::optional<std::uint64_t> account) const noexcept override {
        const bool registered = nick == "RegisteredADC";
        const bool reserved_cid = bind_cid && supplied == cid;
        return account ? *account == 42 && registered && (!bind_cid || reserved_cid) : !registered && !reserved_cid;
    }
    std::optional<dc24h::accounts::Role> revalidate(const AuthenticationSource& previous, std::string_view nick,
        dc24h::users::Transport transport, std::uint64_t account) const noexcept override {
        if (dynamic_cast<const Source*>(&previous) && nick == "RegisteredADC" &&
            transport == dc24h::users::Transport::adcs && account == 42) { return role; }
        return {};
    }
};
std::string drain(LoginHub& hub,std::uint64_t id) {
    std::string output;
    for (auto wire = hub.output_for_write(id); !wire.empty(); wire = hub.output_for_write(id)) {
        output += wire;
        (void)hub.consume(id,wire.size());
    }
    return output;
}
std::string identify(LoginHub& hub,std::uint64_t id,dc24h::users::Transport transport, unsigned seed = 7) {
    hub.connect(id,"127.0.0.1",transport);
    if (transport == dc24h::users::Transport::adcs) { hub.transport_ready(id); }
    hub.receive(id,parse("HSUP ADBASE ADTIGR")); const auto output = drain(hub,id);
    const auto start = output.find("ISID "); require(start != std::string::npos);
    const auto sid = output.substr(start+5,4);
    TigerDigest pid{}; for (std::size_t i = 0; i < pid.size(); ++i) { pid[i] = static_cast<unsigned char>(i+seed); }
    hub.receive(id,parse("BINF "+sid+" NIRegisteredADC ID"+tiger_base32(*tiger192(pid))+" PD"+tiger_base32(pid)+" I40.0.0.0"));
    return sid;
}
void login() {
    LoginLimits limits; limits.authentication = std::make_shared<Source>();
    { LoginHub hub(limits); const auto sid = identify(hub,1,dc24h::users::Transport::adcs);
      require(hub.state(1) == ConnectionState::verify && hub.users() == 0 && !hub.authenticated_account(1));
      const auto wire = hub.output_for_write(1); require(wire.starts_with("IGPA "));
      (void)hub.consume(1,wire.size()-1); hub.receive(1,parse("HPAS "+std::string(response)));
      require(hub.closing(1) && hub.users() == 0); require(drain(hub,1).find("IQUI "+sid) != std::string::npos); }
    { LoginHub hub(limits); const auto sid = identify(hub,1,dc24h::users::Transport::adcs);
      require(drain(hub,1).starts_with("IGPA "));
      hub.receive(1,parse("HPAS "+std::string(response)));
      require(hub.state(1) == ConnectionState::synchronizing && !hub.ready(1) &&
              !hub.authenticated_account(1) && !hub.snapshot(1)->authentication);
      const auto hub_info = hub.output_for_write(1);
      require(hub_info.starts_with("IINF ")); (void)hub.consume(1,hub_info.size());
      const auto own = hub.output_for_write(1);
      require(own.starts_with("BINF "+sid));
      require(!hub.consume(1,own.size()-1) && hub.state(1) == ConnectionState::synchronizing && !hub.authenticated_account(1));
      require(hub.consume(1,1) && hub.state(1) == ConnectionState::normal && hub.authenticated_account(1) == 42); (void)drain(hub,1);
      const auto auth = hub.authenticated_session(1);
      require(auth && auth->session_id.value() == 1 && auth->account_id.value() == 42 &&
              auth->transport == dc24h::users::Transport::adcs);
      require(hub.snapshot(1)->authentication == auth && hub.session_model(1).timeline().ready == auth->established_at);
      hub.receive(1,parse("BINF "+sid+" NIRenamed")); require(hub.closing(1));
      require(!hub.authenticated_session(1) && !hub.snapshot(1)->authentication); }
    { LoginHub hub(limits); const auto sid = identify(hub,1,dc24h::users::Transport::adcs); (void)drain(hub,1);
      hub.receive(1,parse("HPAS "+std::string(response)));
      hub.receive(1,parse("BSCH "+sid+" ANEarlySearch"));
      require(hub.closing(1) && drain(hub,1).find("ISTA 244 ") != std::string::npos &&
              !hub.ready(1) && !hub.authenticated_account(1)); }
    { LoginHub hub(limits); (void)identify(hub,1,dc24h::users::Transport::adcs); (void)drain(hub,1);
      hub.receive(1,parse("HPAS "+std::string(39,'A'))); require(hub.closing(1) && hub.users() == 0);
      const auto terminal = drain(hub,1); require(terminal.find("ISTA 223 ") != std::string::npos);
      require(terminal.find(password) == std::string::npos && terminal.find(response) == std::string::npos); }
    { LoginHub hub(limits); (void)identify(hub,1,dc24h::users::Transport::adc);
      require(hub.closing(1) && drain(hub,1).starts_with("ISTA 223 ")); }
    require(scrubbed);
}
void duplicate_pending_login(unsigned duplicate_seed, std::string_view expected_status) {
    using dc24h::users::Transport;
    LoginLimits limits;
    const auto source = std::make_shared<Source>();
    source->bind_cid = false;
    limits.authentication = source;
    LoginHub hub(limits);
    const auto owner = identify(hub,1,Transport::adcs);
    const auto duplicate = identify(hub,2,Transport::adcs,duplicate_seed);
    require(drain(hub,1).starts_with("IGPA ") && drain(hub,2).starts_with("IGPA "));

    const auto pas = parse("HPAS "+std::string(response));
    hub.receive(1,pas);
    (void)drain(hub,1);
    require(hub.ready(1));
    hub.close(1,CloseReason::shutdown);
    hub.receive(2,pas);
    const auto terminal = drain(hub,2);
    require(terminal.starts_with(expected_status) && terminal.find("\nIQUI "+duplicate+" ") != std::string::npos);
    require(hub.must_close(2) && !hub.session_model(2).identity() && !hub.sessions().by_sid(duplicate));
    hub.disconnect(2);
    require(hub.users() == 1 && hub.sessions().by_nickname("RegisteredADC") == &hub.session_model(1) &&
            hub.sessions().by_cid(source->cid) == &hub.session_model(1) && hub.sessions().by_sid(owner) == &hub.session_model(1));

    hub.disconnect(1);
    require(hub.users() == 0 && !hub.sessions().by_cid(source->cid) &&
            !hub.sessions().by_nickname("RegisteredADC") && !hub.sessions().by_sid(owner));
    (void)identify(hub,3,Transport::adcs);
    require(drain(hub,3).starts_with("IGPA "));
    hub.receive(3,pas);
    (void)drain(hub,3);
    require(hub.ready(3) && hub.sessions().by_cid(source->cid) == &hub.session_model(3));
}
void auth_sessions() {
    LoginLimits limits; limits.authentication = std::make_shared<Source>();
    LoginHub hub(limits);
    require(!hub.authenticated_session(0) && !hub.authenticated_session(99));
    require(!hub.revoke_auth_session(0) && !hub.revoke_auth_session(99));
    const auto sid = identify(hub,1,dc24h::users::Transport::adcs);
    require(!hub.revoke_auth_session(1)); // Pending GPA is never a ready auth session.
    (void)drain(hub,1);
    hub.receive(1,parse("HPAS "+std::string(response)));
    require(!hub.authenticated_session(1));
    (void)drain(hub,1);
    const auto saved = hub.authenticated_session(1); require(saved.has_value());
    const auto account = *dc24h::accounts::AccountId::from_value(42);
    require(hub.sessions().authenticated_page(account).size() == 1);
    require(!hub.revoke_auth_session(1,dc24h::users::TimePoint{})); // Backwards time is rejected atomically.
    require(hub.authenticated_session(1) == saved);
    fail_after = 0;
    const bool revoked = hub.revoke_auth_session(1);
    fail_after = -1;
    require(revoked && hub.must_close(1) && !hub.ready(1) && !hub.authenticated_account(1));
    require(hub.session_model(1).terminal_cause() == dc24h::users::CloseCause::authentication_revoked);
    require(!hub.revoke_auth_session(1) && hub.sessions().authenticated_page(account).empty());
    hub.receive(1,parse("BMSG "+sid+" AfterRevocation")); require(hub.output(1).empty());
    hub.disconnect(1,false);
    require(!hub.authenticated_session(1) && !hub.sessions().find(saved->session_id));
    (void)identify(hub,2,dc24h::users::Transport::adcs);
    require(!hub.authenticated_session(2)); (void)drain(hub,2);
    hub.receive(2,parse("HPAS "+std::string(response))); (void)drain(hub,2);
    require(hub.authenticated_session(2)->session_id.value() == 2 && saved->session_id.value() == 1);
    require(!hub.revoke_auth_session(1) && hub.authenticated_account(2) == 42);
    hub.close(2,CloseReason::idle_timeout);
    require(!hub.authenticated_session(2) && !hub.snapshot(2)->authentication);
    hub.disconnect(2,false);
    // Client-supplied role claims cannot create an authenticated session.
    hub.connect(3,"127.0.0.1"); hub.receive(3,parse("HSUP ADBASE ADTIGR"));
    const auto output = drain(hub,3); const auto guest_sid = output.substr(output.find("ISID ")+5,4);
    TigerDigest pid{}; pid[0] = 100;
    hub.receive(3,parse("BINF "+guest_sid+" NIGuest ID"+tiger_base32(*tiger192(pid))+" PD"+tiger_base32(pid)+" I40.0.0.0 CT4"));
    (void)drain(hub,3);
    require(hub.closing(3) && !hub.authenticated_session(3) && !hub.revoke_auth_session(3));
    hub.disconnect(3,false);
    hub.connect(4,"127.0.0.1"); hub.receive(4,parse("HSUP ADBASE ADTIGR"));
    const auto guest_output = drain(hub,4);
    const auto next_sid = guest_output.substr(guest_output.find("ISID ")+5,4);
    hub.receive(4,parse("BINF "+next_sid+" NIGuest ID"+tiger_base32(*tiger192(pid))+" PD"+tiger_base32(pid)+" I40.0.0.0"));
    (void)drain(hub,4);
    require(hub.ready(4) && !hub.authenticated_session(4) && !hub.revoke_auth_session(4));
    hub.disconnect(4,false);
}

void role_change_during_welcome() {
    using dc24h::accounts::Role;
    using dc24h::users::Transport;
    const auto initial = std::make_shared<const Source>();
    auto updated = std::make_shared<Source>();
    updated->role = Role::vip;
    LoginLimits limits;
    limits.authentication = initial;
    limits.users.max_users_by_rank[1] = 1;
    limits.users.max_users_by_rank[2] = 1;
    LoginHub hub(limits);
    const auto sid = identify(hub, 1, Transport::adcs);
    require(drain(hub, 1).starts_with("IGPA "));
    hub.receive(1, parse("HPAS " + std::string(response)));
    const auto info = hub.output_for_write(1);
    require(info.starts_with("IINF "));
    (void)hub.consume(1, info.size());
    const auto own = hub.output_for_write(1);
    require(own.starts_with("BINF " + sid) && !hub.consume(1, own.size() - 1));
    require(hub.sessions().role_full(Role::registered) && !hub.authenticated_session(1));

    hub.replace_authentication(std::move(updated));
    require(hub.must_close(1) && hub.output_for_write(1).empty() && !hub.authenticated_session(1));
    require(hub.session_model(1).terminal_cause() == dc24h::users::CloseCause::authentication_revoked &&
        hub.sessions().role_full(Role::registered) && !hub.sessions().role_full(Role::vip));
    hub.disconnect(1, false);
    require(!hub.sessions().role_full(Role::registered));

    (void)identify(hub, 2, Transport::adcs);
    require(drain(hub, 2).starts_with("IGPA "));
    hub.receive(2, parse("HPAS " + std::string(response)));
    (void)drain(hub, 2);
    require(hub.authenticated_session(2)->role == Role::vip && hub.sessions().role_full(Role::vip));
}
}
int main(int argc, char** argv) {
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--fixture-response") {
            dc24h::adc::TigerDigest nonce{};
            if (!dc24h::adc::decode_tiger_base32(argv[2], nonce)) { return 2; }
            std::array<std::uint8_t, 1049> input{};
            struct Erase { decltype(input)& bytes; ~Erase() { OPENSSL_cleanse(bytes.data(), bytes.size()); } } erase{input};
            auto* supplied_password = reinterpret_cast<char*>(input.data());
            if (!std::cin.getline(supplied_password, 1025) || !*supplied_password) { return 2; }
            const auto length = std::strlen(supplied_password);
            std::copy(nonce.begin(), nonce.end(), input.begin() + static_cast<std::ptrdiff_t>(length));
            const auto digest = dc24h::adc::tiger192(std::span(input).first(length + nonce.size()));
            if (!digest) { return 1; }
            std::cout << dc24h::adc::tiger_base32(*digest) << '\n';
            return 0;
        }
        if (argc != 1) { return 2; }
        codec();
        unfinished_input_is_cleansed();
        login();
        duplicate_pending_login(7,"ISTA 224 ");
        duplicate_pending_login(8,"ISTA 222 ");
        auth_sessions();
        role_change_during_welcome();
        std::cout << "ADC challenge and login checks passed\n";
    }
    catch (const std::exception& error) { fail_after = -1; std::cerr << error.what() << '\n'; return 1; }
}
