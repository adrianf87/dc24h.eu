#include "dc24h/users/limits.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/adc/identity_hash.hpp"

#include <cstdlib>
#include <iostream>
#include <new>
#include <stdexcept>

namespace {
long allocation_budget=-1;
void* allocate(std::size_t size) {
    if (allocation_budget==0) { throw std::bad_alloc(); }
    if (allocation_budget>0) { --allocation_budget; }
    if (auto* memory=std::malloc(size==0?1:size)) { return memory; }
    throw std::bad_alloc();
}
}
void* operator new(std::size_t size) { return allocate(size); }
void* operator new[](std::size_t size) { return allocate(size); }
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete[](void* memory) noexcept { std::free(memory); }
void operator delete(void* memory,std::size_t) noexcept { std::free(memory); }
void operator delete[](void* memory,std::size_t) noexcept { std::free(memory); }

namespace {
using namespace dc24h;
void require(bool valid,const char* why) { if (!valid) { throw std::runtime_error(why); } }
template<class Operation> void invalid(Operation operation) {
    try { operation(); } catch (const std::invalid_argument&) { return; }
    throw std::runtime_error("Invalid limit accepted");
}
users::SessionId id(std::uint64_t value) { return *users::SessionId::from_value(value); }
users::User user(std::string_view suffix) {
    return *users::User::create(*users::Identity::create("S"+std::string(suffix),"C"+std::string(suffix),"N"+std::string(suffix)));
}
bool has_error(users::MutationResult result,users::RegistryError expected) {
    return result && std::get_if<users::RegistryError>(&*result) && std::get<users::RegistryError>(*result)==expected;
}
void add(users::SessionManager& sessions,std::uint64_t owner) {
    require(std::holds_alternative<const users::Session*>(sessions.add(id(owner),users::Transport::adcs,{})),"Session rejected below ceiling");
    require(!sessions.start_negotiation(id(owner),{}),"Negotiation failed");
}
void bounds() {
    require(users::Limits{}.bounded_by(1024)==users::Limits{1024,1024},"Default caps changed");
    require(users::Limits{4,8}.bounded_by(2)==users::Limits{2,2} &&
        users::Limits{4,1}.bounded_by(8)==users::Limits{4,1},"Effective cap precedence wrong");
    for (const auto& limit : {users::Limits{0,1},users::Limits{1,0},users::Limits{65536,1},users::Limits{1,65536}}) {
        invalid([&] { users::validate(limit); });
        invalid([&] { users::SessionManager sessions(limit); });
        invalid([&] { (void)limit.bounded_by(1); }); // Invalid raw value cannot hide behind a smaller cap.
        invalid([&] { adc::LoginLimits options;options.users=limit;adc::LoginHub hub(options); });
    }
    invalid([] { (void)users::Limits{}.bounded_by(0); });
    invalid([] { (void)users::Limits{}.bounded_by(65536); });
    users::SessionManager low(users::Limits{1,65535}),high(users::Limits{65535,65535});
    require(low.capacity()==1 && low.user_capacity()==1 && high.user_capacity()==65535,"Boundary capacity rejected");
    users::SessionManager legacy(7);require(legacy.capacity()==7 && legacy.user_capacity()==7,"Legacy constructor changed");
}
void lifetime_capacity() {
    users::SessionManager sessions(users::Limits{3,1});add(sessions,1);add(sessions,2);add(sessions,3);
    require(std::get<users::RegistryError>(sessions.add(id(4),users::Transport::adc,{}))==users::RegistryError::capacity_reached,
        "Session ceiling ignored for pending models");
    require(!sessions.identify(id(1),user("1"),{}),"First user rejected");
    const auto candidate_before=*sessions.snapshot(id(2));
    for (const auto phase : {users::Phase::identified,users::Phase::ready,users::Phase::closing,users::Phase::closed}) {
        if (phase==users::Phase::ready) { require(!sessions.mark_ready(id(1),{}),"Ready failed"); }
        if (phase==users::Phase::closing) { require(!sessions.begin_close(id(1),users::CloseCause::login_timeout,{}),"Close failed"); }
        if (phase==users::Phase::closed) { require(!sessions.finish_close(id(1),users::CloseCause::peer_closed,{}),"Finish failed"); }
        const auto usage = sessions.capacity_usage();
        require(usage.sessions == users::CapacityUsage::Slots{3, 3} &&
            usage.global == users::CapacityUsage::Slots{1, 1} && usage.by_rank.front() == usage.global,
            "Closing or pending users missing from capacity usage");
        auto candidate=user("2");allocation_budget=0;
        const auto rejected=sessions.identify(id(2),std::move(candidate),{});allocation_budget=-1;
        require(has_error(rejected,users::RegistryError::user_capacity_reached) && sessions.users_full() &&
            sessions.snapshot(id(2))==candidate_before && !sessions.by_sid("S2") && !sessions.by_cid("C2") && !sessions.by_nickname("N2"),
            "User cap allocated, released early or partially registered");
        require(std::get<users::RegistryError>(sessions.add(id(4),users::Transport::adc,{}))==users::RegistryError::capacity_reached,
            "Closing/closed session released before cleanup");
    }
    require(!sessions.remove(id(1)) && !sessions.users_full(),"Cleanup failed to return capacity");
    require(sessions.capacity_usage().sessions.available() == 1 && sessions.capacity_usage().global.available() == 1,
        "Cleanup failed to release reported reservations");
    add(sessions,4); // A capacity refusal did not consume this local ID.
    require(!sessions.identify(id(2),user("2"),{}) && sessions.identified_users()==1,"Freed user slot not reusable");
    require(!sessions.rename(id(2),"Renamed",{}) && sessions.users_full(),"Rename at capacity changed slot ownership");
    require(has_error(sessions.identify(id(3),user("2"),{}),users::RegistryError::duplicate_sid),"Collision precedence changed at capacity");
}
void rank_capacity() {
    const auto account = *accounts::AccountId::from_value(1);
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        const auto limited = accounts::role_catalog[rank];
        const auto unlimited = rank == 0 ? accounts::Role::registered : accounts::Role::guest;
        users::Limits limits{5,3};
        limits.max_users_by_rank[rank] = 1;
        users::SessionManager sessions(limits);
        for (std::uint64_t owner = 1; owner <= 5; ++owner) { add(sessions, owner); }

        require(!sessions.identify(id(1), user("1"), {}, limited), "First role admission failed");
        require(has_error(sessions.identify(id(2), user("2"), {}, limited), users::RegistryError::role_capacity_reached) &&
            !sessions.by_nickname("N2") && sessions.identified_users() == 1, "Role exceeded its pending welcome cap");
        require(!sessions.identify(id(3), user("3"), {}, unlimited) && !sessions.identify(id(4), user("4"), {}, unlimited),
            "Zero cap or a full different role prevented admission");
        require(has_error(sessions.identify(id(5), user("5"), {}, unlimited), users::RegistryError::user_capacity_reached),
            "An unlimited role exceeded the hub cap");
        const auto ready = limited == accounts::Role::guest ? sessions.mark_ready(id(1), {}) :
            sessions.mark_authenticated_ready(id(1), account, {}, limited);
        require(!ready && sessions.role_full(limited), "Readiness changed the occupied role slot");
        require(!sessions.finish_close(id(1), users::CloseCause::peer_closed, {}) && sessions.role_full(limited),
            "Closing released a role slot before cleanup");
        require(!sessions.remove(id(1)) && !sessions.role_full(limited) &&
            !sessions.identify(id(2), user("2"), {}, limited), "Cleanup did not return the role slot");
    }
}
void authenticated_slot_transfer() {
    users::Limits limits{2,2};
    limits.max_users_by_rank.front() = limits.max_users_by_rank.back() = 1;
    users::SessionManager sessions(limits);
    add(sessions, 1);
    add(sessions, 2);
    const auto owner = accounts::Role::owner;
    const auto account = *accounts::AccountId::from_value(1);
    require(!sessions.identify(id(1), user("1"), {}, owner) && !sessions.identify(id(2), user("2"), {}),
        "Guest and Owner slots should be independent");
    require(has_error(sessions.mark_authenticated_ready(id(2), account, {}, owner), users::RegistryError::role_capacity_reached) &&
        !sessions.authenticated(id(2)) && sessions.role_full(accounts::Role::guest), "Role change exceeded quota or lost the guest slot");
    require(!sessions.finish_close(id(1), users::CloseCause::peer_closed, {}) && !sessions.remove(id(1)) &&
        !sessions.mark_authenticated_ready(id(2), account, {}, owner) &&
        !sessions.role_full(accounts::Role::guest) && sessions.role_full(owner), "Role change did not transfer the slot");
    const auto usage = sessions.capacity_usage();
    require(usage.by_rank.front().reserved == 0 && usage.by_rank.back().reserved == 1 && usage.global.reserved == 1,
        "Role transfer did not update capacity usage");
}
void add_authenticated(users::SessionManager& sessions, std::uint64_t number, accounts::Role role) {
    add(sessions, number);
    const auto account = *accounts::AccountId::from_value(number);
    require(!sessions.identify(id(number), user(std::to_string(number)), {}, role) &&
        !sessions.mark_authenticated_ready(id(number), account, {}, role), "Cannot stage an authenticated reservation");
}

void batch_role_exchange() {
    using accounts::Role;
    using users::AuthenticatedRoleChange;
    users::Limits limits{6, 4};
    limits.max_users_by_rank.fill(1);
    users::SessionManager sessions(limits);
    add_authenticated(sessions, 1, Role::administrator);
    add_authenticated(sessions, 2, Role::registered);
    add_authenticated(sessions, 3, Role::vip);
    add_authenticated(sessions, 4, Role::operator_);
    const auto before = sessions.capacity_usage();
    const auto revision = sessions.presence_revision();
    std::array changes{AuthenticatedRoleChange{id(1), Role::vip}, AuthenticatedRoleChange{id(2), Role::vip},
        AuthenticatedRoleChange{id(3), Role::operator_}, AuthenticatedRoleChange{id(4), Role::registered}};
    auto unordered = changes;
    std::swap(unordered.front(), unordered.back());
    invalid([&] { sessions.update_authenticated_roles(unordered); });
    auto duplicate = changes;
    duplicate[1].session = duplicate[0].session;
    invalid([&] { sessions.update_authenticated_roles(duplicate); });

    bool allocation_failed = false;
    allocation_budget = 1;
    try { sessions.update_authenticated_roles(changes); }
    catch (const std::bad_alloc&) { allocation_failed = true; }
    allocation_budget = -1;
    require(allocation_failed && sessions.capacity_usage() == before && sessions.presence_revision() == revision &&
        sessions.authenticated(id(2))->role == Role::registered, "Failed role planning mutated reservations");

    changes[1].time = users::TimePoint{} + std::chrono::seconds(1);
    sessions.update_authenticated_roles(changes);
    require(has_error(changes[0].error, users::RegistryError::role_capacity_reached) &&
        !changes[1].error && !changes[2].error && !changes[3].error, "A competing arrival broke a feasible role cycle");
    require(sessions.authenticated(id(1))->role == Role::administrator &&
        sessions.authenticated(id(2))->role == Role::vip && sessions.authenticated(id(3))->role == Role::operator_ &&
        sessions.authenticated(id(4))->role == Role::registered && sessions.capacity_usage() == before &&
        sessions.find(id(2))->last_mutation() == changes[1].time &&
        sessions.presence_revision() == revision + 3, "The role cycle changed occupancy or failed to update roles");
}

void batch_role_vacancies() {
    using accounts::Role;
    using users::AuthenticatedRoleChange;
    users::Limits limits{6, 6};
    limits.max_users_by_rank.fill(1);
    limits.max_users_by_rank[1] = 2;
    users::SessionManager sessions(limits);
    add_authenticated(sessions, 1, Role::registered);
    add_authenticated(sessions, 2, Role::registered);
    add_authenticated(sessions, 3, Role::vip);
    add_authenticated(sessions, 4, Role::operator_);
    add(sessions, 5);
    require(!sessions.identify(id(5), user("5"), {}, Role::moderator), "Cannot stage a pending welcome");

    limits.max_users_by_rank[1] = 1;
    sessions.set_user_capacity(users::UserCapacity(limits), {});
    std::array swap{AuthenticatedRoleChange{id(1), Role::vip}, AuthenticatedRoleChange{id(3), Role::registered}};
    sessions.update_authenticated_roles(swap);
    require(has_error(swap[0].error, users::RegistryError::role_capacity_reached) &&
        has_error(swap[1].error, users::RegistryError::role_capacity_reached),
        "A role above a lowered limit accepted a simultaneous arrival");

    std::array chain{AuthenticatedRoleChange{id(1), Role::vip}, AuthenticatedRoleChange{id(2), Role::vip},
        AuthenticatedRoleChange{id(3), Role::operator_}, AuthenticatedRoleChange{id(4), Role::administrator},
        AuthenticatedRoleChange{id(5), Role::owner}};
    sessions.update_authenticated_roles(chain);
    require(!chain[0].error && has_error(chain[1].error, users::RegistryError::role_capacity_reached) &&
        !chain[2].error && !chain[3].error && chain[4].error &&
        std::get<users::SessionError>(*chain[4].error) == users::SessionError::invalid_state,
        "The free slot did not propagate, or a pending welcome acquired a new role");
    require(sessions.authenticated(id(2))->role == Role::registered &&
        sessions.capacity_usage().by_rank[1].reserved == 1 &&
        sessions.capacity_usage().by_rank[3].reserved == 1 && sessions.identified_users() == 5,
        "Refused transfers released a reservation");
}

void live_capacity_usage() {
    users::Limits limits{4, 3};
    limits.max_users_by_rank.back() = 4;
    users::SessionManager sessions(limits);
    add(sessions, 1);
    add(sessions, 2);
    add(sessions, 3);
    require(!sessions.identify(id(1), user("1"), {}) &&
        !sessions.identify(id(2), user("2"), {}, accounts::Role::owner), "Initial cap rejected valid reservations");
    require(sessions.capacity_usage().by_rank.back() == users::CapacityUsage::Slots{3, 1},
        "Reported role maximum exceeds the global maximum");
    users::UserCapacity capacity(limits);
    capacity.global.saved = 1;
    sessions.set_user_capacity(capacity);
    const auto usage = sessions.capacity_usage();
    require(usage.sessions == users::CapacityUsage::Slots{4, 3} &&
        usage.global == users::CapacityUsage::Slots{1, 2} && usage.global.available() == 0 &&
        usage.by_rank.back() == users::CapacityUsage::Slots{1, 1}, "Lowering the limit lost or underflowed reservations");
    require(has_error(sessions.identify(id(3), user("3"), {}), users::RegistryError::user_capacity_reached),
        "Admission exceeded the newly lowered limit");
    capacity.global.saved = 4;
    sessions.set_user_capacity(capacity);
    require(!sessions.identify(id(3), user("3"), {}) && sessions.capacity_usage().global == users::CapacityUsage::Slots{4, 3},
        "Increasing live capacity did not admit another user");
}
void capacity_denial_window() {
    using namespace std::chrono_literals;
    using Gate = users::CapacityDenialTracker::Gate;
    using Counter = users::CapacityDenials::Counter;
    const users::TimePoint start{};
    users::CapacityDenialTracker tracker;
    tracker.record(Gate::connection, start);
    tracker.record(Gate::global, start + 900ms);
    tracker.record(Gate::session, start + 1s);
    tracker.record_role(accounts::Role::administrator, start + 1s);
    tracker.record_role(accounts::Role::pinger, start + 1s);
    tracker.record(Gate::role_change, start + 2s);
    const auto full = tracker.sample(start + 59s);
    require(full.connections == Counter{1, 1} && full.global == Counter{1, 1} &&
        full.sessions == Counter{1, 1} && full.role_changes == Counter{1, 1} &&
        full.by_rank[5] == Counter{1, 1} && full.by_rank.front() == Counter{},
        "Denials did not accumulate by gate");
    const auto expired = tracker.sample(start + 60s);
    require(expired.connections == Counter{1, 0} && expired.global == Counter{1, 0} &&
        expired.sessions == Counter{1, 1} && expired.by_rank[5] == Counter{1, 1},
        "The first second did not expire independently");
    tracker.record(Gate::connection, start + 60s);
    require(tracker.sample(start + 61s).connections == Counter{2, 1}, "Reused bucket lost new denials");
    const auto after_idle = tracker.sample(start + 200s);
    require(after_idle.connections == Counter{2, 0} && after_idle.sessions == Counter{1, 0} &&
        after_idle.by_rank[5] == Counter{1, 0}, "Idle window did not expire without clearing totals");
}
void capacity_pressure() {
    using namespace std::chrono_literals;
    const users::TimePoint start{};
    const users::Limits limits{10, 10};
    users::SessionManager sessions(limits);
    for (std::uint64_t owner = 1; owner <= 8; ++owner) {
        add(sessions, owner);
        require(!sessions.identify(id(owner), user(std::to_string(owner)), start), "Cannot fill pressure fixture");
    }
    require(sessions.capacity_pressure(start + 1s) == users::CapacityPressure{}, "Below threshold accumulated time");
    const auto ninth = sessions.add(id(9), users::Transport::adcs, start + 2s);
    require(std::holds_alternative<const users::Session*>(ninth), "Missing ninth session");
    users::UserCapacity reduced(limits);
    reduced.global.saved = 8;
    sessions.set_user_capacity(reduced, start + 3s);
    require(sessions.capacity_pressure(start + 7s) == users::CapacityPressure{5, 4},
        "Pending sessions and the reduced live cap were timed incorrectly");
    require(!sessions.finish_close(id(9), users::CloseCause::peer_closed, start + 7s),
        "Cannot finalize the pending fixture session");
    require(sessions.capacity_pressure(start + 8s) == users::CapacityPressure{6, 5},
        "Finalizing a reserved session ended its pressure interval");
    require(!sessions.remove(id(9), start + 8s), "Cannot release the pending fixture session");
    sessions.set_user_capacity(users::UserCapacity(limits), start + 10s);
    require(sessions.capacity_pressure(start + 13s) == users::CapacityPressure{6, 7},
        "Releasing reservations or raising the cap failed to stop the right pressure interval");
    const auto replacement = sessions.add(id(10), users::Transport::adc, start + 13s);
    require(std::holds_alternative<const users::Session*>(replacement) &&
        sessions.capacity_pressure(start + 14s) == users::CapacityPressure{7, 7},
        "A new period did not accumulate alongside the previous one");
}
void capacity_pressure_clock_range() {
    using namespace std::chrono;
    const auto first = ceil<seconds>(users::TimePoint::min().time_since_epoch());
    const auto last = floor<seconds>(users::TimePoint::max().time_since_epoch());
    const users::TimePoint accepted{first};
    const users::TimePoint finalized{last};
    const auto seconds_at_capacity = static_cast<std::uint64_t>((last - first).count());
    const users::CapacityPressure expected{seconds_at_capacity, seconds_at_capacity};
    users::SessionManager sessions(1);
    require(std::holds_alternative<const users::Session*>(sessions.add(id(1), users::Transport::adcs, accepted)) &&
            !sessions.start_negotiation(id(1), accepted) && !sessions.identify(id(1), user("1"), accepted),
            "Could not reserve capacity at the start of the clock range");
    require(sessions.capacity_pressure(finalized) == expected, "Live pressure overflowed across the clock range");
    require(!sessions.finish_close(id(1), users::CloseCause::peer_closed, finalized) && !sessions.remove(id(1), accepted),
            "Could not release the session at the end of the clock range");
    require(sessions.capacity_pressure(finalized) == expected, "Cleanup shortened or overflowed the pressure interval");
}
void disconnect_pressure_uses_supplied_time() {
    using namespace std::chrono_literals;
    const auto start = users::Clock::now() + 1h;
    adc::LoginLimits options;
    options.connections = 1;
    adc::LoginHub hub(options);
    hub.connect(1, "127.0.0.1", users::Transport::adc, start);
    hub.disconnect(1, false, users::CloseCause::peer_closed, start + 3s);
    require(hub.sessions().size() == 0 && hub.sessions().capacity_pressure(start + 8s) == users::CapacityPressure{3, 0},
            "Disconnect released capacity on a different clock timeline");
}
void allocation_rollback() {
    bool failed=false,succeeded=false;
    for (long budget=0;budget<40 && !succeeded;++budget) {
        users::Limits limits{3,2};
        limits.max_users_by_rank.back() = 1;
        const auto owner = accounts::Role::owner;
        users::SessionManager sessions(limits);add(sessions,1);add(sessions,2);add(sessions,3);
        require(!sessions.identify(id(1),user("1"),{}),"Sentinel registration failed");
        const auto before=*sessions.snapshot(id(2));auto candidate=user("2");
        allocation_budget=budget;
        try { const auto result=sessions.identify(id(2),std::move(candidate),{},owner);allocation_budget=-1;
            require(!result,"Unexpected typed registration error");succeeded=true;
        } catch (const std::bad_alloc&) {
            allocation_budget=-1;failed=true;
            require(!sessions.users_full() && !sessions.role_full(owner) && sessions.identified_users()==1 && sessions.snapshot(id(2))==before &&
                sessions.by_sid("S1") && !sessions.by_sid("S2") && !sessions.by_cid("C2") && !sessions.by_nickname("N2"),
                "Allocation failure leaked a user slot or mutated another owner");
            require(!sessions.identify(id(2),user("2"),{},owner),"Retry could not reuse uncommitted slot");
        }
        require(sessions.users_full() && sessions.role_full(owner) &&
            has_error(sessions.identify(id(3),user("3"),{}),users::RegistryError::user_capacity_reached),
            "Post-registration capacity is inconsistent");
    }
    require(failed && succeeded,"Registration allocation campaign missed failure or success");
}
adc::Message parse(std::string_view text) { return std::get<adc::Message>(adc::parse_line(text)); }
std::vector<std::string> drain(adc::LoginHub& hub,std::uint64_t owner) {
    std::vector<std::string> frames;
    while (!hub.output(owner).empty() && !hub.must_close(owner)) {
        frames.emplace_back(hub.output(owner));hub.consume(owner,frames.back().size());
    }
    return frames;
}
std::string identify(adc::LoginHub& hub,std::uint64_t owner) {
    hub.connect(owner,"127.0.0.1");hub.receive(owner,parse("HSUP ADBASE ADTIGR"));
    hub.consume(owner,hub.output(owner).size());const std::string sid(hub.output(owner).substr(5,4));hub.consume(owner,hub.output(owner).size());
    adc::TigerDigest pid{};pid[0]=static_cast<std::uint8_t>(owner);
    hub.receive(owner,parse("BINF "+sid+" NIUser"+std::to_string(owner)+" ID"+adc::tiger_base32(*adc::tiger192(pid))+" PD"+adc::tiger_base32(pid)));
    return sid;
}
void login_preflight() {
    adc::LoginLimits options;options.connections=8;options.users={4,1};adc::LoginHub hub(options);
    const auto first=identify(hub,1);
    require(!hub.ready(1) && hub.users()==1 && hub.sessions().capacity()==4,"Pending welcome not counted");
    const auto pinned=hub.output(1);const auto* pointer=pinned.data();
    for (std::uint64_t owner=2;owner<=3;++owner) {
        if (owner==3) { hub.close(1,adc::CloseReason::login_timeout); }
        const auto rejected_sid=identify(hub,owner);const auto frames=drain(hub,owner);
        require(frames.size()==2 && frames[0]=="ISTA 211 Hub\\suser\\slimit\\sreached\n" &&
            frames[1].starts_with("IQUI "+rejected_sid+" ") && hub.users()==1 && !hub.snapshot(owner)->identity,
            "Full hub leaked welcome/list or registered rejected user");
        require(hub.output(1).data()==pointer && hub.output(1)==pinned,"Rejection changed unrelated pinned front");
        hub.disconnect(owner); // Rejected/anonymous model emits no public QUI.
    }
    hub.disconnect(1,false);const auto fourth=identify(hub,4);const auto welcome=drain(hub,4);
    require(hub.ready(4) && hub.users()==1 && welcome.size()==7 && welcome[1].starts_with("BINF "+fourth+" ") && welcome[2].starts_with("IMSG Welcome") && fourth!=first,
        "Post-cleanup admission failed or included a rejected/old user");
    hub.disconnect(4,false);require(hub.queued_bytes()==0 && hub.users()==0 && hub.sessions().size()==0,"Cleanup retained limits");
}
}
int main() {
    try { bounds();lifetime_capacity();rank_capacity();authenticated_slot_transfer();batch_role_exchange();batch_role_vacancies();live_capacity_usage();
        capacity_denial_window();capacity_pressure();capacity_pressure_clock_range();disconnect_pressure_uses_supplied_time();
        allocation_rollback();login_preflight();
        std::cout<<"PASS: bounded session/user ceilings, lifetime accounting, transactional slots and pre-welcome rejection\n";
    } catch (const std::exception& error) { allocation_budget=-1;std::cerr<<"FAIL: "<<error.what()<<'\n';return 1; }
}
