#include "dc24h/admin/core.hpp"
#include "dc24h/accounts/registration.hpp"
#include "dc24h/audit/repository.hpp"
#include <array>
#include <iostream>
#include <source_location>
#include <type_traits>

namespace {
using namespace dc24h;
using namespace admin;
constexpr std::string_view proof="Admin Core account password 42!";
constexpr std::string_view replacement="Admin Core replacement password 42!";
void require(bool value,std::source_location line=std::source_location::current()) {
    if(!value){throw std::runtime_error("Admin Core assertion at line "+std::to_string(line.line()));}
}
template<class F> void rejects(ErrorKind expected,F&& operation) {
    try { operation(); } catch(const Error& e) {
        require(e.kind()==expected);require(std::string_view(e.what()).find(proof)==std::string_view::npos);return;
    }
    require(false);
}
accounts::StoredAccount account(Result result) { return std::get<accounts::StoredAccount>(std::move(result)); }
AccountRef ref(const accounts::StoredAccount& a) { return {a.account.id().value(),a.revision}; }
void unit() {
    static_assert(std::is_nothrow_constructible_v<Error,ErrorKind>);
    static_assert(noexcept(Error(ErrorKind::outcome_unknown).what()));
    database::Options options;
    Engine api(options,Origin::maintenance_api),local(options,Origin::owner_cli);
    for(auto a:action_catalog){
        require(parse_action(action_key(a))==a);
        require(available(a,Origin::maintenance_api)!=available(a,Origin::owner_cli));
        require(!available(a,static_cast<Origin>(99)));
    }
    require(!parse_action("ownership.force")&&!parse_action("ACCOUNTS.CREATE"));
    for(auto action:action_catalog){require(audit::known_action(action_key(action)));}
    require(!audit::known_action("users.kick")&&!audit::known_action("users.mute")&&!audit::known_action("accounts.password "));
    require(action_key(static_cast<Action>(99)).empty());
    Command c;c.action=Action::bootstrap_owner;c.name="Owner";c.password=proof;
    rejects(ErrorKind::forbidden,[&]{(void)api.execute(c);});
    c.action=Action::create;c.proof=proof;c.actor={1,0};
    rejects(ErrorKind::forbidden,[&]{(void)local.execute(c);});
    for(int i=0;i<7;++i){auto invalid=c;
        if(i==0){invalid.actor.id=0;}if(i==1){invalid.target={1,1};}if(i==2){invalid.time=-1;}
        if(i==3){invalid.proof={};}if(i==4){invalid.successor_proof=proof;}
        if(i==5){invalid.role=accounts::Role::owner;}if(i==6){invalid.name={};}
        rejects(ErrorKind::invalid_input,[&]{(void)api.execute(invalid);});
    }
    require(api.statistics().attempts==8&&api.statistics().refused==8&&api.statistics().succeeded==0);
    require(local.statistics().attempts==1&&local.statistics().refused==1);
    rejects(ErrorKind::invalid_input,[&]{(void)api.account(0);});
    require(api.statistics().attempts==8);
    // Invalid duration shapes must be refused before opening a SQL connection.
    c={};c.action=Action::ban_create;c.actor={1,0};c.proof=proof;c.ban_kind=bans::Kind::ip;c.subject="192.0.2.1";c.reason="Timed";c.time=10;
    c.duration_seconds=0;rejects(ErrorKind::invalid_input,[&]{(void)api.execute(c);});
    c.duration_seconds=bans::max_duration_seconds+1;rejects(ErrorKind::invalid_input,[&]{(void)api.execute(c);});
    c.duration_seconds=1;c.expires_at=20;rejects(ErrorKind::invalid_input,[&]{(void)api.execute(c);});
    c.expires_at.reset();c.time=accounts::max_timestamp;rejects(ErrorKind::invalid_input,[&]{(void)api.execute(c);});
    c.time=10;c.action=Action::ban_revoke;c.target={1,1};c.subject={};c.reason={};c.ban_kind=bans::Kind::account;
    rejects(ErrorKind::invalid_input,[&]{(void)api.execute(c);});
    c.action=Action::disable;rejects(ErrorKind::invalid_input,[&]{(void)api.execute(c);});
    c.action=Action::ban_create;c.target={};c.ban_kind=bans::Kind::ip;c.subject="192.0.2.1";c.reason="Timed";
    c.duration_seconds.reset();
    for (const auto expiry : {c.time - 1, c.time, accounts::max_timestamp + 1}) {
        c.expires_at = expiry;
        rejects(ErrorKind::invalid_input, [&] { (void)api.execute(c); });
    }
}
void integration(const database::Options& options) {
    using namespace accounts;
    Engine local(options,Origin::owner_cli),api(options,Origin::maintenance_api);
    Command c;c.action=Action::bootstrap_owner;c.name="CoreOwner";c.password=proof;c.time=10;
    const auto owner=account(local.execute(c));
    database::Connection db(options);AccountRepository repository(db);
    auto successor=RegistrationService(db).create_account("CoreSuccessor",proof,10);
    successor=repository.update(successor,std::get<Account>(successor.account.with_access(Role::administrator,Status::active,10)));
    c={};c.action=Action::create;c.actor=ref(owner);c.proof=proof;c.password=proof;c.name="CoreManaged";c.time=20;
    auto managed=account(api.execute(c));require(managed.account.status()==Status::disabled);
    require(api.list().size()==3&&api.list(0,true).size()==2&&api.account(managed.account.id().value())==managed);
    require(api.statistics().attempts==1);
    c={};c.action=Action::activate;c.actor=ref(owner);c.target=ref(managed);c.proof=proof;c.time=20;
    managed=account(api.execute(c));require(managed.account.status()==Status::active);
    c.action=Action::password;c.actor={};c.target=ref(managed);c.password=replacement;
    managed=account(api.execute(c));
    c.action=Action::role;c.actor=ref(owner);c.target=ref(managed);c.password={};c.role=Role::operator_;
    managed=account(api.execute(c));require(managed.account.role()==Role::operator_&&managed.account.status()==Status::disabled);
    c.action=Action::activate;c.target=ref(managed);c.role=Role::registered;
    managed=account(api.execute(c));
    c.action=Action::reset;c.target=ref(managed);c.password=proof;
    managed=account(api.execute(c));require(managed.account.status()==Status::disabled);
    c.action=Action::disable;c.target=ref(managed);c.password={};
    managed=account(api.execute(c));require(api.statistics().succeeded==7);
    require(db.scalar("SELECT COUNT(*) FROM dc24h_audit_events")=="8");
    rejects(ErrorKind::stale,[&]{(void)api.execute(c);});
    c.target={99999999,1};rejects(ErrorKind::not_found,[&]{(void)api.execute(c);});
    c.target=ref(managed);c.action=Action::role;c.role=Role::owner;
    rejects(ErrorKind::forbidden,[&]{(void)api.execute(c);});
    c.action=Action::disable;c.role=Role::registered;c.proof="Incorrect Core password!";
    rejects(ErrorKind::forbidden,[&]{(void)api.execute(c);});
    c.proof=proof;++c.actor.revision;rejects(ErrorKind::stale,[&]{(void)api.execute(c);});
    c={};c.action=Action::transfer_owner;c.actor=ref(owner);c.target=ref(successor);c.proof=proof;c.successor_proof=proof;c.time=30;
    rejects(ErrorKind::forbidden,[&]{(void)api.execute(c);});
    require(db.scalar("SELECT COUNT(*) FROM dc24h_audit_events")=="8");
    const auto transfer=std::get<OwnershipTransfer>(local.execute(c));
    require(transfer.new_owner.account.role()==Role::owner&&transfer.former_owner.account.status()==Status::disabled);
    require(db.scalar("SELECT COUNT(*) FROM dc24h_audit_events")=="9");
    const auto attempts=api.statistics().attempts;
    const auto history=api.audit_list(transfer.new_owner.account.id().value(),proof,0).events;
    require(api.statistics().attempts==attempts&&history.size()==9);
    constexpr std::array<std::string_view,9> expected{"ownership.bootstrap","accounts.create","accounts.activate","accounts.password","accounts.role","accounts.activate","accounts.reset","accounts.disable","ownership.transfer"};
    for(std::size_t i=0;i<expected.size();++i){
        require(history[i].action==expected[i]&&history[i].target_kind=="account");
        require(history[i].action.find(proof)==std::string::npos&&history[i].action.find(replacement)==std::string::npos);
    }
    require(history.back().actor_id==transfer.former_owner.account.id().value()&&history.back().target_id==transfer.new_owner.account.id().value());
    require(db.scalar("SELECT COUNT(*) FROM dc24h_audit_events WHERE CAST(action AS CHAR) LIKE '%42!%' OR CAST(target_kind AS CHAR) LIKE '%42!%'")=="0");
    rejects(ErrorKind::forbidden,[&]{(void)api.audit_list(transfer.former_owner.account.id().value(),proof,0);});
    rejects(ErrorKind::forbidden,[&]{(void)api.audit_list(transfer.new_owner.account.id().value(),replacement,0);});
    rejects(ErrorKind::not_found,[&]{(void)api.audit_list(99999999,proof,0);});
    const auto actor_id=transfer.new_owner.account.id().value();
    const auto append_create = [&] {
        require(db.execute_prepared("INSERT INTO dc24h_audit_events(occurred_at,action,actor_id,target_kind,target_id,outcome) "
            "VALUES (40,'accounts.create',?,'account',?,'succeeded')", {actor_id,actor_id}).affected_rows == 1);
    };
    for (int i = 0; i < 7; ++i) { append_create(); }
    const auto last = api.audit_list(actor_id,proof,0);
    require(last.events.size() == audit::page_size && !last.next_after);
    append_create();
    const auto first = api.audit_list(actor_id,proof,0);
    require(first.events.size() == audit::page_size && first.next_after == first.events.back().id);
    const auto second = api.audit_list(actor_id,proof,*first.next_after);
    require(second.events.size() == 1 && second.events.front().id > *first.next_after && !second.next_after);
    audit::Repository kick_audit(db);
    const auto started=kick_audit.begin_kick(actor_id,123,40);
    const auto completed=kick_audit.begin_kick(actor_id,124,40);
    const auto failed=kick_audit.begin_kick(actor_id,125,40);
    kick_audit.finish_kick(completed,actor_id,true);
    kick_audit.finish_kick(failed,actor_id,false);
    require(api.audit_list(actor_id,proof,second.events.front().id).events.empty());
    const auto kicks = db.query("SELECT target_id,outcome FROM dc24h_live_kick_audit WHERE id IN (?,?,?) ORDER BY id",
        {started,completed,failed});
    require(kicks.rows == std::vector<database::Row>{{"123","started"},{"124","succeeded"},{"125","failed"}});
    require(local.statistics().succeeded==2&&api.statistics().refused==6);
    auto limited=options;limited.user="management_limited";Engine restricted(limited,Origin::maintenance_api);
    c={};c.action=Action::role;c.actor=ref(transfer.new_owner);c.target=ref(transfer.former_owner);c.proof=proof;c.role=Role::operator_;c.time=40;
    rejects(ErrorKind::unavailable,[&]{(void)restricted.execute(c);});
    require(restricted.statistics().unavailable==1&&restricted.statistics().succeeded==0);
    require(repository.find_by_id(transfer.former_owner.account.id())==transfer.former_owner);
    auto reader = RegistrationService(db).create_account("AuditReader", proof, 40);
    reader = repository.update(reader, std::get<Account>(reader.account.with_access(Role::vip, Status::active, 40)));
    const auto reader_id = reader.account.id().value();
    rejects(ErrorKind::forbidden,[&]{(void)api.audit_list(reader_id,proof,0);});
    const auto roles = security::parse_vip_permissions("audit.read");
    Engine delegated(options,Origin::maintenance_api,roles);
    require(delegated.audit_list(reader_id,proof,0).events == first.events);
    Engine stage4(options,Origin::stage4_session,roles);
    require(stage4.audit_list(reader_id,{},0,reader.revision).events == first.events);
    reader = repository.update(reader, std::get<Account>(reader.account.with_access(Role::vip, Status::disabled, 41)));
    rejects(ErrorKind::forbidden,[&]{(void)delegated.audit_list(reader_id,proof,0);});
    rejects(ErrorKind::stale,[&]{(void)stage4.audit_list(reader_id,{},0,reader.revision-1);});
    auto offline=options;offline.socket="/tmp/dc24h-admin-core-missing/database.sock";Engine unavailable(offline,Origin::maintenance_api);
    rejects(ErrorKind::unavailable,[&]{(void)unavailable.execute(c);});
    require(unavailable.statistics().unavailable==1&&unavailable.statistics().outcome_unknown==0);
}
void lost_commit(const database::Options& options,std::uint64_t actor) {
    Engine engine(options,Origin::maintenance_api);
    Command c;c.action=Action::create;c.actor={actor,0};c.proof=proof;c.password=replacement;c.name="CoreUnknownWrite";c.time=40;
    rejects(ErrorKind::outcome_unknown,[&]{(void)engine.execute(c);});
    const auto stats=engine.statistics();
    require(stats.attempts==1&&stats.outcome_unknown==1&&stats.succeeded==0&&stats.unavailable==0&&stats.refused==0);
}

}
int main(int argc,char* argv[]) {
    try {unit();if(argc==5){database::Options options;options.enabled=true;options.socket=argv[1];options.password_file=argv[2];options.timeout=2;
        require(std::string_view(argv[3])=="commit_ack");lost_commit(options,std::stoull(argv[4]));}
        else if(argc==3){database::Options options;options.enabled=true;options.socket=argv[1];options.password_file=argv[2];integration(options);}
        std::cout<<"Admin Core dispatch, entry-point isolation and result checks passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
