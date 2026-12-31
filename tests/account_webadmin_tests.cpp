#include "dc24h/admin/access.hpp"
#include "dc24h/api/accounts.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/accounts/management.hpp"
#include "dc24h/accounts/password_security.hpp"
#include "dc24h/accounts/registration.hpp"
#include "dc24h/configuration/configuration.hpp"
#include <openssl/crypto.h>
#include <unistd.h>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <source_location>
#include <string_view>
#include <thread>
#include <vector>

namespace {
thread_local int verifier_wipes = 0;
}
extern "C" void __real_OPENSSL_cleanse(void*, std::size_t);
extern "C" void __wrap_OPENSSL_cleanse(void* pointer, std::size_t size) {
    if (pointer && size >= 16 &&
        std::string_view(static_cast<const char*>(pointer), size).starts_with("$dc24h-scrypt$")) {
        ++verifier_wipes;
    }
    __real_OPENSSL_cleanse(pointer, size);
}

namespace {
using namespace dc24h;
void require(bool v,std::source_location at=std::source_location::current()) {
    if(!v){throw std::runtime_error("Account WebAdmin assertion failed at line "+std::to_string(at.line()));}
}
void run(const database::Options& options) {
    using namespace accounts;
    const auto path_template=(std::filesystem::temp_directory_path()/"dc24h-account-review-XXXXXX").string();
    std::vector<char> path_bytes(path_template.begin(),path_template.end());path_bytes.push_back('\0');
    require(::mkdtemp(path_bytes.data())!=nullptr);
    struct Temp { std::string path; ~Temp(){std::error_code ignored;std::filesystem::remove_all(std::filesystem::path(path).parent_path(),ignored);} } ini{std::string(path_bytes.data())+"/hub.ini"};
    auto write_ini=[&](std::string_view content){std::ofstream out(ini.path,std::ios::trunc);out<<content;require(out.good());};
    write_ini("[network]\nmax_connections=128\nidle_timeout=120\n[logging]\nlevel=info\n[general]\nlanguage=us\n");
    std::filesystem::permissions(ini.path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    const auto review=std::make_shared<configuration::Review>(configuration::load_file(ini.path));
    database::Connection connection(options);AccountRepository repository(connection);
    const auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    auto actor=RegistrationService(connection).create_account("WebAdminOperator","WebAdmin operator password!",now);
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::administrator,Status::active,now)));
    auto target=RegistrationService(connection).create_account("WebAdminTarget","WebAdmin target password!",now);
    auto active=AccountManagementService(connection).activate_account(actor,"WebAdmin operator password!",target,now);
    require(active.account.status()==Status::active&&active.revision==target.revision+1);
    require(PasswordSecurityService(connection).verify(active.account.id(),"WebAdmin target password!")==PasswordVerification::matched);
    auto page=repository.list_after(0,1);require(page.size()==1&&page[0].account.id()==actor.account.id());
    require(repository.list_after(actor.account.id().value(),1).at(0).account.id()==target.account.id());
    require(repository.list_after(target.account.id().value()).empty());
    auto handler=api::account_handler(options,review);
    std::string grant, session, csrf;
    auto call=[&](std::string method,std::string path,std::string body={},bool use_grant=true,bool bind=true) {
        api::Request request;
        request.method=std::move(method);request.target=std::move(path);request.body=std::move(body);
        if(use_grant){
            request.admin_grant=grant;
            if(bind&&request.target!="/api/v1/admin/access"){
                request.admin_session=session;request.admin_csrf=csrf;
            }
        }
        return handler(request);
    };
    auto take_field=[&](const std::string& http,const char* name,std::size_t size,std::string& out) {
        const auto marker=std::string("\"")+name+"\":\"";
        const auto at=http.find(marker);require(at!=std::string::npos&&http.size()>=at+marker.size()+size);
        out=http.substr(at+marker.size(),size);require(out.find_first_not_of("0123456789abcdef")==std::string::npos);
    };
    auto take_secrets=[&](const std::string& http) {
        take_field(http,"grant",64,grant);take_field(http,"session",32,session);take_field(http,"csrf",64,csrf);
        require(grant!=csrf);
    };
    // The public-serving hub has exactly TWO private credential/status routes.
    // Every write-capable maintenance route must remain unreachable even with
    // a valid local API bearer and a real administrative account.
    auto serving=api::public_account_access_handler(options);
    auto public_call=[&](std::string method,std::string route,std::string body={}) {
        api::Request request;request.method=std::move(method);request.target=std::move(route);
        request.body=std::move(body);return serving(request);
    };
    for(const auto& route:{"/api/v1/accounts","/api/v1/accounts/7/role", "/api/v1/bans",
            "/api/v1/audit", "/api/v1/management/hub/restart", "/api/v1/management/configuration/write"}) {
        require(public_call("POST",route,"actor_id=7&proof=invalid").starts_with("HTTP/1.1 404"));
    }
    require(public_call("GET","/api/v1/accounts").starts_with("HTTP/1.1 404"));
    require(public_call("GET","/api/v1/management/configuration").starts_with("HTTP/1.1 404"));
    require(public_call("GET","/api/v1/stage4/identity-summary").starts_with("HTTP/1.1 404"));
    // A dedicated Stage IV account service alone can serve this count-only
    // endpoint; no live hub or maintenance grant is involved.
    auto stage4_serving=api::stage4_account_handler(options);
    api::Request stage4_request;
    // prepare copies the registration verifier out of EncodedPassword. The
    // encoded copy and the JSON body must be wiped after the response is built.
    stage4_request.method="POST";
    stage4_request.target="/api/v1/admin/access";
    stage4_request.body="action=prepare&account_name=PrepareWipe&proof=Prepare+wipe+password+42!";
    verifier_wipes=0;
    const auto prepared=stage4_serving(stage4_request);
    require(prepared.starts_with("HTTP/1.1 200"));
    require(prepared.find("\"verifier\":\"$dc24h-scrypt$")!=std::string::npos);
    require(verifier_wipes>=2);
    stage4_request.body.clear();
    stage4_request.target="/api/v1/stage4/identity-summary";
    stage4_request.method="POST";
    require(stage4_serving(stage4_request).starts_with("HTTP/1.1 405"));
    stage4_request.method="GET";
    // In plain C++ account tests the Stage IV email schema may not be installed;
    // if so the endpoint must fail closed instead of claiming empty counts.
    const auto stage4_response=stage4_serving(stage4_request);
    require(stage4_response.starts_with("HTTP/1.1 200") || stage4_response.starts_with("HTTP/1.1 503"));
    require(stage4_response.find("password")==std::string::npos);
    stage4_request.target="/api/v1/management/configuration/write";
    require(stage4_serving(stage4_request).starts_with("HTTP/1.1 404"));
    require(public_call("GET","/api/v1/management").starts_with("HTTP/1.1 401"));
    const auto readonly=public_call("POST","/api/v1/admin/access",
        "account_name=WebAdminOperator&proof=WebAdmin+operator+password!");
    require(readonly.starts_with("HTTP/1.1 200"));
    require(readonly.find("\"id\":\""+std::to_string(actor.account.id().value())+"\"")!=std::string::npos);
    require(readonly.find("verifier")==std::string::npos);
    require(public_call("POST","/api/v1/management","invalid").starts_with("HTTP/1.1 404"));
    const auto actor_id=std::to_string(actor.account.id().value());
    const auto proved=call("POST","/api/v1/admin/access","actor_id="+actor_id+"&proof=WebAdmin+operator+password!",false);
    require(proved.starts_with("HTTP/1.1 200")&&proved.find("verifier")==std::string::npos);
    take_secrets(proved);
    const auto config_view=call("GET","/api/v1/management/configuration");
    require(config_view.starts_with("HTTP/1.1 200")&&config_view.find("\"hub_active_available\":false")!=std::string::npos);
    require(config_view.find("\"saved\":{")!=std::string::npos&&config_view.find("\"active\":{")!=std::string::npos);
    require(config_view.find(ini.path)==std::string::npos&&config_view.find(grant)==std::string::npos);
    std::string revision;take_field(config_view,"revision",64,revision);
    require(call("GET","/api/v1/management/configuration","",true,false).find("csrf_required")!=std::string::npos);
    require(call("GET","/api/v1/management/configuration","",false).starts_with("HTTP/1.1 401"));
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto valid_config=call("POST","/api/v1/management/configuration","revision="+revision+"&network_max_connections=256");
    require(valid_config.starts_with("HTTP/1.1 200")&&valid_config.find("\"valid\":true")!=std::string::npos);
    require(valid_config.find("\"written\":false")!=std::string::npos);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    require(call("POST","/api/v1/management/configuration","revision="+revision+"&network_max_connections=0").find("\"valid\":false")!=std::string::npos);
    const std::string saved_ini = "[network]\nmax_connections=256\nidle_timeout=120\n";
    const std::string edited_ini = "[network]\nmax_connections=512\nidle_timeout=120\n";
    write_ini(saved_ini);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    require(call("POST","/api/v1/management/configuration","revision="+revision+"&network_max_connections=512").starts_with("HTTP/1.1 409"));
    const auto changed_view=call("GET","/api/v1/management/configuration");
    require(changed_view.find("\"matches_active\":false")!=std::string::npos);
    std::string fresh_revision;take_field(changed_view,"revision",64,fresh_revision);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto saved_config=call("POST","/api/v1/management/configuration/write",
        "revision="+fresh_revision+"&network_max_connections=512");
    require(saved_config.starts_with("HTTP/1.1 200")&&saved_config.find("\"written\":true")!=std::string::npos);
    std::string saved_revision;take_field(saved_config,"revision",64,saved_revision);
    require(saved_revision!=fresh_revision);
    { std::ifstream input(ini.path);const std::string data(std::istreambuf_iterator<char>{input},std::istreambuf_iterator<char>{});
      require(data == edited_ini); }
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto restored_config=call("POST","/api/v1/management/configuration/restore","revision="+saved_revision);
    require(restored_config.starts_with("HTTP/1.1 200")&&restored_config.find("\"written\":true")!=std::string::npos);
    { std::ifstream input(ini.path);const std::string data(std::istreambuf_iterator<char>{input},std::istreambuf_iterator<char>{});
      require(data == saved_ini); }
    const auto undo_path=ini.path+".dc24h.undo";
    std::ifstream undo_stream(undo_path,std::ios::binary);
    const std::string undo_bytes(std::istreambuf_iterator<char>{undo_stream},std::istreambuf_iterator<char>{});
    require(undo_bytes == edited_ini);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto duplicate_restore=call("POST","/api/v1/management/configuration/restore","revision="+fresh_revision);
    require(duplicate_restore.starts_with("HTTP/1.1 409"));
    { std::ifstream input(undo_path,std::ios::binary);
      const std::string still_undo(std::istreambuf_iterator<char>{input},std::istreambuf_iterator<char>{});
      require(still_undo==undo_bytes); }
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto config_history=call("POST","/api/v1/audit","actor_id="+actor_id+
        "&proof=WebAdmin+operator+password!&after=0");
    require(config_history.starts_with("HTTP/1.1 200")&&
        config_history.find("configuration.write")!=std::string::npos&&
        config_history.find("configuration.restore")!=std::string::npos&&
        config_history.find("\"outcome\":\"succeeded\"")!=std::string::npos&&
        config_history.find("\"outcome\":\"failed\"")!=std::string::npos&&
        config_history.find(ini.path)==std::string::npos);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto listed=call("GET","/api/v1/accounts?after=0");
    require(listed.starts_with("HTTP/1.1 200")&&listed.find("WebAdminTarget")!=std::string::npos&&listed.find("verifier")==std::string::npos);
    const auto unbound_read=call("GET","/api/v1/accounts?after=0","",true,false);
    require(unbound_read.find("csrf_required")!=std::string::npos&&unbound_read.find("WebAdminTarget")==std::string::npos);
    const auto management=call("GET","/api/v1/management");
    require(management.starts_with("HTTP/1.1 200"));
    require(management.find("\"schema\":2,\"maintenance\":true,\"restart_required\":true")!=std::string::npos);
    require(management.find("\"key\":\"accounts\",\"permission\":\"accounts.manage\",\"allowed\":true,\"implemented\":true")!=std::string::npos);
    require(management.find("\"key\":\"roles\",\"permission\":\"roles.manage\",\"allowed\":true,\"implemented\":true")!=std::string::npos);
    require(management.find("\"key\":\"bans\",\"permission\":\"users.ban+blocks.manage\",\"allowed\":true,\"implemented\":true")!=std::string::npos);
    require(management.find("\"key\":\"configuration\",\"permission\":\"configuration.manage\",\"allowed\":true,\"implemented\":true")!=std::string::npos);
    require(management.find("\"key\":\"hub\",\"permission\":\"hub.manage\",\"allowed\":false,\"implemented\":true")!=std::string::npos);
    require(management.find(grant)==std::string::npos&&management.find("WebAdmin")==std::string::npos);
    require(call("GET","/api/v1/management","",false).starts_with("HTTP/1.1 401"));
    require(call("GET","/api/v1/management","operation=configuration.write").starts_with("HTTP/1.1 400"));
    const auto management_head=call("HEAD","/api/v1/management");
    require(management_head.starts_with("HTTP/1.1 405")&&management_head.find("Allow: GET\r\n")!=std::string::npos);
    require(management_head.ends_with("\r\n\r\n"));
    require(call("GET","/api/v1/accounts?after=-1").starts_with("HTTP/1.1 400"));
    require(call("GET","/api/v1/accounts/999999999").starts_with("HTTP/1.1 404"));
    require(call("POST","/api/v1/accounts","name=X&name=Y").starts_with("HTTP/1.1 400"));
    require(call("POST","/api/v1/accounts","x=y").starts_with("HTTP/1.1 429"));
    handler=api::account_handler(options,review);grant.clear();session.clear();csrf.clear();
    const auto proved_again=call("POST","/api/v1/admin/access","actor_id="+actor_id+"&proof=WebAdmin+operator+password!",false);
    require(proved_again.starts_with("HTTP/1.1 200"));take_secrets(proved_again);
    // A missing binding still fails during an active POST cooldown.
    require(call("POST","/api/v1/accounts","x=y",true,false).find("csrf_required")!=std::string::npos);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto saved_csrf=csrf;csrf[0]=csrf[0]=='a'?'b':'a';
    require(call("POST","/api/v1/accounts","x=y").find("csrf_required")!=std::string::npos);
    require(call("GET","/api/v1/accounts?after=0").find("csrf_required")!=std::string::npos);
    require(call("GET","/api/v1/accounts?after=0").find("WebAdminTarget")==std::string::npos);
    csrf=saved_csrf;
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto saved_session=session;session[0]=session[0]=='a'?'b':'a';
    require(call("POST","/api/v1/accounts","x=y").find("csrf_required")!=std::string::npos);
    session=saved_session;
    require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 200"));
    // An unbound request did not consume the POST budget.
    require(call("POST","/api/v1/management","x=y").starts_with("HTTP/1.1 405"));
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    require(call("POST","/api/v1/accounts","actor_id="+actor_id+"&proof=Incorrect+administrator+password!&name=NoAccount&password=WebAdmin+test+password!").starts_with("HTTP/1.1 403"));
    require(repository.list_after().size()==2);
    const auto target_id = std::to_string(target.account.id().value());
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    require(call("POST", "/api/v1/accounts", "actor_id="+target_id+
        "&proof=WebAdmin+operator+password!&name=NoAccount&password=WebAdmin+test+password!").starts_with("HTTP/1.1 403"));
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    require(call("POST", "/api/v1/bans", "actor_id="+target_id+
        "&proof=WebAdmin+operator+password!&kind=ip&subject=192.0.2.1&reason=Policy&duration_seconds=3600")
        .starts_with("HTTP/1.1 403"));
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::operator_,Status::active,now)));
    const auto limited=call("GET","/api/v1/management");
    require(limited.starts_with("HTTP/1.1 200"));
    const auto forbidden_review=call("GET","/api/v1/management/configuration");
    require(forbidden_review.starts_with("HTTP/1.1 403") && forbidden_review.find("\"saved\"")==std::string::npos);
    const auto forbidden_status=call("GET","/api/v1/management/hub/status");
    require(forbidden_status.starts_with("HTTP/1.1 403") && forbidden_status.find("\"active_state\"")==std::string::npos);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto forbidden_validation=call("POST","/api/v1/management/configuration","revision="+revision+"&network_max_connections=128");
    require(forbidden_validation.starts_with("HTTP/1.1 403") && forbidden_validation.find("\"valid\"")==std::string::npos);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    require(call("POST","/api/v1/management/configuration/write","revision="+revision+"&network_max_connections=1").starts_with("HTTP/1.1 403"));
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    require(call("POST","/api/v1/management/configuration/restore","revision="+revision).starts_with("HTTP/1.1 403"));
    require(limited.find("\"key\":\"accounts\",\"permission\":\"accounts.manage\",\"allowed\":false,\"implemented\":true")!=std::string::npos);
    require(limited.find("\"key\":\"roles\",\"permission\":\"roles.manage\",\"allowed\":false,\"implemented\":true")!=std::string::npos);
    require(limited.find("\"key\":\"bans\",\"permission\":\"users.ban+blocks.manage\",\"allowed\":true,\"implemented\":true")!=std::string::npos);
    require(limited.find("\"key\":\"configuration\",\"permission\":\"configuration.manage\",\"allowed\":false,\"implemented\":true")!=std::string::npos);
    require(limited.find("\"key\":\"hub\",\"permission\":\"hub.manage\",\"allowed\":false,\"implemented\":true")!=std::string::npos);
    require(limited.find(grant)==std::string::npos&&limited.find(csrf)==std::string::npos&&limited.find("password")==std::string::npos);
    handler=api::account_handler(options,review);grant.clear();session.clear();csrf.clear();
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::administrator,Status::active,now)));
    const auto proved_contract=call("POST","/api/v1/admin/access","actor_id="+actor_id+"&proof=WebAdmin+operator+password!",false);
    require(proved_contract.starts_with("HTTP/1.1 200"));take_secrets(proved_contract);
    auto authorize_call=[&](std::string body,bool use_grant=true,bool bind=true){
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        return call("POST","/api/v1/management/authorize",std::move(body),use_grant,bind);
    };
    const auto config_read=authorize_call("operation=configuration.read");
    require(config_read.starts_with("HTTP/1.1 501")&&config_read.find("\"error\":\"not_implemented\"")!=std::string::npos);
    require(config_read.find(grant)==std::string::npos&&config_read.find("password")==std::string::npos);
    require(authorize_call("operation=configuration.validate").find("\"error\":\"not_implemented\"")!=std::string::npos);
    require(authorize_call("operation=configuration.write").find("\"error\":\"not_implemented\"")!=std::string::npos);
    require(authorize_call("operation=configuration.restore").find("\"error\":\"not_implemented\"")!=std::string::npos);
    require(authorize_call("operation=hub.status").find("\"error\":\"management_refused\"")!=std::string::npos);
    require(authorize_call("operation=hub.start").find("\"error\":\"management_refused\"")!=std::string::npos);
    require(authorize_call("operation=hub.stop").find("\"error\":\"management_refused\"")!=std::string::npos);
    require(authorize_call("operation=hub.restart").find("\"error\":\"management_refused\"")!=std::string::npos);
    require(authorize_call("operation=configuration.execute").find("\"error\":\"invalid_input\"")!=std::string::npos);
    require(authorize_call("operation=hub.start&path=/tmp/dc24h.ini").find("\"error\":\"invalid_input\"")!=std::string::npos);
    require(authorize_call("operation=hub.restart&command=systemctl&service=dc24h").find("\"error\":\"invalid_input\"")!=std::string::npos);
    const auto authorize_get=call("GET","/api/v1/management/authorize");
    require(authorize_get.starts_with("HTTP/1.1 405")&&authorize_get.find("Allow: POST")!=std::string::npos);
    require(authorize_get.find("Allow: GET")==std::string::npos);
    require(authorize_call("operation=configuration.read",false).find("admin_grant_required")!=std::string::npos);
    require(authorize_call("operation=configuration.read",true,false).find("csrf_required")!=std::string::npos);
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::operator_,Status::active,now)));
    require(authorize_call("operation=configuration.read").find("\"error\":\"management_refused\"")!=std::string::npos);
    require(authorize_call("operation=hub.start").find("\"error\":\"management_refused\"")!=std::string::npos);
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::owner,Status::active,now)));
    const auto owner_hub=authorize_call("operation=hub.start");
    require(owner_hub.starts_with("HTTP/1.1 501")&&owner_hub.find("\"error\":\"not_implemented\"")!=std::string::npos);
    require(authorize_call("operation=hub.stop").find("\"error\":\"not_implemented\"")!=std::string::npos);
    require(authorize_call("operation=configuration.write").find("\"error\":\"not_implemented\"")!=std::string::npos);
    // The test process has no dedicated maintenance identity. No action can
    // reach the controller, so audit the definitive pre-send refusal as failed
    // rather than leaving an ambiguous started intent.
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto unavailable_hub=call("POST","/api/v1/management/hub/start","confirm=START");
    require(unavailable_hub.starts_with("HTTP/1.1 503")&&
        unavailable_hub.find("\"error\":\"service_unavailable\"")!=std::string::npos);
    require(connection.scalar("SELECT outcome FROM dc24h_audit_events WHERE target_kind='service' "
        "AND action='hub.start' ORDER BY id DESC LIMIT 1")=="failed");
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto denied_management=call("POST","/api/v1/management","operation=configuration.read");
    require(denied_management.starts_with("HTTP/1.1 405"));
    require(denied_management.find("Allow: GET")!=std::string::npos);
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::operator_,Status::active,now)));
    handler=api::account_handler(options,review);grant.clear();session.clear();csrf.clear();
    const auto proved_budget=call("POST","/api/v1/admin/access","actor_id="+actor_id+"&proof=WebAdmin+operator+password!",false);
    require(proved_budget.starts_with("HTTP/1.1 200"));take_secrets(proved_budget);
    for (std::uint32_t i = 0; i < admin::session_request_limit; ++i) {
        require(call("GET", "/api/v1/admin", "", true, false).find("csrf_required") != std::string::npos);
    }
    require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 200"));
    const auto first_request_finished = std::chrono::steady_clock::now();
    const auto budget_grant = grant;
    const auto budget_session = session;
    const auto budget_csrf = csrf;
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const auto second_slot = call("POST","/api/v1/admin/access",
        "actor_id="+target_id+"&proof=WebAdmin+target+password!",false);
    require(second_slot.starts_with("HTTP/1.1 200"));
    take_secrets(second_slot);
    const auto second_grant = grant;
    grant = budget_grant;
    require(call("GET","/api/v1/admin").find("csrf_required")!=std::string::npos);
    const auto second_session = session;
    const auto second_csrf = csrf;
    session = budget_session;
    csrf = budget_csrf;
    for(std::uint32_t i=1;i<admin::session_request_limit;++i){
        require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 200"));
    }
    const auto budget=call("GET","/api/v1/admin");
    require(budget.starts_with("HTTP/1.1 429")&&budget.find("rate_limited")!=std::string::npos);
    grant = second_grant;
    session = second_session;
    csrf = second_csrf;
    require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 200"));
    grant = budget_grant;
    session = budget_session;
    csrf = budget_csrf;
    std::this_thread::sleep_until(first_request_finished + admin::session_request_window);
    require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 200"));
    require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 429"));

    grant = second_grant;
    session = second_session;
    csrf = second_csrf;
    active = repository.update(active, std::get<Account>(active.account.with_access(active.account.role(),Status::disabled,now)));
    require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 403"));
    active = repository.update(active, std::get<Account>(active.account.with_access(active.account.role(),Status::active,now)));
    require(call("GET","/api/v1/admin").starts_with("HTTP/1.1 401"));
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::administrator,Status::active,now)));
    const auto stale_actor=actor;
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::administrator,Status::active,now)));
    bool stale=false;
    try{(void)AccountManagementService(connection).create_account(stale_actor,"WebAdmin operator password!","StaleActorCreate","New account password!",now);}
    catch(const ManagementError& e){stale=e.kind()==ManagementErrorKind::stale;}
    require(stale&&repository.list_after().size()==2);

    handler=api::account_handler(options,review);grant.clear();session.clear();csrf.clear();
    const auto proved_idle=call("POST","/api/v1/admin/access","actor_id="+actor_id+"&proof=WebAdmin+operator+password!",false);
    require(proved_idle.starts_with("HTTP/1.1 200"));take_secrets(proved_idle);
    const std::string configuration_path="/api/v1/management/configuration";
    auto submit_configuration=[&](std::string_view suffix,std::string body,bool bind=true){
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        return call("POST",configuration_path+std::string(suffix),std::move(body),true,bind);
    };
    const auto original=review->read();
    const std::string disable="revision="+original.revision+"&network_idle_timeout=0";
    const auto admin_view=call("GET",configuration_path);
    require(admin_view.starts_with("HTTP/1.1 200")&&admin_view.find("\"schema\":2")!=std::string::npos&&
        admin_view.find("\"can_disable_idle_timeout\":false")!=std::string::npos);
    require(submit_configuration("/write",disable+"&confirm_idle_off=1").find("owner_required")!=std::string::npos);
    require(review->read().revision==original.revision);

    // The same grant is evaluated against the currently stored role on every call.
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::owner,Status::active,now)));
    require(call("GET",configuration_path).find("\"can_disable_idle_timeout\":true")!=std::string::npos);
    require(submit_configuration("",disable).find("\"valid\":true")!=std::string::npos);
    require(submit_configuration("/write",disable+"&confirm_idle_off=1",false).find("csrf_required")!=std::string::npos);
    require(submit_configuration("/write",disable+"&confirm_idle_off=yes").starts_with("HTTP/1.1 400"));
    require(submit_configuration("/write",disable).find("confirmation_required")!=std::string::npos);
    require(review->read().revision==original.revision);

    const auto off_reply=submit_configuration("/write",disable+"&confirm_idle_off=1");
    require(off_reply.starts_with("HTTP/1.1 200")&&off_reply.find("\"restart_required\":true")!=std::string::npos);
    const auto off=review->read();
    require(off.saved[1].value=="0"&&off.active[1].value=="120");
    require(submit_configuration("/write",disable+"&confirm_idle_off=1").starts_with("HTTP/1.1 409"));

    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::administrator,Status::active,now)));
    require(submit_configuration("/write","revision="+off.revision+"&network_idle_timeout=240").starts_with("HTTP/1.1 200"));
    const auto on=review->read();
    const std::string restore="revision="+on.revision;
    require(submit_configuration("/restore",restore+"&confirm_idle_off=1").find("owner_required")!=std::string::npos);
    require(connection.scalar("SELECT outcome FROM dc24h_audit_events WHERE action='configuration.restore' ORDER BY id DESC LIMIT 1")=="failed");
    require(review->read().revision==on.revision);

    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::owner,Status::active,now)));
    require(submit_configuration("/restore",restore).find("confirmation_required")!=std::string::npos);
    require(review->read().revision==on.revision);
    require(submit_configuration("/restore",restore+"&confirm_idle_off=1").starts_with("HTTP/1.1 200"));
    require(review->read().revision==off.revision);
    require(connection.scalar("SELECT outcome FROM dc24h_audit_events WHERE action='configuration.restore' ORDER BY id DESC LIMIT 1")=="succeeded");
    actor=repository.update(actor,std::get<Account>(actor.account.with_access(Role::administrator,Status::active,now)));

    const auto stamp=std::to_string(now);
    for(int index=1;index<=23;++index){
        connection.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at,revision) VALUES (?,'registered','disabled',?,?,1)",
            {std::string("PageFill")+std::to_string(index),stamp,stamp});
    }
    const auto full_last=call("GET","/api/v1/accounts?after=0");
    require(full_last.starts_with("HTTP/1.1 200")&&full_last.find("\"next_after\":null")!=std::string::npos);
    require(repository.list_after().size()==25);
    connection.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at,revision) VALUES ('PageFill24','registered','disabled',?,?,1)",
        {stamp,stamp});
    const auto continued=call("GET","/api/v1/accounts?after=0");
    require(continued.starts_with("HTTP/1.1 200")&&continued.find("\"next_after\":null")==std::string::npos);
    const auto cursor_at=continued.find("\"next_after\":\"");
    require(cursor_at!=std::string::npos);
    const auto cursor=continued.substr(cursor_at+14,continued.find('"',cursor_at+14)-(cursor_at+14));
    const auto tail=call("GET","/api/v1/accounts?after="+cursor);
    require(tail.starts_with("HTTP/1.1 200")&&tail.find("\"next_after\":null")!=std::string::npos&&tail.find("PageFill24")!=std::string::npos);
    connection.execute("DELETE FROM dc24h_accounts WHERE name LIKE 'PageFill%'");
    require(repository.list_after().size()==2);

    // The local HTTP process test continues with these accounts.
    std::cout<<"actor="<<actor.account.id().value()<<" target="<<target.account.id().value()<<'\n';
}
std::string form_encode(std::string_view text) {
    std::string encoded;
    for (unsigned char c : text) {
        if (c == ' ') { encoded += '+'; }
        else if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '!') {
            encoded += static_cast<char>(c);
        } else {
            constexpr char hex[] = "0123456789ABCDEF";
            encoded += '%';
            encoded += hex[c >> 4];
            encoded += hex[c & 15];
        }
    }
    return encoded;
}
void lost_password(const database::Options& options, std::string_view mode, std::uint64_t id, std::uint64_t revision) {
    auto handler = api::stage4_account_handler(options);
    api::Request request;
    request.method = "POST";
    request.target = "/api/v1/admin/access";
    if (mode == "recover") {
        request.body = "action=recover&token=" + std::string(64, 'a') +
            "&password=" + form_encode("WebAdmin recovered password!");
    } else {
        require(mode == "change");
        request.body = "action=change&actor_id=" + std::to_string(id) + "&revision=" + std::to_string(revision) +
            "&proof=" + form_encode("WebAdmin operator password!") + "&password=" + form_encode("WebAdmin changed password!");
    }
    const auto reply = handler(request);
    if (reply.find("outcome_unknown") == std::string::npos) {
        throw std::runtime_error("Lost password COMMIT was not reported as unknown: " + reply);
    }
    require(reply.find("outcome_unknown") != std::string::npos);
    require(reply.find("unavailable") == std::string::npos);
    require(reply.find("proof_refused") == std::string::npos);
    require(reply.find("reset_refused") == std::string::npos);
    require(reply.find("password_refused") == std::string::npos);
}
}
int main(int argc,char* argv[]) {
    try {
        database::Options options;options.enabled=true;
        if(argc==7&&std::string_view(argv[3])=="commit_ack"){
            options.socket=argv[1];options.password_file=argv[2];
            lost_password(options,argv[4],std::stoull(argv[5]),std::stoull(argv[6]));
            return 0;
        }
        if(argc!=3){throw std::runtime_error("Invalid WebAdmin test arguments");}
        options.socket=argv[1];options.password_file=argv[2];run(options);
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
