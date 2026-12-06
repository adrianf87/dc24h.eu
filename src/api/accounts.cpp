#include "dc24h/api/accounts.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/api/webadmin.hpp"
#include "dc24h/admin/access.hpp"
#include "dc24h/admin/core.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/accounts/password_security.hpp"
#include "dc24h/accounts/registration.hpp"
#include "../accounts/registration_internal.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/hublist/registration.hpp"
#include "dc24h/security/roles.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <limits>
#include <map>
#include <pwd.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>

namespace dc24h::api {
namespace {
using namespace accounts;
struct HttpError { unsigned status; const char* key; };
[[noreturn]] void bad() { throw HttpError{400,"invalid_input"}; }
std::uint64_t number(std::string_view text, bool zero = false) {
    std::uint64_t value{};
    auto [end,error] = std::from_chars(text.data(),text.data()+text.size(),value);
    if (error != std::errc{} || end != text.data()+text.size() || std::to_string(value) != text ||
        (!zero && !value) || value > std::uint64_t(std::numeric_limits<std::int64_t>::max())) { bad(); }
    return value;
}
std::string json_string(std::string_view text) {
    std::string value="\"";
    for (char c : text) { if (c=='"' || c=='\\') { value+='\\'; } value+=c; }
    return value+'"'; // Account names are checked UTF-8 without control characters.
}
std::string json(const StoredAccount& stored) {
    const auto& a=stored.account; const auto& t=a.times();
    return "{\"id\":"+json_string(std::to_string(a.id().value()))+",\"name\":"+json_string(a.name().text())+
        ",\"role\":"+json_string(role_key(a.role()))+",\"status\":"+json_string(status_key(a.status()))+
        ",\"revision\":"+json_string(std::to_string(stored.revision))+",\"created_at\":"+std::to_string(t.created_at)+
        ",\"updated_at\":"+std::to_string(t.updated_at)+",\"last_login_at\":"+(t.last_login_at?std::to_string(*t.last_login_at):"null")+"}";
}
struct Fields {
    std::map<std::string,std::string> values;
    ~Fields() { for(auto& [key,value]:values){(void)key;OPENSSL_cleanse(value.data(),value.size());} }
    std::string_view get(const char* name) const { auto it=values.find(name); if(it==values.end()){bad();}return it->second; }
    void exact(std::initializer_list<const char*> keys) const {
        if(values.size()!=keys.size()){bad();}for(auto key:keys){(void)get(key);}
    }
};
int hex(char c) {
    if(c>='0'&&c<='9'){return c-'0';}if(c>='A'&&c<='F'){return c-'A'+10;}if(c>='a'&&c<='f'){return c-'a'+10;}bad();
}
void form(std::string_view body, Fields& fields, std::size_t maximum_fields = 7) {
    if(body.empty()||body.size()>7000){bad();}
    while(!body.empty()) {
        auto end=body.find('&');auto part=body.substr(0,end);auto equal=part.find('=');
        if(equal==std::string_view::npos||equal==0||fields.values.size()>=maximum_fields){bad();}
        std::string key(part.substr(0,equal));
        if(key.find_first_not_of("abcdefghijklmnopqrstuvwxyz_")!=std::string::npos){bad();}
        auto [it,inserted]=fields.values.emplace(std::move(key),std::string{});if(!inserted){bad();}
        auto encoded=part.substr(equal+1);auto& value=it->second;value.reserve(encoded.size());
        for(std::size_t i=0;i<encoded.size();++i){
            char c=encoded[i];if(c=='+'){c=' ';}else if(c=='%'){
                if(i+2>=encoded.size()){bad();}c=static_cast<char>(hex(encoded[i+1])*16+hex(encoded[i+2]));i+=2;
            }
            if(c=='\0'||static_cast<unsigned char>(c)<32||c==127){bad();}value+=c;
        }
        if(value.size()>1024){bad();}
        if(end==std::string_view::npos){break;}body.remove_prefix(end+1);if(body.empty()){bad();}
    }
}
std::string ban_json(const bans::Record& r){
    return "{\"id\":"+json_string(std::to_string(r.id))+",\"kind\":"+json_string(bans::kind_key(r.kind))+",\"subject\":"+json_string(r.subject)+",\"reason\":"+json_string(r.reason)+
        ",\"created_at\":"+std::to_string(r.created_at)+",\"expires_at\":"+(r.expires_at?std::to_string(*r.expires_at):"null")+",\"created_by\":"+json_string(std::to_string(r.created_by))+
        ",\"revoked_at\":"+(r.revoked_at?std::to_string(*r.revoked_at):"null")+",\"revoked_by\":"+(r.revoked_by?json_string(std::to_string(*r.revoked_by)):"null")+",\"revision\":"+json_string(std::to_string(r.revision))+"}";
}
std::string serve_bans(const Request& request,admin::Engine& engine,bool& written){
    std::string_view tail(request.target);tail.remove_prefix(std::string_view("/api/v1/bans").size());
    if(request.method=="GET"){
        std::uint64_t after{};auto filter=bans::Filter::all;
        if(!tail.empty()){
            if(tail.front()!='?'){throw HttpError{404,"not_found"};}tail.remove_prefix(1);if(tail.empty()){bad();}
            if(tail.starts_with("after=")){
                const auto end=tail.find('&');after=number(tail.substr(6,end==std::string_view::npos?end:end-6),true);
                if(end==std::string_view::npos){tail={};}else{tail.remove_prefix(end+1);if(tail.empty()){bad();}}
            }
            if(!tail.empty()){
                if(!tail.starts_with("state=")){bad();}const auto parsed=bans::parse_filter(tail.substr(6));if(!parsed){bad();}filter=*parsed;
            }
        }
        const auto now=bans::Directory::now();const auto rows=engine.bans_list(after,filter,now);
        std::string output="{\"maintenance\":true,\"restart_required\":true,\"observed_at\":"+std::to_string(now)+",\"bans\":[";
        for(const auto& r:rows){if(output.back()!='['){output+=',';}output+=ban_json(r);}
        return response(200,output+"],\"next_after\":"+(rows.size()==bans::Repository::page_size?json_string(std::to_string(rows.back().id)):"null")+"}");
    }
    if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
    Fields fields;form(request.body,fields);admin::Command command;command.time=bans::Directory::now();command.proof=fields.get("proof");command.actor.id=number(fields.get("actor_id"));
    if(tail.empty()){
        const bool duration=fields.values.contains("duration_seconds");
        if(duration){fields.exact({"actor_id","proof","kind","subject","reason","duration_seconds"});}
        else{fields.exact({"actor_id","proof","kind","subject","reason","expires_at"});}
        command.action=admin::Action::ban_create;
        const auto kind=bans::parse_kind(fields.get("kind"));if(!kind){bad();}command.ban_kind=*kind;command.subject=fields.get("subject");command.reason=fields.get("reason");
        if(duration){command.duration_seconds=number(fields.get("duration_seconds"));}
        else if(!fields.get("expires_at").empty()){command.expires_at=static_cast<bans::Timestamp>(number(fields.get("expires_at")));}
    }else{
        if(tail.front()!='/'||!tail.ends_with("/revoke")){throw HttpError{404,"not_found"};}
        fields.exact({"actor_id","proof","revision"});command.action=admin::Action::ban_revoke;
        command.target.id=number(tail.substr(1,tail.size()-8));command.target.revision=number(fields.get("revision"));
    }
    const auto result=engine.execute(command);written=true;
    return response(200,"{\"maintenance\":true,\"restart_required\":true,\"observed_at\":"+std::to_string(bans::Directory::now())+",\"ban\":"+ban_json(std::get<bans::Record>(result))+"}");
}
std::string access_json(const admin::IssuedAccess& issued, accounts::Role role) {
    std::string output = "{\"maintenance\":true,\"restart_required\":true,\"actor\":{\"id\":"+json_string(std::to_string(issued.id))+
        ",\"role\":"+json_string(issued.role)+",\"status\":"+json_string(issued.status)+"},\"expires_in\":600,\"grant\":"+json_string(issued.grant)+
        ",\"session\":"+json_string(issued.session)+",\"csrf\":"+json_string(issued.csrf)+",\"permissions\":[";
    for (const auto& fact : admin::permission_facts(role)) {
        if (output.back() != '[') { output += ','; }
        output += "{\"key\":"+json_string(fact.key)+",\"granted\":"+(fact.granted?"true":"false")+",\"implemented\":"+(fact.implemented?"true":"false")+"}";
    }
    output += "],\"routes\":[";
    for (const auto& route : admin::access_routes) {
        if (output.back() != '[') { output += ','; }
        const bool allowed = admin::catalog_allowed(role, route.permission);
        output += "{\"method\":"+json_string(route.method)+",\"path\":"+json_string(route.path)+",\"permission\":"+json_string(route.permission)+
            ",\"allowed\":"+(allowed?"true":"false")+"}";
    }
    return output+"]}";
}
std::string administration(const admin::Engine& engine) {
    const auto counters=engine.statistics();
    std::string output="{\"maintenance\":true,\"actions\":[";
    for(auto action:admin::action_catalog) {
        if(output.back()!='['){output+=',';}
        const bool owner=action==admin::Action::bootstrap_owner||action==admin::Action::transfer_owner;
        output+="{\"key\":"+json_string(admin::action_key(action))+",\"available\":"+(admin::available(action,engine.origin())?"true":"false")+
            ",\"local_owner_only\":"+(owner?"true":"false")+"}";
    }
    output+="],\"statistics\":{\"attempts\":"+json_string(std::to_string(counters.attempts))+
        ",\"succeeded\":"+json_string(std::to_string(counters.succeeded))+",\"refused\":"+json_string(std::to_string(counters.refused))+
        ",\"unavailable\":"+json_string(std::to_string(counters.unavailable))+",\"outcome_unknown\":"+json_string(std::to_string(counters.outcome_unknown))+"}}";
    return response(200,output);
}
std::string management_json(accounts::Role role) {
    struct Area { const char* key; const char* permission; bool implemented; };
    constexpr Area areas[]={
        {"accounts","accounts.manage",true},
        {"roles","roles.manage",true},
        {"bans","users.ban+blocks.manage",true},
        {"configuration","configuration.manage",true},
        {"hub","hub.manage",true},
    };
    std::string output="{\"schema\":2,\"maintenance\":true,\"restart_required\":true,\"areas\":[";
    for(const auto& area:areas){
        if(output.back()!='['){output+=',';}
        const bool allowed=admin::catalog_allowed(role,area.permission);
        output+="{\"key\":"+json_string(area.key)+",\"permission\":"+json_string(area.permission)+
            ",\"allowed\":"+(allowed?"true":"false")+",\"implemented\":"+(area.implemented?"true":"false")+"}";
    }
    return response(200,output+"]}");
}
std::string configuration_review_json(const configuration::ReviewSnapshot& snapshot, Role role) {
    auto fields = [&](const configuration::ReviewOptions& options) {
        std::string result = "{";
        for (const auto& option : options) {
            if (result.size() > 1) { result += ','; }
            result += json_string(option.key) + ':' + json_string(option.value);
        }
        return result + '}';
    };
    return "{\"schema\":2,\"maintenance\":true,\"read_only\":true,\"restart_required\":true,"
        "\"active_scope\":\"maintenance_process\",\"hub_active_available\":false,\"revision\":" +
        json_string(snapshot.revision) + ",\"matches_active\":" + (snapshot.matches_active ? "true" : "false") +
        ",\"can_disable_idle_timeout\":" + (role == Role::owner ? "true" : "false") +
        ",\"saved\":" + fields(snapshot.saved) + ",\"active\":" + fields(snapshot.active) + '}';
}
std::string_view configuration_revision(const Fields& fields) {
    const auto revision = fields.get("revision");
    if (revision.size() != 64 || revision.find_first_not_of("0123456789abcdef") != std::string_view::npos) { bad(); }
    return revision;
}
std::vector<std::pair<std::string,std::string>> configuration_changes(const Fields& fields) {
    if (fields.values.size() < 2 || fields.values.size() > 5) { bad(); }
    std::vector<std::pair<std::string,std::string>> changes;
    for (const auto& [key,value] : fields.values) {
        if (key == "revision") { continue; }
        if (key != "network_max_connections" && key != "network_idle_timeout" &&
            key != "logging_level" && key != "general_language") { bad(); }
        changes.emplace_back(key,value);
    }
    return changes;
}
std::string configuration_review_request(const Request& request, const configuration::Review& review, Role role) {
    if (request.method == "GET") {
        return response(200, configuration_review_json(review.read(), role));
    }
    if (request.method != "POST") { return response(405, "{\"error\":\"method_not_allowed\"}", false, "GET, POST"); }
    Fields fields;
    form(request.body, fields);
    const auto revision = configuration_revision(fields);
    const bool valid = review.validate_candidate(revision, configuration_changes(fields));
    return response(200, valid ? "{\"valid\":true,\"written\":false,\"restart_required\":true}" :
        "{\"valid\":false,\"written\":false,\"restart_required\":true}");
}
std::string configuration_write_request(const Request& request, const configuration::Review& review,
    const database::Options& database_options, std::uint64_t actor, Role role, bool& written) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    const bool restoring = request.target == "/api/v1/management/configuration/restore";
    Fields fields;form(request.body, fields);
    const auto revision = configuration_revision(fields);
    const auto confirmation = fields.values.extract("confirm_idle_off");
    if (!confirmation.empty() && confirmation.mapped() != "1") { bad(); }
    using configuration::IdleDisableAuthorization;
    auto idle_disable = IdleDisableAuthorization::forbidden;
    if (role == Role::owner) {
        idle_disable = confirmation.empty() ? IdleDisableAuthorization::confirmation_required : IdleDisableAuthorization::confirmed;
    }
    std::vector<std::pair<std::string,std::string>> changes;
    if (restoring) { fields.exact({"revision"}); }
    else {
        changes = configuration_changes(fields);
        if (!review.validate_candidate(revision,changes)) { throw HttpError{422,"invalid_configuration"}; }
    }
    database::Connection connection(database_options);
    audit::Repository audit(connection);
    const auto timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto entry = audit.begin_configuration(restoring ? "configuration.restore" : "configuration.write", actor,timestamp);
    std::string new_revision;
    try {
        new_revision = restoring ? review.restore_backup(revision,idle_disable) : review.write_candidate(revision,changes,idle_disable);
    } catch (const configuration::WriteOutcomeUnknown&) {
        // Durable 'started' audit entry tells operators that recovery may be needed.
        throw;
    } catch (...) {
        try { audit.finish_configuration(entry,actor,false); }
        catch (...) { throw configuration::WriteOutcomeUnknown(); }
        throw;
    }
    written = true; // A later audit failure must never imply that the INI stayed unchanged.
    audit.finish_configuration(entry,actor,true);
    return response(200,"{\"written\":true,\"restart_required\":true,\"revision\":"+
        json_string(new_revision)+",\"backup_available\":true}");
}

// Only the separate maintenance API can reach this fixed local controller.
// Verify its kernel peer credentials; never trust a browser-selected socket.
std::string controller_action(std::string_view command) {
    // A hub worker (or root-running development API) cannot impersonate the
    // independently provisioned maintenance service to control its own unit.
    const auto* process=::getpwuid(::geteuid());
    if(!process||std::string_view(process->pw_name)!="dc24h-maintenance"||::geteuid()==0)
        throw HttpError{503,"service_unavailable"};
    const auto* identity=::getpwnam("dc24h-control");
    if(!identity||identity->pw_uid==0){throw HttpError{503,"service_unavailable"};}
    const uid_t expected=identity->pw_uid;
    const int fd=::socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0){throw HttpError{503,"service_unavailable"};}
    struct Close { int fd; ~Close(){(void)::close(fd);} } close{fd};
    const bool read_only=command=="STATUS";
    const timeval timeout{read_only?4L:28L,0};
    (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    (void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    sockaddr_un address{};address.sun_family=AF_UNIX;
    constexpr char path[]="/run/dc24h-control/status.sock";
    static_assert(sizeof(path)<sizeof(address.sun_path));
    std::memcpy(address.sun_path,path,sizeof(path));
    if(::connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))!=0)
        throw HttpError{503,"service_unavailable"};
    struct ucred peer{};socklen_t length=sizeof(peer);
    if(::getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&length)!=0||length!=sizeof(peer)||peer.uid!=expected)
        throw HttpError{503,"service_unavailable"};
    // Scope writes to the renamed unit. A Twilight controller rejects this
    // command format even if its old socket is still present during cutover.
    const std::string message=std::string(command)+(read_only?"\n":" dc24h.service\n");
    if(::send(fd,message.data(),message.size(),MSG_NOSIGNAL)!=static_cast<ssize_t>(message.size()))
        throw HttpError{503,read_only?"service_unavailable":"outcome_unknown"};
    std::string result;
    char text[512]{};
    while(result.size()<sizeof(text)) {
        const auto count=::recv(fd,text,sizeof(text)-result.size(),0);
        if(count<=0)throw HttpError{503,read_only?"service_unavailable":"outcome_unknown"};
        result.append(text,static_cast<std::size_t>(count));
        if(result.ends_with('\n'))break;
    }
    if(!result.ends_with('\n')||result.find('\0')!=std::string::npos||
       result.size()==sizeof(text))throw HttpError{503,read_only?"service_unavailable":"outcome_unknown"};
    return result;
}

std::string hub_status_request(const Request& request) {
    if(request.method!="GET")throw HttpError{405,"method_not_allowed"};
    if(!request.body.empty())throw HttpError{400,"bad_request"};
    auto result=controller_action("STATUS");
    // The fixed, peer-verified controller is the only source of service state.
    // Reject unexpected wire output rather than reflecting it to a browser.
    if(!result.starts_with("{\"schema\":1,\"available\":") ||
       (result.find("\"unit\":\"dc24h.service\"")==std::string::npos &&
        result.find("\"available\":false")==std::string::npos) ||
       result.find('\r')!=std::string::npos)
        throw HttpError{503,"service_unavailable"};
    return response(200,result);
}

std::string hub_action_request(const Request& request,const database::Options& options,
    std::uint64_t actor,bool& written) {
    if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
    const std::string_view prefix="/api/v1/management/hub/";
    const auto operation=std::string_view(request.target).substr(prefix.size());
    if(operation!="start"&&operation!="stop"&&operation!="restart"){bad();}
    const std::string upper=operation=="start"?"START":operation=="stop"?"STOP":"RESTART";
    Fields fields;form(request.body,fields);fields.exact({"confirm"});
    if(fields.get("confirm")!=upper){throw HttpError{400,"confirmation_required"};}
    database::Connection connection(options);
    audit::Repository audit(connection);
    const auto timestamp=std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto event=audit.begin_service("hub."+std::string(operation),actor,timestamp);
    std::string result;
    try{result=controller_action(upper);}
    catch(const HttpError& error){
        if(std::string_view(error.key)!="service_unavailable")throw HttpError{503,"outcome_unknown"};
        // Identity, connection or peer verification failed before sending a
        // command. This is a definite failure, not an ambiguous systemd action.
        try{audit.finish_service(event,actor,false);}
        catch(...){throw HttpError{503,"outcome_unknown"};}
        throw;
    }
    catch(...){throw HttpError{503,"outcome_unknown"};} // Unknown after delivery; preserve started audit intent.
    if(result=="ERROR outcome_unknown\n")throw HttpError{503,"outcome_unknown"};
    const bool succeeded=result==(operation=="stop"?"OK inactive\n":"OK active\n");
    const bool conflict=result=="ERROR already_active\n"||result=="ERROR already_inactive\n"||result=="ERROR busy\n";
    const bool failure=conflict||result=="ERROR unavailable\n"||result=="ERROR action_failed\n"||
        result=="ERROR unauthorized\n"||result=="ERROR unsupported_request\n";
    if(!succeeded&&!failure)throw HttpError{503,"outcome_unknown"};
    try{audit.finish_service(event,actor,succeeded);}
    catch(...){throw HttpError{503,"outcome_unknown"};}
    if(!succeeded)throw HttpError{conflict?409u:503u,"service_refused"};
    written=true;
    return response(200,"{\"operation\":"+json_string(operation)+",\"outcome\":\"succeeded\",\"active_state\":"+
        json_string(operation=="stop"?"inactive":"active")+"}");
}
void management_contract(accounts::Role role, std::string_view body) {
    Fields fields;form(body,fields);fields.exact({"operation"});
    const auto operation=fields.get("operation");
    const char* permission=nullptr;
    if(operation=="configuration.read"||operation=="configuration.validate"||operation=="configuration.write"||operation=="configuration.restore"){
        permission="configuration.manage";
    }else if(operation=="hub.status"||operation=="hub.start"||operation=="hub.stop"||operation=="hub.restart"){
        permission="hub.manage";
    }else{bad();}
    if(!admin::catalog_allowed(role,permission)){throw admin::Error(admin::ErrorKind::forbidden);}
    // Legacy authorization-only contract; actual operations use separately gated
    // exact routes. Never open a file or spawn a process here.
    throw HttpError{501,"not_implemented"};
}
std::string audit_page(const std::vector<audit::Event>& rows) {
    std::string output="{\"maintenance\":true,\"restart_required\":true,\"events\":[";
    for(const auto& event:rows){
        if(output.back()!='['){output+=',';}
        output+="{\"id\":"+json_string(std::to_string(event.id))+",\"occurred_at\":"+std::to_string(event.occurred_at)+
            ",\"action\":"+json_string(event.action)+",\"actor_id\":"+json_string(std::to_string(event.actor_id))+
            ",\"target_kind\":"+json_string(event.target_kind)+",\"target_id\":"+json_string(std::to_string(event.target_id))+
            ",\"outcome\":"+json_string(event.outcome)+"}";
    }
    return response(200,output+"],\"next_after\":"+(rows.size()==audit::page_size?json_string(std::to_string(rows.back().id)):"null")+"}");
}
std::string serve(const Request& request,admin::Engine& engine,bool& written) {
    if(request.target=="/api/v1/audit"){
        if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
        Fields fields;form(request.body,fields);fields.exact({"actor_id","proof","after"});
        return audit_page(engine.audit_list(number(fields.get("actor_id")),fields.get("proof"),number(fields.get("after"),true)));
    }
    if(request.target.starts_with("/api/v1/bans")){return serve_bans(request,engine,written);}
    if(request.target=="/api/v1/admin") {
        if(request.method!="GET"){throw HttpError{405,"method_not_allowed"};}
        return administration(engine);
    }
    if(!request.target.starts_with("/api/v1/accounts")){throw HttpError{404,"not_found"};}
    constexpr std::string_view root="/api/v1/accounts";
    std::string_view tail(request.target);tail.remove_prefix(root.size());
    if(request.method!="GET"&&request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
    std::uint64_t after=0; bool staff = false;
    if(request.method=="GET"&&tail.starts_with("?after=")){after=number(tail.substr(7),true);tail={};}
    if(request.method=="GET"&&tail.starts_with("?staff_after=")){after=number(tail.substr(13),true);tail={};staff=true;}
    if(!tail.empty()&&tail.front()!='/'){throw HttpError{404,"not_found"};}
    if(request.method=="GET") {
        if(tail.empty()) {
            const auto page=engine.list(after,staff);std::string output="{\"accounts\":[";
            for(const auto& value:page){if(output.back()!='['){output+=',';}output+=json(value);}
            return response(200,output+"],\"maintenance\":true,\"staff_only\":"+(staff?"true":"false")+",\"next_after\":"+
                (page.size()==25?json_string(std::to_string(page.back().account.id().value())):"null")+"}");
        }
        return response(200,"{\"account\":"+json(engine.account(number(tail.substr(1))))+",\"maintenance\":true}");
    }
    Fields fields;form(request.body,fields);
    const auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    admin::Command command;command.time=now;command.proof=fields.get("proof");
    if(tail.empty()) {
        fields.exact({"actor_id","proof","name","password"});
        command.action=admin::Action::create;command.actor.id=number(fields.get("actor_id"));
        command.name=fields.get("name");command.password=fields.get("password");
    } else {
        tail.remove_prefix(1);const auto slash=tail.find('/');if(slash==std::string_view::npos){bad();}
        command.target.id=number(tail.substr(0,slash));const auto action=tail.substr(slash+1);
        const auto parsed=admin::parse_action("accounts."+std::string(action));
        if(!parsed||*parsed==admin::Action::create){throw HttpError{404,"not_found"};}command.action=*parsed;
        if(action=="password"){fields.exact({"revision","proof","password"});}
        else if(action=="reset"){fields.exact({"revision","actor_id","proof","password"});}
        else if(action=="role"){fields.exact({"revision","actor_id","proof","role"});}
        else{fields.exact({"revision","actor_id","proof"});}
        command.target.revision=number(fields.get("revision"));
        if(action!="password"){command.actor.id=number(fields.get("actor_id"));}
        if(action=="password"||action=="reset"){command.password=fields.get("password");}
        if(action=="role"){const auto role=parse_role(fields.get("role"));if(!role){bad();}command.role=*role;}
    }
    const auto result=engine.execute(command);written=true;const auto& updated=std::get<StoredAccount>(result);
    return response(200,"{\"account\":"+json(updated)+",\"maintenance\":true}");
}

struct Stage4Actor {
    admin::AccountRef account;
    accounts::Role role;
};

std::int64_t stage4_now() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

Stage4Actor stage4_actor(database::Connection& connection, std::string_view digest, std::int64_t now, bool staff_only = true) {
    if (digest.size() != 64 || digest.find_first_not_of("0123456789abcdef") != std::string_view::npos) { bad(); }
    const auto result = connection.query(
        "SELECT a.id,a.revision,a.role FROM dc24h_sessions s JOIN dc24h_accounts a ON a.id=s.account_id "
        "JOIN dc24h_emails e ON e.account_id=a.id WHERE s.token=UNHEX(?) AND a.status='active' "
        "AND a.revision=s.revision AND e.verified_at IS NOT NULL AND s.seen_at<=? AND s.expires_at>?",
        {std::string(digest), now, now}, {1,3,32,128});
    if (result.rows.empty()) { throw HttpError{401,"unauthorized"}; }
    const auto& row = result.rows.front();
    if (!row[0] || !row[1] || !row[2]) { throw HttpError{503,"unavailable"}; }
    const auto role = parse_role(*row[2]);
    if (!role || !account_role(*role) || *role == Role::pinger ||
        (staff_only && *role != Role::owner && *role != Role::administrator)) {
        throw HttpError{403,"forbidden"};
    }
    return {{number(*row[0]), number(*row[1])}, *role};
}

std::string session_idle_seconds(database::Connection& connection) {
    const auto value = connection.scalar("SELECT session_idle_seconds FROM dc24h_webadmin_settings WHERE id=1");
    if (!value || number(*value) > max_session_idle_seconds) { throw HttpError{503,"unavailable"}; }
    return *value;
}

void set_session_idle_seconds(database::Connection& connection, std::uint64_t actor, std::string_view value) {
    const auto seconds = number(value);
    if (seconds > max_session_idle_seconds) { bad(); }
    audit::Repository audit(connection);
    audit.require_schema();
    auto transaction = connection.transaction();
    const auto previous = connection.scalar(
        "SELECT session_idle_seconds FROM dc24h_webadmin_settings WHERE id=1 FOR UPDATE");
    if (!previous) { throw HttpError{503,"unavailable"}; }
    if (number(*previous) != seconds) {
        const auto now = stage4_now();
        (void)connection.execute_prepared("UPDATE dc24h_webadmin_settings SET session_idle_seconds=? WHERE id=1", {seconds});
        // Expire existing sessions according to their last activity. Sessions
        // that already expired keep their deadline even when the limit rises.
        (void)connection.execute_prepared(
            "UPDATE dc24h_sessions SET expires_at=seen_at+? WHERE seen_at<=? AND expires_at>?",
            {seconds * 1000, now, now});
        audit.append_in_transaction("configuration.write", actor, "configuration", 1, now / 1000);
    }
    transaction.commit();
}

std::string root_control(std::string_view path, std::string_view message, long seconds,
    const char* unavailable, const char* failure, bool optional = false) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { throw HttpError{503,unavailable}; }
    struct Close { int fd; ~Close() { (void)::close(fd); } } close{fd};
    const timeval timeout{seconds, 0};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) { throw HttpError{503,unavailable}; }
    std::memcpy(address.sun_path, path.data(), path.size());
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        throw HttpError{503,unavailable};
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        if (optional && (errno == ENOENT || errno == EACCES)) { return {}; }
        throw HttpError{503,unavailable};
    }
    struct ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || size != sizeof(peer) || peer.uid != 0) {
        throw HttpError{503,unavailable};
    }
    if (::send(fd, message.data(), message.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(message.size()) ||
        ::shutdown(fd, SHUT_WR) != 0) {
        throw HttpError{503,failure};
    }
    std::string result;
    char buffer[4096];
    while (result.size() < sizeof(buffer)) {
        const auto count = ::recv(fd, buffer, sizeof(buffer) - result.size(), 0);
        if (count <= 0) { throw HttpError{503,failure}; }
        result.append(buffer, static_cast<std::size_t>(count));
        if (result.ends_with('\n')) { break; }
    }
    if (!result.starts_with('{') || !result.ends_with("}\n") ||
        result.find_first_of("\r\n\0", 0, 3) != result.size() - 1) {
        throw HttpError{503,failure};
    }
    return result;
}

std::string tls_controller(std::string_view operation, std::uint64_t actor) {
    const auto failure = operation == "enable" || operation == "disable" ? "outcome_unknown" : "tls_unavailable";
    const auto result = root_control("/run/dc24h-tls-control.sock", std::string(operation) + " " +
        std::to_string(actor) + "\n", 18, "tls_unavailable", failure);
    if (!result.starts_with("{\"schema\":1,\"configured\":")) { throw HttpError{503,failure}; }
    return result;
}

std::string stage4_tls_renewal(const Request& request, const database::Options& options) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    Fields fields;
    form(request.body, fields);
    const auto operation = fields.get("operation");
    const bool mutation = operation == "enable" || operation == "disable";
    if (!mutation && operation != "status" && operation != "check") { bad(); }
    fields.exact({"operation","session_digest"});
    database::Connection connection(options);
    const auto actor = stage4_actor(connection, fields.get("session_digest"), stage4_now());
    if (mutation && actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
    return response(200, tls_controller(operation, actor.account.id));
}

std::string certificate_control(std::string_view message, bool mutation) {
    const auto failure = mutation ? "outcome_unknown" : "certificates_unavailable";
    auto result = root_control("/run/dc24h-service/certificates.sock", message, 3, "certificates_unavailable",
        failure, !mutation);
    if (result.empty()) { return "{\"hub\":null,\"webadmin\":null}"; }
    if (result == "{\"error\":\"invalid_certificate\"}\n") { throw HttpError{400,"invalid_certificate"}; }
    if (result == "{\"error\":\"invalid_input\"}\n") { bad(); }
    if (!result.starts_with("{\"hub\":")) { throw HttpError{503,failure}; }
    return result;
}

constexpr std::string_view lineage_prefix = "/etc/letsencrypt/live/";
bool valid_lineage(std::string_view directory) {
    return directory.starts_with(lineage_prefix) && directory.size() > lineage_prefix.size() &&
        directory.size() <= lineage_prefix.size() + 255 && directory.substr(lineage_prefix.size()).find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == std::string_view::npos;
}

void validate_certificate_selection(std::string_view target, std::string_view mode, std::string_view directory) {
    if (target != "hub" && target != "webadmin") { bad(); }
    if (mode == "letsencrypt") {
        if (!valid_lineage(directory)) { bad(); }
    } else if (mode != "custom" || !directory.empty()) { bad(); }
}

std::string select_certificate(database::Connection& connection, std::uint64_t actor, std::int64_t at,
    std::string_view target, std::string_view mode, std::string_view directory) {
    audit::Repository audit(connection);
    const auto event = audit.begin_configuration("configuration.write", actor, at / 1000);
    std::string result;
    try {
        result = certificate_control("select " + std::string(target) + " " + std::string(mode) + " " +
            std::string(directory) + "\n", true);
    } catch (const HttpError& error) {
        if (std::string_view(error.key) != "outcome_unknown") {
            audit.finish_configuration(event, actor, false);
        }
        throw;
    }
    try { audit.finish_configuration(event, actor, true); }
    catch (...) { throw HttpError{503,"outcome_unknown"}; }
    return result;
}

std::string stage4_certificate_selection(const Fields& fields, database::Connection& connection,
    const Stage4Actor& actor) {
    fields.exact({"operation","session_digest","target","mode","directory"});
    if (actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
    const auto target = fields.get("target");
    const auto mode = fields.get("mode");
    const auto directory = fields.get("directory");
    validate_certificate_selection(target, mode, directory);

    return response(200, select_certificate(connection, actor.account.id, stage4_now(), target, mode, directory));
}

std::string_view host_string(std::string_view json, std::string_view prefix) {
    const auto start = json.find(prefix);
    if (start == std::string_view::npos) { return {}; }
    json.remove_prefix(start + prefix.size());
    const auto end = json.find('"');
    return end == std::string_view::npos ? std::string_view{} : json.substr(0, end);
}

std::string webadmin_host_settings(database::Connection& connection, std::uint64_t actor, std::string_view key) {
    std::string result = "{\"settings\":[";
    const auto append = [&](std::string_view name, std::string_view value) {
        if (!result.ends_with('[')) { result += ','; }
        result += json_string(std::string(name) + '=' + std::string(value));
    };
    if (key.empty() || key == session_idle_setting) {
        try { append(session_idle_setting, session_idle_seconds(connection)); }
        catch (...) { if (!key.empty()) { throw; } }
    }
    if (key.empty() || key == certificate_settings[0] || key == certificate_settings[1]) {
        try {
            const auto certificates = certificate_control("status\n", false);
            for (const auto name : certificate_settings) {
                if (!key.empty() && key != name) { continue; }
                const auto target = name.substr(std::string_view("certificates.").size());
                const auto prefix = '"' + std::string(target) + "\":{";
                const auto start = certificates.find(prefix);
                if (start == std::string::npos) { continue; }
                auto selection = std::string_view(certificates).substr(start + prefix.size());
                selection = selection.substr(0, selection.find('}'));
                const auto mode = host_string(selection, "\"mode\":\"");
                const auto directory = host_string(selection, "\"directory\":\"");
                if (mode == "custom") { append(name, mode); }
                else if (mode == "letsencrypt" && valid_lineage(directory)) {
                    append(name, std::string(mode) + ' ' + std::string(directory));
                }
            }
        } catch (const HttpError&) {
            if (!key.empty()) { throw; }
        }
    }
    if (key.empty() || key == tls_renewal_setting) {
        try {
            const auto renewal = tls_controller("status", actor);
            if (renewal.starts_with("{\"schema\":1,\"configured\":true,")) {
                const auto schedule = host_string(renewal, "\"schedule\":\"");
                if (schedule == "active" || schedule == "disabled" || schedule == "inconsistent") {
                    append(tls_renewal_setting, schedule == "active" ? "on" : "off");
                }
            }
        } catch (const HttpError&) {
            if (!key.empty()) { throw; }
        }
    }
    return result + "]}";
}

std::string webadmin_host(const Request& request, const database::Options& options) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    Fields fields;
    form(request.body, fields);
    const auto operation = fields.get("operation");
    const auto key = fields.get("key");
    const bool writing = operation == "set";
    if (writing) { fields.exact({"operation", "actor_id", "key", "value"}); }
    else {
        fields.exact({"operation", "actor_id", "key"});
        if (operation != "get") { bad(); }
    }
    const bool certificate = key == certificate_settings[0] || key == certificate_settings[1];
    if (!certificate && key != tls_renewal_setting && key != session_idle_setting && (writing || !key.empty())) { bad(); }
    const auto actor = number(fields.get("actor_id"));
    database::Connection connection(options);
    if (!active_hub_owner(connection, *AccountId::from_value(actor))) { throw HttpError{403,"forbidden"}; }
    if (!writing) { return response(200, webadmin_host_settings(connection, actor, key)); }

    const auto value = fields.get("value");
    if (key == session_idle_setting) {
        set_session_idle_seconds(connection, actor, value);
    } else if (certificate) {
        const auto target = key.substr(std::string_view("certificates.").size());
        const auto separator = value.find(' ');
        const auto mode = value.substr(0, separator);
        const auto directory = separator == std::string_view::npos ? std::string_view{} : value.substr(separator + 1);
        validate_certificate_selection(target, mode, directory);
        (void)select_certificate(connection, actor, stage4_now(), target, mode, directory);
    } else {
        if (value != "on" && value != "off") { bad(); }
        const auto renewal = tls_controller(value == "on" ? "enable" : "disable", actor);
        if (!renewal.ends_with(",\"request_error\":null}\n")) { throw HttpError{409,"renewal_refused"}; }
        if (host_string(renewal, "\"schedule\":\"") != (value == "on" ? "active" : "disabled")) {
            throw HttpError{503,"outcome_unknown"};
        }
    }
    return response(200, "{\"saved\":true}");
}

std::string stage4_admin(const Request& request, const database::Options& options, admin::Engine& engine) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    Fields fields;
    form(request.body, fields);
    const auto operation = fields.get("operation");
    database::Connection connection(options);
    const auto now = stage4_now();
    const auto actor = stage4_actor(connection, fields.get("session_digest"), now, operation != "accounts.password");
    if (operation == "maxminddb.status" || operation == "maxminddb.install") {
        fields.exact({"operation","session_digest"});
        if (operation == "maxminddb.install" && actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
        return response(200, "{\"authorized\":true}");
    }
    if (operation == "certificates.status") {
        fields.exact({"operation","session_digest"});
        return response(200, certificate_control("status\n", false));
    }
    if (operation == "certificates.set") { return stage4_certificate_selection(fields, connection, actor); }
    const auto require = [&](security::Permission permission) {
        if (!security::allows(actor.role, permission)) { throw HttpError{403,"forbidden"}; }
    };
    if (operation == "session.idle.get" || operation == "session.idle.set") {
        require(security::Permission::manage_configuration);
        if (operation == "session.idle.set") {
            fields.exact({"operation","session_digest","seconds"});
            set_session_idle_seconds(connection, actor.account.id, fields.get("seconds"));
        } else {
            fields.exact({"operation","session_digest"});
        }
        return response(200, "{\"seconds\":" + session_idle_seconds(connection) + "}");
    }
    if (operation == "accounts.password") {
        require(security::Permission::change_own_password);
        fields.exact({"operation","session_digest","password"});
        admin::Command command;
        command.action = admin::Action::password;
        command.target = actor.account;
        command.password = fields.get("password");
        command.time = now / 1000;
        (void)engine.execute(command);
        return response(200, "{\"changed\":true}");
    }
    if (operation == "management" || operation == "admin") {
        fields.exact({"operation","session_digest"});
        return operation == "management" ? management_json(actor.role) : administration(engine);
    }
    if (operation == "audit.list") {
        require(security::Permission::read_audit);
        fields.exact({"operation","session_digest","after"});
        return audit_page(engine.audit_list(actor.account.id, {},
            number(fields.get("after"),true), actor.account.revision));
    }
    if (operation == "accounts.list" || operation == "accounts.staff" || operation == "accounts.detail" || operation == "bans.list") {
        Request read;
        read.method = "GET";
        bool written = false;
        if (operation == "bans.list") {
            require(security::Permission::ban_users);
            fields.exact({"operation","session_digest","after","state"});
            const auto state = fields.get("state");
            if (!bans::parse_filter(state)) { bad(); }
            read.target = "/api/v1/bans?after=" + std::to_string(number(fields.get("after"),true)) + "&state=" + std::string(state);
        } else {
            require(security::Permission::manage_accounts);
            if (operation == "accounts.detail") {
                fields.exact({"operation","session_digest","id"});
                read.target = "/api/v1/accounts/" + std::to_string(number(fields.get("id")));
            } else {
                fields.exact({"operation","session_digest","after"});
                read.target = operation == "accounts.staff" ? "/api/v1/accounts?staff_after=" : "/api/v1/accounts?after=";
                read.target += std::to_string(number(fields.get("after"),true));
            }
        }
        return serve(read, engine, written);
    }

    const auto action = admin::parse_action(operation);
    if (!action || *action == admin::Action::password || !admin::available(*action, engine.origin())) {
        throw HttpError{404,"not_found"};
    }
    admin::Command command;
    command.action = *action;
    command.actor = actor.account;
    command.time = now / 1000;
    if (*action == admin::Action::ban_create || *action == admin::Action::ban_revoke) {
        require(security::Permission::ban_users);
        require(security::Permission::manage_blocks);
        if (*action == admin::Action::ban_create) {
            fields.exact({"operation","session_digest","kind","subject","reason","expiry"});
            const auto kind = bans::parse_kind(fields.get("kind"));
            if (!kind) { bad(); }
            command.ban_kind = *kind;
            command.subject = fields.get("subject");
            command.reason = fields.get("reason");
            const auto expiry = fields.get("expiry");
            if (expiry.starts_with("duration:")) { command.duration_seconds = number(expiry.substr(9)); }
            else if (expiry.starts_with("until:")) { command.expires_at = static_cast<bans::Timestamp>(number(expiry.substr(6))); }
            else if (expiry != "permanent") { bad(); }
        } else {
            fields.exact({"operation","session_digest","id","revision"});
            command.target = {number(fields.get("id")),number(fields.get("revision"))};
        }
        const auto result = engine.execute(command);
        return response(200,"{\"maintenance\":true,\"restart_required\":true,\"ban\":"+ban_json(std::get<bans::Record>(result))+"}");
    }
    require(security::Permission::manage_accounts);
    if (*action == admin::Action::create) {
        fields.exact({"operation","session_digest","name","password"});
        command.name = fields.get("name");
        command.password = fields.get("password");
    } else {
        command.target = {number(fields.get("id")), number(fields.get("revision"))};
        if (*action == admin::Action::reset) {
            fields.exact({"operation","session_digest","id","revision","password"});
            command.password = fields.get("password");
        } else if (*action == admin::Action::role) {
            require(security::Permission::manage_roles);
            fields.exact({"operation","session_digest","id","revision","role"});
            const auto role = parse_role(fields.get("role"));
            if (!role || *role == Role::owner || !account_role(*role)) { bad(); }
            command.role = *role;
        } else {
            fields.exact({"operation","session_digest","id","revision"});
        }
    }
    const auto result = engine.execute(command);
    return response(200,"{\"account\":"+json(std::get<StoredAccount>(result))+",\"maintenance\":true}");
}
}
AccountHandler account_handler(database::Options options, std::shared_ptr<const configuration::Review> review) {
    admin::AccessGate gate(options);
    return [engine=admin::Engine(options,admin::Origin::maintenance_api),audit_options=std::move(options),gate=std::move(gate),review=std::move(review),next=std::chrono::steady_clock::time_point{}](const Request& request) mutable {
        bool written=false;
        try {
            if(request.method=="POST") {
                const auto now=std::chrono::steady_clock::now();if(now<next){throw HttpError{429,"rate_limited"};}
                next=now+std::chrono::seconds(1);
            }
            if(request.target=="/api/v1/admin/access") {
                if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
                Fields fields;form(request.body,fields);
                std::uint64_t actor_id{};
                if(fields.values.contains("account_name")) {
                    fields.exact({"account_name","proof"});
                    auto name=AccountName::create(fields.get("account_name"));
                    if(!name){bad();}
                    database::Connection connection(audit_options);
                    auto named=AccountRepository(connection).find_by_name(*name);
                    // Never reveal whether an unknown name or non-staff account
                    // exists. Password proof follows in AccessGate::issue.
                    if(!named || (named->account.role()!=Role::owner &&
                                    named->account.role()!=Role::administrator)) {
                        throw admin::Error(admin::ErrorKind::forbidden);
                    }
                    actor_id=named->account.id().value();
                } else {
                    fields.exact({"actor_id","proof"});
                    actor_id=number(fields.get("actor_id"));
                }
                auto issued=gate.issue(actor_id,fields.get("proof"));
                const auto role=parse_role(issued.role);if(!role){throw HttpError{503,"account_unavailable"};}
                std::string body=access_json(issued, *role);
                OPENSSL_cleanse(issued.grant.data(),issued.grant.size());issued.grant.clear();
                OPENSSL_cleanse(issued.csrf.data(),issued.csrf.size());issued.csrf.clear();
                OPENSSL_cleanse(issued.session.data(),issued.session.size());issued.session.clear();
                auto http=response(200,body);OPENSSL_cleanse(body.data(),body.size());
                return http;
            }
            if(request.admin_grant.empty()){throw HttpError{401,"admin_grant_required"};}
            switch(gate.authorize(request.admin_grant,request.method,request.target,request.admin_session,request.admin_csrf)) {
            case admin::GrantCheck::accepted: break;
            case admin::GrantCheck::missing: throw HttpError{401,"admin_grant_required"};
            case admin::GrantCheck::forbidden: throw admin::Error(admin::ErrorKind::forbidden);
            case admin::GrantCheck::not_found: throw admin::Error(admin::ErrorKind::not_found);
            case admin::GrantCheck::unavailable: throw admin::Error(admin::ErrorKind::unavailable);
            case admin::GrantCheck::outcome_unknown: throw admin::Error(admin::ErrorKind::outcome_unknown);
            case admin::GrantCheck::csrf_required: throw HttpError{403,"csrf_required"};
            case admin::GrantCheck::rate_limited: throw HttpError{429,"rate_limited"};
            }
            if(request.target=="/api/v1/management/configuration" || request.target=="/api/v1/management/configuration/write" ||
               request.target=="/api/v1/management/configuration/restore") {
                if (!review) { throw HttpError{501,"not_implemented"}; }
                const auto role=gate.actor_role(request.admin_grant);
                if (!role || !admin::catalog_allowed(*role,"configuration.manage")) {
                    throw admin::Error(admin::ErrorKind::forbidden);
                }
                if (request.target=="/api/v1/management/configuration") {
                    return configuration_review_request(request,*review,*role);
                }
                const auto actor=gate.authorized_actor(request.admin_grant);
                if (!actor) { throw admin::Error(admin::ErrorKind::forbidden); }
                return configuration_write_request(request,*review,audit_options,*actor,*role,written);
            }
            if(request.target=="/api/v1/management/hub/status") {
                return hub_status_request(request);
            }
            if(request.target=="/api/v1/management/hub/start"||
               request.target=="/api/v1/management/hub/stop"||
               request.target=="/api/v1/management/hub/restart") {
                const auto actor=gate.authorized_actor(request.admin_grant);
                if(!actor){throw admin::Error(admin::ErrorKind::forbidden);}
                return hub_action_request(request,audit_options,*actor,written);
            }
            if(request.target=="/api/v1/management"||request.target=="/api/v1/management/authorize"){
                const auto role=gate.actor_role(request.admin_grant);
                if(!role){throw admin::Error(admin::ErrorKind::forbidden);}
                if(request.target=="/api/v1/management/authorize"){
                    if(request.method!="POST"){return response(405,"{\"error\":\"method_not_allowed\"}",false,"POST");}
                    management_contract(*role,request.body);
                }
                if(request.method!="GET"){throw HttpError{405,"method_not_allowed"};}
                return management_json(*role);
            }
            return serve(request,engine,written);
        } catch(const HttpError& e){return response(e.status,"{\"error\":"+json_string(e.key)+"}");}
        catch(const configuration::IdleDisableRefused& e){
            return e.reason == configuration::IdleDisableAuthorization::forbidden
                ? response(403,"{\"error\":\"owner_required\"}")
                : response(400,"{\"error\":\"confirmation_required\"}");
        }
        catch(const configuration::StaleReview&){return response(409,"{\"error\":\"stale\"}");}
        catch(const configuration::WriteOutcomeUnknown&){return response(503,"{\"error\":\"outcome_unknown\"}");}
        catch(const admin::Error& e){
            const auto kind=e.kind();
            const unsigned status=kind==admin::ErrorKind::forbidden?403:kind==admin::ErrorKind::stale?409:kind==admin::ErrorKind::not_found?404:kind==admin::ErrorKind::invalid_input?400:503;
            return response(status,kind==admin::ErrorKind::outcome_unknown?"{\"error\":\"outcome_unknown\"}":"{\"error\":\"management_refused\"}");
        }
        catch(const ManagementError& e){return response(e.kind()==ManagementErrorKind::stale?409:e.kind()==ManagementErrorKind::unauthorized?403:400,"{\"error\":\"management_refused\"}");}
        catch(const RegistrationError& e){return response(e.kind()==RegistrationErrorKind::crypto||e.kind()==RegistrationErrorKind::schema?503:400,"{\"error\":\"invalid_registration\"}");}
        catch(const PasswordSecurityError& e){return response(e.kind()==PasswordSecurityErrorKind::invalid_password?403:503,"{\"error\":\"authorization_unavailable\"}");}
        catch(const RepositoryError& e){return response(e.kind()==RepositoryErrorKind::duplicate||e.kind()==RepositoryErrorKind::stale?409:503,"{\"error\":\"account_unavailable\"}");}
        catch(const database::Error& e){return response(503,e.outcome_unknown()?"{\"error\":\"outcome_unknown\"}":"{\"error\":\"database_unavailable\"}");}
        catch(...){return response(503,written?"{\"error\":\"outcome_unknown\"}":"{\"error\":\"account_unavailable\"}");}
    };
}

AccountHandler public_account_access_handler(database::Options options) {
    auto private_auth = account_handler(std::move(options));
    return [private_auth = std::move(private_auth)](const Request& request) mutable {
        // Exact method/path allowlist, deliberately narrower than the
        // maintenance API. Do not expose its write-capable dispatch here.
        if ((request.method == "POST" && request.target == "/api/v1/admin/access") ||
            (request.method == "GET" && request.target == "/api/v1/management")) {
            return private_auth(request);
        }
        return response(404, "{\"error\":\"not_found\"}");
    };
}

AccountHandler hublist_handler(std::shared_ptr<configuration::Hublist> config,
    database::Options options, RegistrationStatusProvider status) {
    return [config = std::move(config), options = std::move(options), status = std::move(status)](const Request& request) {
        const auto result = [&] {
            const auto s = config->get();
            const auto boolean = [](bool value) { return value ? "true" : "false"; };
            const auto append_array = [](std::string& out, std::string_view value) {
                if (!out.ends_with('[')) { out += ','; }
                out += json_string(value);
            };
            std::string json = "{\"editable\":" + std::string(boolean(config->editable())) +
                ",\"enabled\":" + boolean(s->enabled) + ",\"ping_enabled\":" + boolean(s->ping_enabled) +
                ",\"register_on_startup\":" + boolean(s->register_on_startup) +
                ",\"registration_interval\":" + std::to_string(s->registration_interval) +
                ",\"max_entries\":" + std::to_string(s->max_entries) +
                ",\"address\":" + json_string(s->address) + ",\"website\":" + json_string(s->website) +
                ",\"network\":" + json_string(s->network) + ",\"owner\":" + json_string(s->owner) + ",\"targets\":[";
            for (const auto& target : s->targets()) { append_array(json, target); }
            json += "],\"entries\":[";
            for (std::size_t i = 0; i < s->max_entries; ++i) {
                const auto& entry = s->entries[i];
                if (!json.ends_with('[')) { json += ','; }
                if (!entry) {
                    json += "null";
                    continue;
                }
                json += "{\"address\":" + json_string(entry->address) +
                    ",\"port\":" + (entry->port.empty() ? "null" : std::to_string(entry->port_number())) +
                    ",\"target\":" + (entry->complete() ? json_string(entry->target()) : "null") + '}';
            }
            json += "],\"published\":[";
            for (std::size_t i = 0; i < hublist::publish_fields.size(); ++i) {
                if (s->sends(static_cast<hublist::Field>(i))) { append_array(json, hublist::publish_fields[i]); }
            }
            json += "],\"registration\":";
            const auto last = status ? status() : nullptr;
            if (last && last->settings == s) {
                json += "{\"attempted_at\":" + std::to_string(last->attempted_at) + ",\"attempts\":[";
                for (const auto& attempt : last->attempts) {
                    if (!json.ends_with('[')) { json += ','; }
                    json += "{\"target\":" + json_string(attempt.target) + ",\"outcome\":" + json_string(attempt.outcome) + "}";
                }
                json += "]}";
            } else { json += "null"; }
            return response(200, json + '}');
        };
        try {
            const bool local = request.target == hublist_path || request.target == hublist_entry_path ||
                request.target == hublist_limit_path;
            const bool entry = request.target == hublist_entry_path || request.target == stage4_hublist_entry_path;
            const bool limit = request.target == hublist_limit_path || request.target == stage4_hublist_limit_path;
            if (request.target == hublist_path && request.method == "GET") { return result(); }
            if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
            if (!local && !options.enabled) { throw HttpError{404,"not_found"}; }
            Fields fields;
            form(request.body, fields, 12);
            if (request.target == stage4_hublist_status_path) {
                fields.exact({"session_digest"});
                database::Connection connection(options);
                (void)stage4_actor(connection, fields.get("session_digest"), stage4_now());
                return result();
            }
            if (!config->editable()) { throw HttpError{403,"forbidden"}; }
            const bool replace_targets = fields.values.contains("targets");
            if (entry) {
                if (local) { fields.exact({"action","slot","field","value"}); }
                else { fields.exact({"action","slot","field","value","session_digest"}); }
            } else if (limit) {
                if (local) { fields.exact({"max_entries"}); }
                else { fields.exact({"max_entries","session_digest"}); }
            } else if (local) {
                fields.exact({"enabled","ping_enabled","register_on_startup","registration_interval","targets",
                    "address","website","network","owner","published"});
            } else if (replace_targets) {
                fields.exact({"enabled","ping_enabled","register_on_startup","registration_interval","targets",
                    "address","website","network","owner","published","session_digest"});
            } else {
                fields.exact({"enabled","ping_enabled","register_on_startup","registration_interval",
                    "address","website","network","owner","published","session_digest"});
            }
            const auto change = [&](hublist::Settings& proposed) {
                if (entry) {
                    if (!hublist::edit_entry(proposed, fields.get("action"), fields.get("slot"),
                                             fields.get("field"), fields.get("value"))) {
                        throw HttpError{409,"stale"};
                    }
                    return;
                }
                if (limit) {
                    hublist::apply_setting(proposed, "hublist", "max_entries", fields.get("max_entries"));
                    return;
                }
                for (const auto* key : {"enabled","ping_enabled","register_on_startup","registration_interval"}) {
                    hublist::apply_setting(proposed, "hublist", key, fields.get(key));
                }
                if (replace_targets) { hublist::apply_setting(proposed, "hublist", "targets", fields.get("targets")); }
                for (const auto* key : {"address","website","network","owner"}) {
                    hublist::apply_setting(proposed, "hublist.identity", key, fields.get(key));
                }
                hublist::set_published(proposed, fields.get("published"));
            };
            if (local) {
                config->edit(change);
                return result();
            }
            database::Connection connection(options);
            const auto at = stage4_now();
            const auto actor = stage4_actor(connection, fields.get("session_digest"), at);
            if (actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
            audit::Repository audit(connection);
            const auto event = audit.begin_configuration("configuration.write", actor.account.id, at / 1000);
            try { config->edit(change); }
            catch (const configuration::WriteOutcomeUnknown&) { throw; }
            catch (...) {
                audit.finish_configuration(event, actor.account.id, false);
                throw;
            }
            try { audit.finish_configuration(event, actor.account.id, true); }
            catch (...) { throw configuration::WriteOutcomeUnknown(); }
            return result();
        } catch (const HttpError& error) { return response(error.status, "{\"error\":" + json_string(error.key) + "}"); }
          catch (const hublist::EntryLimitInUse&) { return response(409, "{\"error\":\"hublist_limit_in_use\"}"); }
          catch (const std::invalid_argument&) { return response(400, "{\"error\":\"invalid_input\"}"); }
          catch (const configuration::StaleReview&) { return response(409, "{\"error\":\"stale\"}"); }
          catch (const configuration::WriteOutcomeUnknown&) { return response(503, "{\"error\":\"outcome_unknown\"}"); }
          catch (...) { return response(503, "{\"error\":\"unavailable\"}"); }
    };
}

AccountHandler hub_profile_handler(std::shared_ptr<configuration::HubProfile> profile, database::Options options) {
    return [profile=std::move(profile), options=std::move(options)](const Request& request) {
        const bool language = request.target == stage4_hub_language_path;
        const bool full = request.target == hub_profile_path || request.target == stage4_hub_profile_path;
        const bool share = request.target == hub_share_limits_path || request.target == stage4_hub_share_limits_path;
        const bool capacity = request.target == hub_user_limits_path || request.target == stage4_hub_user_limits_path;
        const bool web = language || request.target == stage4_hub_name_path || request.target == stage4_hub_profile_path ||
            request.target == stage4_hub_share_limits_path || request.target == stage4_hub_user_limits_path;
        const bool editable = (full || share || capacity) ? profile->profile_editable() : profile->editable();
        const auto result = [&] {
            const auto current = profile->get();
            if (share) {
                return response(200, "{\"limits\":" + share_limits_json(current->share_limits) +
                    ",\"editable\":" + (editable ? "true}" : "false}"));
            }
            if (capacity) {
                return response(200, "{\"limits\":" + user_capacity_json(current->user_capacity.value()) +
                    ",\"editable\":" + (editable ? "true}" : "false}"));
            }
            return response(200, "{\"name\":" + json_string(current->name) +
                (full ? ",\"description\":" + json_string(current->description) + ",\"topic\":" +
                    json_string(current->topic) + ",\"bot_nickname\":" + json_string(current->bot_nickname) +
                    ",\"bot_description\":" + json_string(current->bot_description) +
                    ",\"send_user_info\":" + (current->send_user_info() ? "1" : "0") : std::string{}) +
                ",\"editable\":" + (editable ? "true}" : "false}"));
        };
        try {
            if (!web && request.method == "GET") { return result(); }
            if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
            if (language) {
                if (!options.enabled) { throw HttpError{404,"not_found"}; }
                Fields fields;
                form(request.body, fields);
                const auto operation = fields.get("operation");
                const bool writing = operation == "hub.language.set";
                if (writing) { fields.exact({"operation","session_digest","code"}); }
                else {
                    fields.exact({"operation","session_digest"});
                    if (operation != "hub.language.get") { bad(); }
                }
                database::Connection connection(options);
                const auto actor = stage4_actor(connection, fields.get("session_digest"), stage4_now());
                if (!security::allows(actor.role, security::Permission::manage_configuration)) {
                    throw HttpError{403,"forbidden"};
                }
                if (writing) {
                    if (!profile->profile_editable()) { throw HttpError{403,"forbidden"}; }
                    set_hub_language(connection, actor.account.id, *profile, fields.get("code"));
                }
                const auto current = profile->get();
                const auto code = current->language_code();
                auto codes = profile->language_codes();
                if (std::ranges::find(codes, code) == codes.end()) { codes.emplace_back(code); }
                std::string available;
                for (const auto& entry : codes) {
                    if (!available.empty()) { available += ','; }
                    available += json_string(entry);
                }
                return response(200, "{\"code\":" + json_string(code) + ",\"available\":[" + available +
                    "],\"editable\":" + (profile->profile_editable() ? "true}" : "false}"));
            }
            if (!editable) { throw HttpError{403,"forbidden"}; }
            if (web && !options.enabled) { throw HttpError{404,"not_found"}; }
            Fields fields;
            form(request.body, fields);
            std::optional<bool> send_user_info;
            if (full) {
                const auto setting = fields.values.extract(hub::send_user_info_key);
                if (!setting.empty()) {
                    send_user_info = hub::parse_send_user_info(setting.mapped());
                    if (!send_user_info) { bad(); }
                }
            }
            const bool update_bot = full && (fields.values.contains("bot_nickname") || fields.values.contains("bot_description"));
            if (web && share) { fields.exact({"session_digest","scope","min_share","max_share"}); }
            else if (share) { fields.exact({"scope","min_share","max_share"}); }
            else if (web && capacity) { fields.exact({"session_digest","scope","max_users"}); }
            else if (capacity) { fields.exact({"scope","max_users"}); }
            else if (web && update_bot) { fields.exact({"session_digest","name","description","topic","bot_nickname","bot_description"}); }
            else if (web && full) { fields.exact({"session_digest","name","description","topic"}); }
            else if (web) { fields.exact({"session_digest","name"}); }
            else if (update_bot) { fields.exact({"name","description","topic","bot_nickname","bot_description"}); }
            else if (full) { fields.exact({"name","description","topic"}); }
            else { fields.exact({"name"}); }
            auto proposed = *profile->get();
            std::optional<std::size_t> rank;
            if (share || capacity) {
                const auto scope = fields.get("scope");
                if (scope != "global") {
                    const auto role = accounts::parse_role(scope);
                    if (!role) { bad(); }
                    rank = security::role_rank(*role);
                    if (!rank) { bad(); }
                }
            }
            const users::UserCapacityKey capacity_key{rank};
            const auto select_range = [&](users::ShareLimits& limits) -> users::ShareRange& {
                return rank ? limits.by_rank[*rank] : limits.global;
            };
            std::size_t maximum_users{};
            users::ShareRange share_range;
            if (share) {
                share_range = {users::parse_share_size(fields.get("min_share")), users::parse_share_size(fields.get("max_share"))};
                select_range(proposed.share_limits) = share_range;
                if (!proposed.share_limits.valid()) { throw std::invalid_argument("Invalid share limit range"); }
            } else if (capacity) {
                maximum_users = capacity_key.parse(fields.get("max_users"));
            } else {
                proposed.name = fields.get("name");
            }
            if (full) {
                proposed.description = fields.get("description");
                proposed.topic = fields.get("topic");
            }
            if (update_bot) {
                proposed.bot_nickname = fields.get("bot_nickname");
                proposed.bot_description = fields.get("bot_description");
            }
            if (!hub::valid_profile(proposed)) { bad(); }
            const auto update = [&] {
                profile->edit([&](auto& current) {
                    if (share) { select_range(current.share_limits) = share_range; return; }
                    if (capacity) { capacity_key.set(current.user_capacity.value(), maximum_users); return; }
                    current.name = std::move(proposed.name);
                    if (full) {
                        current.description = std::move(proposed.description);
                        current.topic = std::move(proposed.topic);
                        if (send_user_info) { current.saved_send_user_info = send_user_info; }
                    }
                    if (update_bot) {
                        current.bot_nickname = std::move(proposed.bot_nickname);
                        current.bot_description = std::move(proposed.bot_description);
                    }
                });
            };
            if (!web) {
                update();
                return result();
            }

            database::Connection connection(options);
            const auto at = stage4_now();
            const auto actor = stage4_actor(connection, fields.get("session_digest"), at);
            if (!security::allows(actor.role, security::Permission::manage_configuration)) {
                throw HttpError{403,"forbidden"};
            }
            audit::Repository audit(connection);
            const auto event = audit.begin_configuration("configuration.write", actor.account.id, at / 1000);
            try { update(); }
            catch (const configuration::WriteOutcomeUnknown&) { throw; }
            catch (...) {
                audit.finish_configuration(event, actor.account.id, false);
                throw;
            }
            try { audit.finish_configuration(event, actor.account.id, true); }
            catch (...) { throw configuration::WriteOutcomeUnknown(); }
            return result();
        } catch (const HttpError& error) { return response(error.status, "{\"error\":" + json_string(error.key) + "}"); }
          catch (const configuration::StaleReview&) { return response(409, "{\"error\":\"stale\"}"); }
          catch (const configuration::WriteOutcomeUnknown&) { return response(503, "{\"error\":\"outcome_unknown\"}"); }
          catch (const std::invalid_argument&) {
            if (language) { return response(400, "{\"error\":\"invalid_input\"}"); }
            if (share) { return response(400, "{\"error\":\"invalid_share_limits\"}"); }
            if (capacity) { return response(400, "{\"error\":\"invalid_user_limits\"}"); }
          }
          catch (...) {}
        return response(503, "{\"error\":\"unavailable\"}");
    };
}

AccountHandler stage4_kick_handler(database::Options options,std::string instance,LiveKick kick) {
    return [options=std::move(options),instance=std::move(instance),kick=std::move(kick),
            last=std::chrono::steady_clock::time_point{}](const Request& request) mutable {
        try {
            if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
            Fields fields;form(request.body,fields);
            fields.exact({"session_digest","target_session","instance","reason","confirm"});
            if(fields.get("confirm")!="KICK"||fields.get("reason").size()>admin::max_kick_reason_bytes){bad();}
            if(fields.get("instance")!=instance){throw HttpError{409,"stale"};}
            const auto target=number(fields.get("target_session"));
            const auto at=std::chrono::steady_clock::now();
            if(last!=std::chrono::steady_clock::time_point{}&&at-last<std::chrono::seconds(1)){
                throw HttpError{429,"rate_limited"};
            }
            last=at;
            database::Connection connection(options);
            const auto actor=stage4_actor(connection,fields.get("session_digest"),stage4_now());
            const auto id=AccountId::from_value(actor.account.id);
            if(!id){throw HttpError{403,"forbidden"};}
            audit::Repository audit(connection);
            const auto event=audit.begin_kick(actor.account.id,target,bans::Directory::now());
            const auto result=kick({*id,actor.role},target,fields.get("reason"));
            if(!result){throw HttpError{503,"outcome_unknown"};}
            try{audit.finish_kick(event,actor.account.id,*result==admin::KickError::none);}
            catch(...){throw HttpError{503,"outcome_unknown"};}
            switch(*result){
                case admin::KickError::none:return response(200,"{\"kicked\":true}");
                case admin::KickError::forbidden:throw HttpError{403,"forbidden"};
                case admin::KickError::unavailable:throw HttpError{404,"not_found"};
                case admin::KickError::invalid_reason:bad();
                case admin::KickError::invalid_time:throw HttpError{409,"stale"};
                case admin::KickError::resources:throw HttpError{503,"unavailable"};
            }
        } catch(const HttpError& error){return response(error.status,"{\"error\":"+json_string(error.key)+"}");}
          catch(...){}
        return response(503,"{\"error\":\"unavailable\"}");
    };
}

AccountHandler stage4_account_handler(database::Options options) {
    // Equalize the expensive branch for unknown and ineligible identities.
    auto dummy = std::make_shared<accounts::detail::EncodedPassword>();
    accounts::detail::hash_password("stage4 dummy password proof", *dummy);
    auto engine = admin::Engine(options,admin::Origin::stage4_session);
    return [options=std::move(options),dummy=std::move(dummy),engine=std::move(engine)](const Request& request) mutable {
        if (request.target == webadmin_host_path) {
            try { return webadmin_host(request, options); }
            catch (const HttpError& error) { return response(error.status, "{\"error\":" + json_string(error.key) + "}"); }
            catch (const database::Error& error) {
                return response(503, error.outcome_unknown() ? "{\"error\":\"outcome_unknown\"}" : "{\"error\":\"unavailable\"}");
            }
            catch (...) { return response(503, "{\"error\":\"unavailable\"}"); }
        }
        if (request.target == "/api/v1/stage4/tls/renewal") {
            try { return stage4_tls_renewal(request, options); }
            catch (const HttpError& error) { return response(error.status,"{\"error\":"+json_string(error.key)+"}"); }
            catch (...) { return response(503, "{\"error\":\"tls_unavailable\"}"); }
        }
        if (request.target == "/api/v1/stage4/admin") {
            try { return stage4_admin(request, options, engine); }
            catch (const HttpError& error) { return response(error.status,"{\"error\":"+json_string(error.key)+"}"); }
            catch (const admin::Error& error) {
                switch (error.kind()) {
                case admin::ErrorKind::invalid_input: return response(400,"{\"error\":\"invalid_input\"}");
                case admin::ErrorKind::forbidden: return response(403,"{\"error\":\"forbidden\"}");
                case admin::ErrorKind::stale: return response(409,"{\"error\":\"stale\"}");
                case admin::ErrorKind::not_found: return response(404,"{\"error\":\"not_found\"}");
                case admin::ErrorKind::outcome_unknown: return response(503,"{\"error\":\"outcome_unknown\"}");
                case admin::ErrorKind::unavailable: break;
                }
            }
            catch (...) {}
            return response(503,"{\"error\":\"unavailable\"}");
        }
        // The Stage IV account service is not the live ADC/ADCS hub. Expose
        // only bounded account-directory aggregates over the trusted private
        // C++ bearer socket; the Node gateway checks OTP session and role.
        if (request.target == "/api/v1/stage4/identity-summary") {
            if (request.method != "GET") { return response(405, "{\"error\":\"method_not_allowed\"}"); }
            try {
                database::Connection connection(options);
                auto count = [&](std::string_view query) {
                    const auto value = connection.scalar(std::string(query));
                    if (!value || value->empty() || value->find_first_not_of("0123456789") != std::string::npos)
                        { throw std::runtime_error("invalid_account_count"); }
                    return *value;
                };
                return response(200, "{\"schema\":1,\"source\":\"stage4-account-service\",\"accounts\":{"
                    "\"total\":" + count("SELECT COUNT(*) FROM dc24h_accounts") +
                    ",\"active\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE status='active'") +
                    ",\"owners\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE role='owner'") +
                    ",\"administrators\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE role='administrator'") +
                    ",\"registered\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE role='registered'") +
                    "},\"verified_emails\":" + count("SELECT COUNT(*) FROM dc24h_emails WHERE verified_at IS NOT NULL") + "}");
            } catch (...) { return response(503, "{\"error\":\"identity_summary_unavailable\"}"); }
        }
        if (request.method != "POST" || request.target != "/api/v1/admin/access") {
            return response(404, "{\"error\":\"not_found\"}");
        }
        try {
            using namespace accounts;
            Fields fields;
            form(request.body, fields);
            const auto action = fields.get("action");
            if (action == "recover") {
                fields.exact({"action","token","password"});
                try {
                    database::Connection connection(options);
                    AccountManagementService(connection).recover_password(fields.get("token"), fields.get("password"));
                    return response(200, "{\"changed\":true}");
                } catch (const ManagementError& error) {
                    switch (error.kind()) {
                    case ManagementErrorKind::invalid_input:
                    case ManagementErrorKind::unauthorized:
                    case ManagementErrorKind::stale: return response(403, "{\"error\":\"reset_refused\"}");
                    case ManagementErrorKind::invalid_password: return response(400, "{\"error\":\"password_refused\"}");
                    default: return response(503, "{\"error\":\"unavailable\"}");
                    }
                }
            }
            const auto proof = fields.get("proof");
            if (action == "prepare") {
                fields.exact({"action","account_name","proof"});
                if (!AccountName::create(fields.get("account_name"))) { bad(); }
                accounts::detail::EncodedPassword verifier;
                accounts::detail::hash_password(proof, verifier);
                auto encoded = std::string(reinterpret_cast<const char*>(verifier.bytes.data()), verifier.bytes.size());
                return response(200, "{\"verifier\":" + json_string(encoded) + "}");
            }
            database::Connection connection(options);
            AccountRepository repository(connection);
            if (action == "change") {
                fields.exact({"action","actor_id","revision","proof","password"});
                const auto id = AccountId::from_value(number(fields.get("actor_id")));
                if (!id) { bad(); }
                const auto account = repository.find_by_id(*id);
                if (!account || account->revision != number(fields.get("revision"))) {
                    return response(403, "{\"error\":\"proof_refused\"}");
                }
                const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                (void)AccountManagementService(connection).change_password(*account, proof, fields.get("password"), now);
                return response(200, "{\"changed\":true}");
            }
            if (action != "prove") { bad(); }
            fields.exact({"action","account_name","proof"});
            const auto name = AccountName::create(fields.get("account_name"));
            if (!name) { bad(); }
            const auto account = repository.find_by_name(*name);
            const bool pending_owner = account &&
                account->account.role() == Role::owner && account->account.status() == Status::disabled &&
                connection.scalar("SELECT COUNT(*) FROM dc24h_emails WHERE account_id=? "
                    "AND initial_owner=1 AND verified_at IS NULL",
                    {std::to_string(account->account.id().value())}) == "1";
            if (!account || account->account.role() == Role::pinger ||
                (account->account.status() != Status::active && !pending_owner)) {
                const auto bytes = std::string_view(reinterpret_cast<const char*>(dummy->bytes.data()), dummy->bytes.size());
                (void)accounts::detail::verify_password(proof, bytes);
                return response(403, "{\"error\":\"proof_refused\"}");
            }
            if (PasswordSecurityService(connection).verify(account->account.id(), proof) != PasswordVerification::matched ||
                repository.find_by_id(account->account.id()) != account) {
                return response(403, "{\"error\":\"proof_refused\"}");
            }
            return response(200, "{\"account\":" + json(*account) + "}");
        } catch (const HttpError&) { return response(400, "{\"error\":\"invalid_input\"}"); }
        catch (const RegistrationError&) { return response(403, "{\"error\":\"proof_refused\"}"); }
        catch (const PasswordSecurityError&) { return response(403, "{\"error\":\"proof_refused\"}"); }
        catch (const ManagementError&) { return response(403, "{\"error\":\"proof_refused\"}"); }
        catch (...) { return response(503, "{\"error\":\"unavailable\"}"); }
    };
}
}
