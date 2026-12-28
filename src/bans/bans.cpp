#include "dc24h/bans/bans.hpp"
#include "dc24h/adc/tiger_identity.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/platform/inet.hpp"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <limits>

namespace dc24h::bans {
namespace {
constexpr auto maximum=std::uint64_t(std::numeric_limits<std::int64_t>::max());
[[noreturn]] void fail(ErrorKind kind){throw Error(kind);}
std::optional<Decision> active(std::optional<Timestamp> expiry,Timestamp now) noexcept {
    return !expiry||*expiry>now?std::optional<Decision>{{expiry}}:std::nullopt;
}
using NetworkKey=std::array<unsigned char,18>;
NetworkKey network_key(const security::AuthenticationAddress& address,unsigned prefix) noexcept {
    NetworkKey key{};
    const auto& bytes=address.bytes();
    std::copy(bytes.begin(),bytes.end(),key.begin());
    key[17]=static_cast<unsigned char>(prefix);
    const unsigned start=bytes[0]==4?13U:1U;
    for(unsigned i=start;i<17;++i){
        const unsigned offset=(i-start)*8U;
        if(prefix<=offset){key[i]=0;}
        else if(prefix<offset+8U){key[i]=static_cast<unsigned char>(key[i] & (0xffU << (8U-(prefix-offset))));}
    }
    return key;
}
std::optional<unsigned> prefix_length(std::string_view text,unsigned maximum_prefix) noexcept {
    unsigned prefix{};
    if(text.empty()||(text.size()>1&&text.front()=='0')){return {};}
    const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),prefix);
    if(error!=std::errc{}||end!=text.data()+text.size()||prefix>maximum_prefix){return {};}
    return prefix;
}
std::optional<std::string> canonical_network(std::string_view text){
    const auto slash=text.find('/');
    const auto numeric=text.substr(0,slash);
    const auto address=security::AuthenticationAddress::parse(numeric);
    if(!address){return {};}
    // Mapped IPv6 addresses use IPv4 identity; require IPv4 notation for CIDR.
    if(address->bytes()[0]==4&&numeric.find(':')!=std::string_view::npos){return {};}
    const auto max_prefix=address->bytes()[0]==4?32U:128U;
    const auto prefix=prefix_length(text.substr(slash+1),max_prefix);
    if(!prefix){return {};}
    const auto key=network_key(*address,*prefix);
    char output[INET6_ADDRSTRLEN]{};
    const bool v4=key[0]==4;
    if(!inet_ntop(v4?AF_INET:AF_INET6,key.data()+(v4?13:1),output,sizeof(output))){return {};}
    auto result=std::string(output);
    if(*prefix!=max_prefix){result+="/"+std::to_string(*prefix);}
    return result;
}
void combine(std::optional<Decision>& best,const std::optional<Decision>& candidate) noexcept {
    if(candidate&&(!best||(best->expires_at&&(!candidate->expires_at||*candidate->expires_at>*best->expires_at)))){best=candidate;}
}
template<class Map,class Key> void merge(Map& map,Key&& key,std::optional<Timestamp> expiry){
    const auto [entry,inserted]=map.emplace(std::forward<Key>(key),expiry);
    if(!inserted&&entry->second){if(!expiry){entry->second.reset();}else{entry->second=std::max(*entry->second,*expiry);}}
}
}
const char* Error::what() const noexcept {
    switch(kind_){
    case ErrorKind::invalid_input:return "Invalid ban input";case ErrorKind::forbidden:return "Ban authorization refused";
    case ErrorKind::stale:return "Ban revision is stale";case ErrorKind::not_found:return "Ban target not found";
    case ErrorKind::schema:return "Bans require current compatible storage";case ErrorKind::invalid_record:return "Invalid stored ban";
    case ErrorKind::capacity:return "Active ban capacity reached";}
    return "Invalid ban input";
}
std::string_view kind_key(Kind kind) noexcept {switch(kind){case Kind::account:return "account";case Kind::cid:return "cid";case Kind::ip:return "ip";}return {};}
std::optional<Kind> parse_kind(std::string_view key) noexcept {for(auto kind:{Kind::account,Kind::cid,Kind::ip}){if(kind_key(kind)==key){return kind;}}return {};}
std::optional<std::uint64_t> account_subject(std::string_view text) noexcept {
    std::uint64_t value{};const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),value);
    if(text.empty()||text.front()=='0'||error!=std::errc{}||end!=text.data()+text.size()||!value||value>maximum){return {};}
    return value;
}
std::optional<std::string> canonical_subject(Kind kind,std::string_view text){
    if(kind==Kind::account){if(!account_subject(text)){return {};}return std::string(text);}
    if(kind==Kind::cid){if(!adc::TigerCid::parse(text)){return {};}return std::string(text);}
    if(kind!=Kind::ip||text.empty()||text.size()>64||text.find('\0')!=std::string_view::npos){return {};}
    if(text.find('/')!=std::string_view::npos){return canonical_network(text);}
    if(text.size()>=INET6_ADDRSTRLEN){return {};}
    char input[INET6_ADDRSTRLEN]{},output[INET6_ADDRSTRLEN]{};std::copy(text.begin(),text.end(),input);
    in6_addr v6{};in_addr v4{};int family=AF_INET;const void* bytes=&v4;
    if(inet_pton(AF_INET,input,&v4)!=1){if(inet_pton(AF_INET6,input,&v6)!=1){return {};}family=AF_INET6;bytes=&v6;
        if(IN6_IS_ADDR_V4MAPPED(&v6)){family=AF_INET;bytes=&v6.s6_addr[12];}}
    if(!inet_ntop(family,bytes,output,sizeof(output))){return {};}return std::string(output);
}
std::string_view state_key(State state) noexcept {
    switch(state){case State::permanent:return "permanent";case State::temporary:return "temporary";
    case State::expired:return "expired";case State::revoked:return "revoked";}return {};
}
std::string_view filter_key(Filter filter) noexcept {
    switch(filter){case Filter::all:return "all";case Filter::active:return "active";case Filter::permanent:return "permanent";
    case Filter::temporary:return "temporary";case Filter::expired:return "expired";case Filter::revoked:return "revoked";}return {};
}
std::optional<Filter> parse_filter(std::string_view key) noexcept {
    for(auto filter:{Filter::all,Filter::active,Filter::permanent,Filter::temporary,Filter::expired,Filter::revoked}){
        if(filter_key(filter)==key){return filter;}
    }return {};
}
State state_at(const Record& r,Timestamp now) noexcept {
    if(r.revoked_at){return State::revoked;}if(!r.expires_at){return State::permanent;}
    return *r.expires_at>now?State::temporary:State::expired;
}
std::optional<Timestamp> seconds_left(const Record& r,Timestamp now) noexcept {
    if(state_at(r,now)!=State::temporary){return {};}
    // Valid UTC inputs keep subtraction within the Timestamp range.
    return *r.expires_at-std::clamp(now,Timestamp{0},accounts::max_timestamp);
}
Timestamp expires_after(Timestamp now,std::uint64_t seconds){
    if(now<0||now>accounts::max_timestamp||!seconds||seconds>max_duration_seconds||
        seconds>static_cast<std::uint64_t>(accounts::max_timestamp-now)){fail(ErrorKind::invalid_input);}
    return now+static_cast<Timestamp>(seconds);
}
void validate(const Record& r){
    const auto subject=canonical_subject(r.kind,r.subject);
    if(!r.id||r.id>maximum||!subject||*subject!=r.subject||r.reason.empty()||r.reason.size()>256||!text::valid_public_text(r.reason)||
        r.created_at<0||r.created_at>accounts::max_timestamp||!r.created_by||r.created_by>maximum||!r.revision||r.revision>maximum||
        (r.expires_at&&(*r.expires_at<=r.created_at||*r.expires_at>accounts::max_timestamp))||
        bool(r.revoked_at)!=bool(r.revoked_by)||(r.revoked_at&&(*r.revoked_at<r.created_at||*r.revoked_at>accounts::max_timestamp))||
        (r.revoked_by&&(!*r.revoked_by||*r.revoked_by>maximum))){fail(ErrorKind::invalid_record);}
}
Directory::Directory(const std::vector<Rule>& rules){
    if(rules.size()>max_active_bans){fail(ErrorKind::capacity);}
    for(const auto& rule:rules){const auto subject=canonical_subject(rule.kind,rule.subject);
        if(!subject||*subject!=rule.subject||(rule.expires_at&&(*rule.expires_at<=0||*rule.expires_at>accounts::max_timestamp))){fail(ErrorKind::invalid_record);}
        switch(rule.kind){case Kind::account:merge(accounts_,*account_subject(rule.subject),rule.expires_at);break;
        case Kind::cid:merge(cids_,rule.subject,rule.expires_at);break;
        case Kind::ip:{
            const auto slash=rule.subject.find('/');
            if(slash==std::string::npos){merge(ips_,*security::AuthenticationAddress::parse(rule.subject),rule.expires_at);}
            else {
                const auto address=*security::AuthenticationAddress::parse(std::string_view(rule.subject).substr(0,slash));
                const bool v4=address.bytes()[0]==4;
                const auto prefix=*prefix_length(std::string_view(rule.subject).substr(slash+1),v4?32U:128U);
                merge(networks_,network_key(address,prefix),rule.expires_at);
                (v4?v4_prefixes_:v6_prefixes_)[prefix]=true;
            }
            break;}}}
}
std::optional<Decision> Directory::ip(std::string_view value,Timestamp time) const noexcept {const auto key=security::AuthenticationAddress::parse(value);return key?ip(*key,time):std::nullopt;}
std::optional<Decision> Directory::ip(const security::AuthenticationAddress& address,Timestamp time) const noexcept {
    const auto entry=ips_.find(address);
    auto best=entry==ips_.end()?std::nullopt:active(entry->second,time);
    const bool v4=address.bytes()[0]==4;
    const auto& prefixes=v4?v4_prefixes_:v6_prefixes_;
    for(unsigned prefix=0;prefix<=(v4?32U:128U)&&!(best&&!best->expires_at);++prefix){
        if(!prefixes[prefix]){continue;}
        const auto found=networks_.find(network_key(address,prefix));
        if(found!=networks_.end()){combine(best,active(found->second,time));}
    }
    return best;
}
std::optional<Decision> Directory::cid(std::string_view value,Timestamp time) const noexcept {const auto entry=cids_.find(value);return entry==cids_.end()?std::nullopt:active(entry->second,time);}
std::optional<Decision> Directory::account(std::uint64_t value,Timestamp time) const noexcept {const auto entry=accounts_.find(value);return entry==accounts_.end()?std::nullopt:active(entry->second,time);}
Timestamp Directory::now() noexcept{return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();}
}
