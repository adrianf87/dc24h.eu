#include "dc24h/bans/bans.hpp"
#include "dc24h/adc/tiger_identity.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/platform/inet.hpp"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <limits>
#include <tuple>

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
bool format_network_address(const NetworkKey& key, char (&output)[INET6_ADDRSTRLEN]) noexcept {
    const bool v4 = key[0] == 4;
    return inet_ntop(v4 ? AF_INET : AF_INET6, key.data() + (v4 ? 13 : 1), output, sizeof(output)) != nullptr;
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
    if (!format_network_address(key, output)) { return {}; }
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
    case ErrorKind::capacity:return "Active ban capacity reached";
    case ErrorKind::approval_required:return "Another moderator must approve the ban";
    case ErrorKind::conflict:return "Ban operation ID is already bound to another decision";}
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
bool high_impact(Kind kind, std::string_view subject, std::optional<Timestamp> end, Timestamp now) noexcept {
    if (!end || *end - now > 7 * 86400) { return true; }
    if (kind != Kind::ip) { return false; }
    const auto slash = subject.find('/');
    if (slash == std::string_view::npos) { return false; }
    const bool v6 = subject.find(':') != std::string_view::npos;
    const auto width = prefix_length(subject.substr(slash + 1), v6 ? 128U : 32U);
    return width && *width < (v6 ? 64U : 24U);
}
bool narrower_address(std::string_view current, std::string_view replacement) {
    const auto current_slash = current.find('/');
    if (current_slash == std::string_view::npos) { return false; }
    const auto candidate_slash = replacement.find('/');
    const bool v6 = current.find(':') != std::string_view::npos;
    const auto bits = v6 ? 128U : 32U;
    const auto old_width = prefix_length(current.substr(current_slash + 1), bits);
    const auto new_width = candidate_slash == std::string_view::npos ? std::optional{bits} :
        prefix_length(replacement.substr(candidate_slash + 1), bits);
    if (!old_width || !new_width || *new_width <= *old_width) { return false; }

    // The overlap scan needs a single prefix comparison per candidate. Keep
    // the same canonical-record check as Directory without building an index.
    const auto numeric = current.substr(0, current_slash);
    const auto address = security::AuthenticationAddress::parse(numeric);
    if (!address) { fail(ErrorKind::invalid_record); }
    const auto network = network_key(*address, *old_width);
    char output[INET6_ADDRSTRLEN]{};
    if (!format_network_address(network, output) || numeric != output) { fail(ErrorKind::invalid_record); }
    const auto candidate = security::AuthenticationAddress::parse(replacement.substr(0, candidate_slash));
    return candidate && network_key(*candidate, *old_width) == network;
}
void validate(const Record& r){
    const auto subject=canonical_subject(r.kind,r.subject);
    if(!r.id||r.id>maximum||!subject||*subject!=r.subject||r.reason.empty()||r.reason.size()>256||!text::valid_public_text(r.reason)||
        r.created_at<0||r.created_at>accounts::max_timestamp||!r.created_by||r.created_by>maximum||!r.revision||r.revision>maximum||
        (r.expires_at&&(*r.expires_at<=r.created_at||*r.expires_at>accounts::max_timestamp))||
        bool(r.revoked_at)!=bool(r.revoked_by)||(r.revoked_at&&(*r.revoked_at<r.created_at||*r.revoked_at>accounts::max_timestamp))||
        (r.revoked_by&&(!*r.revoked_by||*r.revoked_by>maximum))){fail(ErrorKind::invalid_record);}
}
std::optional<Feature> parse_feature(std::string_view key) noexcept {
    if (key == "public") { return Feature::public_chat; }
    if (key == "private") { return Feature::private_chat; }
    if (key == "search") { return Feature::search; }
    return {};
}
bool Duty::allows(std::string_view channel, std::optional<Kind> ban_kind, std::optional<Timestamp> end, Timestamp now) const noexcept {
    if (revoked || now < starts_at || now >= ends_at || (channels != "both" && channels != channel)) { return false; }
    if (!ban_kind) { return scope == "kick" || scope == "combined"; }
    return (scope == "account" || scope == "combined") && *ban_kind == Kind::account &&
        end && *end >= now && std::uint64_t(*end - now) <= max_seconds;
}
bool Directory::IpRecord::matches(const security::AuthenticationAddress& address, Timestamp now) const noexcept {
    return active(expiry, now) && network == network_key(address, network[17]);
}
Directory::Directory(const std::vector<Rule>& rules, std::uint64_t policy_revision, const std::vector<FeatureRule>& features,
    const std::vector<IpException>& exceptions, const std::vector<Duty>& duties) : exceptions_(exceptions), policy_revision_(policy_revision) {
    if(rules.size()>max_active_bans){fail(ErrorKind::capacity);}
    std::ranges::sort(exceptions_, {}, [](const IpException& exception) {
        return std::tuple{exception.account_id, exception.ban_id, exception.ends_at};
    });
    std::vector<std::uint64_t> exception_bans;
    exception_bans.reserve(exceptions_.size());
    for (const auto& exception : exceptions_) { exception_bans.push_back(exception.ban_id); }
    std::ranges::sort(exception_bans);
    for(const auto& rule:rules){const auto subject=canonical_subject(rule.kind,rule.subject);
        if(!subject||*subject!=rule.subject||(rule.expires_at&&(*rule.expires_at<=0||*rule.expires_at>accounts::max_timestamp))){fail(ErrorKind::invalid_record);}
        if (rule.id && !entries_.emplace(rule.id, Entry{rule.revision, rule.expires_at}).second) { fail(ErrorKind::invalid_record); }
        switch(rule.kind){case Kind::account:merge(accounts_,*account_subject(rule.subject),rule.expires_at);break;
        case Kind::cid:merge(cids_,rule.subject,rule.expires_at);break;
        case Kind::ip:{
            const auto slash=rule.subject.find('/');
            const auto address=*security::AuthenticationAddress::parse(std::string_view(rule.subject).substr(0,slash));
            const bool v4=address.bytes()[0]==4;
            const auto bits = v4 ? 32U : 128U;
            const auto prefix = slash == std::string::npos ? bits :
                *prefix_length(std::string_view(rule.subject).substr(slash+1), bits);
            const auto key = network_key(address,prefix);
            if (!exceptions.empty()) {
                const bool individual = rule.id && std::ranges::binary_search(exception_bans, rule.id);
                ip_rules_by_network_.push_back({key, individual ? rule.id : 0, rule.expires_at});
                if (individual) {
                    ip_records_.emplace(rule.id, IpRecord{key, rule.expires_at});
                }
            }
            if (slash == std::string::npos) { merge(ips_,address,rule.expires_at); }
            else {
                merge(networks_,key,rule.expires_at);
                (v4?v4_prefixes_:v6_prefixes_)[prefix]=true;
            }
            break;}}}
    // Rules without exceptions share ID 0 within a network. Keep the latest
    // expiration for those entries, with permanent bans sorted first.
    std::ranges::sort(ip_rules_by_network_, {}, [](const IndexedIpRule& rule) {
        const auto expiry = rule.expiry.value_or(accounts::max_timestamp + 1);
        return std::tuple{rule.network, rule.id, -expiry};
    });
    const auto duplicates = std::unique(ip_rules_by_network_.begin(), ip_rules_by_network_.end(),
        [](const IndexedIpRule& lhs, const IndexedIpRule& rhs) {
            return lhs.network == rhs.network && lhs.id == rhs.id;
    });
    ip_rules_by_network_.erase(duplicates, ip_rules_by_network_.end());
    for (const auto& feature : features) {
        if (!feature.account_id || feature.starts_at < 0 || feature.starts_at >= feature.ends_at ||
            feature.ends_at > accounts::max_timestamp) { fail(ErrorKind::invalid_record); }
        auto& current = features_[feature.account_id];
        if (current.size() >= 16) { fail(ErrorKind::capacity); }
        current.push_back(feature);
    }
    for (const auto& duty : duties) {
        if (!duty.account_id || duty.starts_at < 0 || duty.starts_at >= duty.ends_at ||
            (duty.channels != "adc" && duty.channels != "webadmin" && duty.channels != "both") ||
            (duty.scope != "kick" && duty.scope != "account" && duty.scope != "combined") ||
            duty.max_seconds > max_duration_seconds || !duties_.emplace(duty.account_id,duty).second) {
            fail(ErrorKind::invalid_record);
        }
    }
}
bool Directory::duty_allows(std::uint64_t actor, std::string_view channel, std::optional<Kind> ban_kind,
    std::optional<Timestamp> end, Timestamp now) const noexcept {
    const auto duty = duties_.find(actor);
    return duty == duties_.end() || duty->second.allows(channel,ban_kind,end,now);
}
bool Directory::maybe_excepted(const security::AuthenticationAddress& address, Timestamp now) const noexcept {
    return std::ranges::any_of(exceptions_, [&](const IpException& exception) {
        const auto rule = ip_records_.find(exception.ban_id);
        return exception.ends_at > now && rule != ip_records_.end() && rule->second.matches(address,now);
    });
}
bool Directory::ip_exception_expired_since(Timestamp previous, Timestamp now) const noexcept {
    return std::ranges::any_of(exceptions_, [&](const IpException& exception) {
        if (exception.ends_at <= previous || exception.ends_at > now) { return false; }
        const auto rule = ip_records_.find(exception.ban_id);
        return rule != ip_records_.end() && active(rule->second.expiry, now).has_value();
    });
}

std::optional<Decision> Directory::ip_for_account(const security::AuthenticationAddress& address,
    std::optional<std::uint64_t> account_id, Timestamp now) const noexcept {
    if (!account_id || exceptions_.empty()) { return ip(address, now); }
    const auto first_exception = std::ranges::lower_bound(exceptions_, *account_id, {}, &IpException::account_id);
    const auto last_exception = std::ranges::upper_bound(first_exception, exceptions_.end(),
        *account_id, {}, &IpException::account_id);
    if (!std::any_of(first_exception, last_exception, [&](const IpException& exception) {
            const auto rule = ip_records_.find(exception.ban_id);
            return exception.ends_at > now && rule != ip_records_.end() && rule->second.matches(address, now);
        })) { return ip(address,now); }
    // Exceptions refer to individual records. Look up only the exact address
    // and matching prefixes while keeping overlapping records independent.
    const bool v4 = address.bytes()[0] == 4;
    const auto bits = v4 ? 32U : 128U;
    const auto& prefixes = v4 ? v4_prefixes_ : v6_prefixes_;
    std::optional<Decision> decision;
    for (unsigned prefix = 0; prefix <= bits; ++prefix) {
        if (prefix != bits && !prefixes[prefix]) { continue; }
        const auto key = network_key(address, prefix);
        auto rule = std::ranges::lower_bound(ip_rules_by_network_, key, {}, &IndexedIpRule::network);
        for (; rule != ip_rules_by_network_.end() && rule->network == key; ++rule) {
            const auto candidate = active(rule->expiry, now);
            if (!candidate) { continue; }
            if (rule->id) {
                const auto stop = std::ranges::upper_bound(first_exception, last_exception,
                    rule->id, {}, &IpException::ban_id);
                if (stop != first_exception) {
                    const auto& latest = *(stop - 1);
                    if (latest.ban_id == rule->id && now < latest.ends_at) { continue; }
                }
            }
            combine(decision, candidate);
            if (!decision->expires_at) { return decision; }
        }
    }
    return decision;
}
bool Directory::restricted(std::uint64_t account_id, Feature feature, Timestamp now) const noexcept {
    const auto entry = features_.find(account_id);
    return entry != features_.end() && std::ranges::any_of(entry->second, [&](const FeatureRule& rule) {
        return rule.feature == feature && rule.starts_at <= now && now < rule.ends_at;
    });
}
bool Directory::contains(std::uint64_t id, std::uint64_t revision, Timestamp time) const noexcept {
    const auto entry = entries_.find(id);
    return entry != entries_.end() && entry->second.revision == revision && active(entry->second.expiry, time).has_value();
}
bool Directory::same_enforcement(const Directory& previous) const {
    return ips_ == previous.ips_ && networks_ == previous.networks_ &&
        cids_ == previous.cids_ && accounts_ == previous.accounts_ && exceptions_ == previous.exceptions_ &&
        ip_rules_by_network_ == previous.ip_rules_by_network_;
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
