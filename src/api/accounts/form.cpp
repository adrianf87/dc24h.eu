#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

[[noreturn]] void bad() { throw HttpError{400,"invalid_input"}; }
std::uint64_t number(std::string_view text, bool zero) {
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

namespace {
int hex(char c) {
    if(c>='0'&&c<='9'){return c-'0';}if(c>='A'&&c<='F'){return c-'A'+10;}if(c>='a'&&c<='f'){return c-'a'+10;}bad();
}
} // namespace

void form(std::string_view body, Fields& fields, std::size_t maximum_fields, std::size_t maximum_bytes,
          std::string_view multiline_field) {
    if (body.empty() || body.size() > maximum_bytes) { bad(); }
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
            const bool line_feed = c == '\n' && it->first == multiline_field;
            if ((!line_feed && static_cast<unsigned char>(c) < 32) || c == 127) { bad(); }
            value += c;
        }
        if(value.size()>(it->first=="entries"?3500U:1024U)){bad();}
        if(end==std::string_view::npos){break;}body.remove_prefix(end+1);if(body.empty()){bad();}
    }
}

} // namespace dc24h::api::accounts_detail
