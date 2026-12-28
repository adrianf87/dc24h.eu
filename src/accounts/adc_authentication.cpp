#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/accounts/identity_mapping.hpp"
#include "dc24h/accounts/password_security.hpp"
#include "dc24h/accounts/registration.hpp"
#include "dc24h/accounts/repository.hpp"
#include "dc24h/security/secret_file.hpp"
#include "dc24h/text/public_text.hpp"
#include "registration_internal.hpp"
#include "adc_storage_internal.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <charconv>
#include <unordered_map>

namespace dc24h::accounts {
namespace {
constexpr std::string_view magic = "DC24HADC1", session_magic = "DC24HADC2";
constexpr std::size_t nonce_bytes = 12, tag_bytes = 16, max_envelope = 1100;
[[noreturn]] void fail(AdcCredentialErrorKind kind) { throw AdcCredentialError(kind); }
struct PlainSecret {
    std::array<unsigned char,1024+EVP_MAX_BLOCK_LENGTH> bytes{};
    std::size_t size{};
    PlainSecret() = default;
    PlainSecret(const PlainSecret&) = delete;
    ~PlainSecret() { OPENSSL_cleanse(bytes.data(),bytes.size()); }
    std::string_view view() const noexcept { return {reinterpret_cast<const char*>(bytes.data()),size}; }
};
struct EraseString { std::string& value; ~EraseString() { if (!value.empty()) { OPENSSL_cleanse(value.data(),value.size()); } } };
template<class... T> database::Parameters parameters(T&&... values) {
    database::Parameters result; result.reserve(sizeof...(T));
    (result.emplace_back(std::forward<T>(values)),...); return result;
}
template<class T> T number(const database::Cell& cell) {
    if (!cell || cell->empty()) { fail(AdcCredentialErrorKind::invalid_record); }
    T value{}; const auto [end,error] = std::from_chars(cell->data(),cell->data()+cell->size(),value);
    if (error != std::errc{} || end != cell->data()+cell->size() || std::to_string(value) != *cell) { fail(AdcCredentialErrorKind::invalid_record); }
    return value;
}
std::array<unsigned char,magic.size()+16> aad(AccountId account,Timestamp time,bool session_cid) noexcept {
    std::array<unsigned char,magic.size()+16> bytes{};
    const auto format = session_cid ? session_magic : magic;
    std::copy(format.begin(),format.end(),bytes.begin());
    const auto id = account.value(), seconds = static_cast<std::uint64_t>(time);
    for (unsigned i = 0; i < 8; ++i) {
        bytes[magic.size()+i] = static_cast<unsigned char>(id >> ((7-i)*8));
        bytes[magic.size()+8+i] = static_cast<unsigned char>(seconds >> ((7-i)*8));
    }
    return bytes;
}
using Context = std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
std::string seal(const std::array<unsigned char,32>& key,AccountId account,Timestamp time,std::string_view password,bool session_cid) {
    std::string output(magic.size()+nonce_bytes+password.size()+tag_bytes,'\0');
    const auto format = session_cid ? session_magic : magic;
    std::copy(format.begin(),format.end(),output.begin());
    auto* raw = reinterpret_cast<unsigned char*>(output.data());
    auto* nonce = raw+magic.size(); auto* cipher = nonce+nonce_bytes;
    Context context(EVP_CIPHER_CTX_new(),&EVP_CIPHER_CTX_free);
    const auto associated = aad(account,time,session_cid); int count = 0, final = 0;
    if (!context || RAND_bytes(nonce,static_cast<int>(nonce_bytes)) != 1 ||
        EVP_EncryptInit_ex(context.get(),EVP_aes_256_gcm(),nullptr,key.data(),nonce) != 1 ||
        EVP_EncryptUpdate(context.get(),nullptr,&count,associated.data(),static_cast<int>(associated.size())) != 1 ||
        EVP_EncryptUpdate(context.get(),cipher,&count,reinterpret_cast<const unsigned char*>(password.data()),static_cast<int>(password.size())) != 1 ||
        count != static_cast<int>(password.size()) || EVP_EncryptFinal_ex(context.get(),cipher+count,&final) != 1 || final != 0 ||
        EVP_CIPHER_CTX_ctrl(context.get(),EVP_CTRL_GCM_GET_TAG,static_cast<int>(tag_bytes),cipher+password.size()) != 1) {
        OPENSSL_cleanse(output.data(),output.size()); fail(AdcCredentialErrorKind::crypto);
    }
    return output;
}
void open(const std::array<unsigned char,32>& key,AccountId account,Timestamp time,std::string_view record,PlainSecret& output,bool session_cid) {
    if (!record.starts_with(session_cid ? session_magic : magic) || record.size() <= magic.size()+nonce_bytes+tag_bytes ||
        record.size() > magic.size()+nonce_bytes+tag_bytes+1024 || time < 0 || time > max_timestamp) {
        fail(AdcCredentialErrorKind::invalid_record);
    }
    const auto size = record.size()-magic.size()-nonce_bytes-tag_bytes;
    const auto* raw = reinterpret_cast<const unsigned char*>(record.data());
    const auto* nonce = raw+magic.size(); const auto* cipher = nonce+nonce_bytes;
    std::array<unsigned char,tag_bytes> tag{};
    std::copy_n(cipher+size,tag.size(),tag.begin());
    const auto associated = aad(account,time,session_cid); Context context(EVP_CIPHER_CTX_new(),&EVP_CIPHER_CTX_free);
    int count = 0, final = 0;
    if (!context || EVP_DecryptInit_ex(context.get(),EVP_aes_256_gcm(),nullptr,key.data(),nonce) != 1 ||
        EVP_DecryptUpdate(context.get(),nullptr,&count,associated.data(),static_cast<int>(associated.size())) != 1 ||
        EVP_DecryptUpdate(context.get(),output.bytes.data(),&count,cipher,static_cast<int>(size)) != 1 || count != static_cast<int>(size) ||
        EVP_CIPHER_CTX_ctrl(context.get(),EVP_CTRL_GCM_SET_TAG,static_cast<int>(tag.size()),tag.data()) != 1 ||
        EVP_DecryptFinal_ex(context.get(),output.bytes.data()+count,&final) != 1 || final != 0) {
        fail(AdcCredentialErrorKind::crypto);
    }
    output.size = size;
    try { detail::validate_password(output.view()); }
    catch (const RegistrationError&) { fail(AdcCredentialErrorKind::invalid_record); }
}
void require_storage(database::Connection& connection) {
    const auto status = database::inspect_migrations(connection);
    if (status.dirty || status.pending || status.current_version < 6) { fail(AdcCredentialErrorKind::schema); }
    const auto engine = connection.query("SELECT ENGINE FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_account_adc_credentials'",{},{1,1,64,64});
    if (engine.rows.size() != 1 || engine.rows[0][0] != "InnoDB") { fail(AdcCredentialErrorKind::schema); }
    const auto columns = connection.query("SELECT COLUMN_NAME,DATA_TYPE,COLUMN_TYPE,IS_NULLABLE,CHARACTER_MAXIMUM_LENGTH,EXTRA FROM information_schema.columns WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_account_adc_credentials' ORDER BY ORDINAL_POSITION",{},{4,6,128,2048});
    constexpr std::array<std::string_view,3> names{"account_id","secret","created_at"};
    if (columns.rows.size() != names.size()) { fail(AdcCredentialErrorKind::schema); }
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto& row = columns.rows[i];
        if (row[0] != names[i] || row[3] != "NO" || row[5] != "") { fail(AdcCredentialErrorKind::schema); }
        if (i == 1) {
            if (row[1] != "varbinary" || row[4] != "1100") { fail(AdcCredentialErrorKind::schema); }
        } else if (row[1] != "bigint" || !row[2] || row[2]->find("unsigned") != std::string::npos) { fail(AdcCredentialErrorKind::schema); }
    }
    const auto keys = connection.query("SELECT COLUMN_NAME,NON_UNIQUE,SEQ_IN_INDEX,SUB_PART FROM information_schema.statistics WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_account_adc_credentials' AND INDEX_NAME='PRIMARY'",{},{2,4,64,256});
    if (keys.rows.size() != 1 || keys.rows[0][0] != "account_id" || keys.rows[0][1] != "0" || keys.rows[0][2] != "1" || keys.rows[0][3]) { fail(AdcCredentialErrorKind::schema); }
    const auto fk = connection.query("SELECT COLUMN_NAME,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME,REFERENCED_TABLE_SCHEMA=DATABASE() FROM information_schema.key_column_usage WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_account_adc_credentials' AND CONSTRAINT_NAME='dc24h_adc_credentials_account'",{},{2,4,64,256});
    if (fk.rows.size() != 1 || fk.rows[0][0] != "account_id" || fk.rows[0][1] != "dc24h_accounts" || fk.rows[0][2] != "id" || fk.rows[0][3] != "1") { fail(AdcCredentialErrorKind::schema); }
}
}
namespace detail {
void require_adc_credentials_schema(database::Connection& connection) { require_storage(connection); }
}
AdcCredentialError::AdcCredentialError(AdcCredentialErrorKind kind) : std::runtime_error([kind] {
    switch (kind) {
    case AdcCredentialErrorKind::input: return "Invalid ADC credential input";
    case AdcCredentialErrorKind::proof: return "ADC credential enrollment proof failed";
    case AdcCredentialErrorKind::conflict: return "ADC credential already enrolled";
    case AdcCredentialErrorKind::mapping: return "ADC credential requires an account identity mapping";
    case AdcCredentialErrorKind::schema: return "ADC authentication requires compatible current storage";
    case AdcCredentialErrorKind::invalid_record: return "Invalid stored ADC credential or identity";
    case AdcCredentialErrorKind::crypto: return "ADC credential cryptography failed";
    case AdcCredentialErrorKind::same_password: return "ADC password must differ from the account password";
    }
    return "ADC authentication failed";
}()),kind_(kind) {}
AdcSecretKey::~AdcSecretKey() { OPENSSL_cleanse(bytes_.data(),bytes_.size()); }
std::shared_ptr<const AdcSecretKey> AdcSecretKey::load(const std::string& path) {
    auto encoded = security::read_private_secret(path); EraseString erase{encoded};
    if (encoded.size() != 64) { fail(AdcCredentialErrorKind::input); }
    auto key = std::shared_ptr<AdcSecretKey>(new AdcSecretKey);
    const auto digit = [](char value) -> unsigned char {
        if (value >= '0' && value <= '9') { return static_cast<unsigned char>(value-'0'); }
        if (value >= 'a' && value <= 'f') { return static_cast<unsigned char>(value-'a'+10); }
        fail(AdcCredentialErrorKind::input);
    };
    for (std::size_t i = 0; i < key->bytes_.size(); ++i) { key->bytes_[i] = static_cast<unsigned char>((digit(encoded[i*2]) << 4) | digit(encoded[i*2+1])); }
    return key;
}
void AdcCredentialService::enroll(AccountId account,std::string_view account_password,std::string_view adc_password,Timestamp time) {
    (void)enroll_credential(account, account_password, adc_password, time, Enrollment::separate_password);
}
StoredAccount AdcCredentialService::enroll_account(AccountId account, std::string_view account_password,
    std::string_view adc_password, Timestamp time) {
    return enroll_credential(account, account_password, adc_password, time, Enrollment::active_account);
}
StoredAccount AdcCredentialService::enroll_pinger(AccountId account, std::string_view account_password,
    std::string_view adc_password, Timestamp time) {
    return enroll_credential(account, account_password, adc_password, time, Enrollment::pinger_password);
}
StoredAccount AdcCredentialService::enroll_owner(AccountId account, std::string_view account_password,
    std::string_view adc_password, Timestamp time, bool shared, const IdentityKey* identity) {
    if (!shared && !identity) { fail(AdcCredentialErrorKind::input); }
    return enroll_credential(account, account_password, adc_password, time,
        shared ? Enrollment::shared_owner : Enrollment::owner_password, identity);
}
StoredAccount AdcCredentialService::enroll_credential(AccountId account, std::string_view account_password,
    std::string_view adc_password, Timestamp time, Enrollment mode, const IdentityKey* owner_identity) {
    if (time < 0 || time > max_timestamp) { fail(AdcCredentialErrorKind::input); }
    detail::validate_password(adc_password);
    AccountRepository repository(connection_);
    auto stored = repository.find_by_id(account);
    const bool owner_enrollment = mode == Enrollment::owner_password || mode == Enrollment::shared_owner;
    if (!stored || time < stored->account.times().created_at ||
        (mode == Enrollment::pinger_password && stored->account.role() != Role::pinger) ||
        (owner_enrollment && stored->account.role() != Role::owner)) { fail(AdcCredentialErrorKind::input); }
    if (mode == Enrollment::active_account && (stored->account.status() != Status::active ||
        stored->account.role() == Role::owner || stored->account.role() == Role::pinger)) {
        fail(AdcCredentialErrorKind::input);
    }
    RegistrationService(connection_).require_credentials_schema();
    require_storage(connection_);
    struct EraseProof {
        database::Result& result;
        ~EraseProof() { for (auto& row : result.rows) { for (auto& cell : row) {
            if (cell && !cell->empty()) { OPENSSL_cleanse(cell->data(),cell->size()); }
        } } }
    };
    auto captured = connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=?",
        parameters(account.value()),{1,2,192,256});
    EraseProof erase_captured{captured};
    if (captured.rows.size() != 1 || captured.rows[0].size() != 2 || !captured.rows[0][0]) { fail(AdcCredentialErrorKind::proof); }
    const auto credential_time = number<Timestamp>(captured.rows[0][1]);
    if (credential_time < stored->account.times().created_at || credential_time > stored->account.times().updated_at) { fail(AdcCredentialErrorKind::invalid_record); }
    try {
        if (!detail::verify_password(account_password,*captured.rows[0][0])) { fail(AdcCredentialErrorKind::proof); }
    } catch (const PasswordSecurityError&) { fail(AdcCredentialErrorKind::invalid_record);
    } catch (const RegistrationError& error) {
        fail(error.kind() == RegistrationErrorKind::crypto ? AdcCredentialErrorKind::crypto : AdcCredentialErrorKind::input);
    }
    const bool same_password = account_password.size() == adc_password.size() &&
        CRYPTO_memcmp(account_password.data(),adc_password.data(),account_password.size()) == 0;
    if (same_password) { fail(AdcCredentialErrorKind::same_password); }
    IdentityRepository identities(connection_);
    identities.require_schema();
    auto transaction = connection_.transaction();
    if (repository.locked_in_transaction(account) != stored) { fail(AdcCredentialErrorKind::conflict); }
    const auto identity = identities.locked_by_account(account);
    if (owner_identity && identity && identity->identity != *owner_identity) { fail(AdcCredentialErrorKind::mapping); }
    if (owner_enrollment && !owner_identity && identity) { fail(AdcCredentialErrorKind::mapping); }
    const bool activate_owner = mode == Enrollment::shared_owner && stored->account.status() == Status::disabled;
    if (mode == Enrollment::shared_owner) {
        const auto mailbox = connection_.query(
            "SELECT verified_at FROM dc24h_emails WHERE account_id=? AND initial_owner=1 FOR UPDATE",
            parameters(account.value()), {1,1,20,20});
        if (mailbox.rows.size() != 1 ||
            (activate_owner && (mailbox.rows[0][0] || stored->revision != 1 || time < stored->account.times().updated_at))) {
            fail(AdcCredentialErrorKind::input);
        }
    }
    auto current = connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=? FOR UPDATE",
        parameters(account.value()),{1,2,192,256});
    EraseProof erase_current{current};
    if (current.rows != captured.rows) { fail(AdcCredentialErrorKind::proof); }
    if (owner_identity && !identity) { (void)identities.insert(account, *owner_identity, time); }
    // Preserve the historic envelope for mapped accounts. Login authenticates
    // the CID proved by the live session.
    auto encrypted = seal(key_.bytes_,account,time,adc_password,!owner_identity && !identity); EraseString erase{encrypted};
    try {
        const auto written = connection_.execute_prepared("INSERT INTO dc24h_account_adc_credentials(account_id,secret,created_at) VALUES (?,?,?)",
            parameters(account.value(),database::Bytes(encrypted.begin(),encrypted.end()),time));
        if (written.affected_rows != 1) { fail(AdcCredentialErrorKind::invalid_record); }
    } catch (const database::Error& error) {
        if (error.kind() == database::ErrorKind::constraint && error.native_code() == 1062 && !error.outcome_unknown()) { fail(AdcCredentialErrorKind::conflict); }
        throw;
    }
    if (activate_owner) {
        const auto active = stored->account.with_access(Role::owner, Status::active, time);
        *stored = repository.update_in_transaction(*stored, std::get<Account>(active));
    }
    transaction.commit();
    return std::move(*stored);
}
struct AdcAuthenticationDirectory::Impl {
    struct Record {
        AccountId id;
        bool session_cid;
        Role role;
        Status status;
        std::optional<std::string> secret;
        Timestamp created_at;

        [[nodiscard]] bool admits(bool tls_required, users::Transport transport) const noexcept {
            return status == Status::active && secret &&
                (!(tls_required || session_cid) || transport == users::Transport::adcs);
        }
        [[nodiscard]] bool same_credential(const Record& other) const noexcept {
            return created_at == other.created_at && secret == other.secret;
        }
        bool operator==(const Record&) const = default;
    };
    std::shared_ptr<const AdcSecretKey> key;
    std::size_t max_accounts;
    bool require_tls;
    std::vector<Record> records;
    // Transparent allocation-free lookups on the reactor.
    struct Hash { using is_transparent = void; std::size_t operator()(std::string_view value) const noexcept { return std::hash<std::string_view>{}(value); } };
    std::unordered_map<std::string,std::size_t,Hash,std::equal_to<>> nicknames;

    [[nodiscard]] const Record* find_by_name(std::string_view nickname) const noexcept {
        const auto found = nicknames.find(nickname);
        return found == nicknames.end() ? nullptr : &records[found->second];
    }
    [[nodiscard]] const Record* find_by_id(std::uint64_t account) const noexcept {
        const auto found = std::ranges::lower_bound(records, account, {}, [](const Record& record) {
            return record.id.value();
        });
        return found == records.end() || found->id.value() != account ? nullptr : &*found;
    }
};
AdcAuthenticationDirectory::AdcAuthenticationDirectory(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
AdcAuthenticationDirectory::~AdcAuthenticationDirectory() = default;
std::shared_ptr<const AdcAuthenticationDirectory> AdcAuthenticationDirectory::load(database::Connection& connection,
    std::shared_ptr<const AdcSecretKey> key,std::size_t max_accounts,bool require_tls) {
    if (!key || max_accounts == 0 || max_accounts > 4096) { fail(AdcCredentialErrorKind::input); }
    IdentityRepository(connection).require_schema();
    require_storage(connection);
    return std::shared_ptr<const AdcAuthenticationDirectory>(new AdcAuthenticationDirectory(
        read(connection, std::move(key), max_accounts, require_tls, nullptr)));
}
std::shared_ptr<const AdcAuthenticationDirectory> AdcAuthenticationDirectory::reload(database::Connection& connection) const {
    const auto state = database::inspect_migrations(connection);
    if (state.dirty || state.pending || state.current_version < 6) { fail(AdcCredentialErrorKind::schema); }
    auto next = read(connection, impl_->key, impl_->max_accounts, impl_->require_tls, impl_.get());
    if (next->records == impl_->records && next->nicknames == impl_->nicknames) { return {}; }
    return std::shared_ptr<const AdcAuthenticationDirectory>(new AdcAuthenticationDirectory(std::move(next)));
}
std::unique_ptr<AdcAuthenticationDirectory::Impl> AdcAuthenticationDirectory::read(database::Connection& connection,
    std::shared_ptr<const AdcSecretKey> key, std::size_t max_accounts, bool require_tls, const Impl* previous) {
    auto impl = std::make_unique<Impl>();
    impl->key = std::move(key);
    impl->max_accounts = max_accounts;
    impl->require_tls = require_tls;
    auto transaction = connection.transaction(database::Snapshot::consistent);
    std::uint64_t after = 0;
    for (;;) {
        const auto result = connection.query(
            "SELECT a.id,a.name,a.role,a.status,a.created_at,a.updated_at,a.last_login_at,i.nickname,c.secret,c.created_at AS credential_created_at "
            "FROM dc24h_accounts a LEFT JOIN dc24h_account_identities i ON a.id=i.account_id "
            "LEFT JOIN dc24h_account_adc_credentials c ON c.account_id=a.id "
            "WHERE a.id>? ORDER BY a.id LIMIT 64",
            parameters(after),{64,10,max_envelope,131072});
        for (const auto& row : result.rows) {
            if (impl->records.size() == max_accounts || row.size() != 10 || !row[1] || !row[2] || !row[3]) {
                fail(AdcCredentialErrorKind::invalid_record);
            }
            const auto id = number<std::uint64_t>(row[0]); const auto role = parse_role(*row[2]); const auto status = parse_status(*row[3]);
            if (id <= after || !role || !status) { fail(AdcCredentialErrorKind::invalid_record); }
            Times times{number<Timestamp>(row[4]),number<Timestamp>(row[5]),{}}; if (row[6]) { times.last_login_at = number<Timestamp>(row[6]); }
            const auto account = Account::create({id,*row[1],*role,*status,times});
            // Legacy rows may supply a nickname, never a CID. New accounts use
            // their account name. Keep both credential envelope formats readable.
            const auto& nickname = row[7] ? *row[7] : *row[1];
            const bool session_cid = row[8] && row[8]->starts_with(session_magic);
            if (!std::holds_alternative<Account>(account) || nickname.empty() ||
                nickname.size() > max_identity_nickname_bytes || !text::valid_public_text(nickname,true) ||
                row[8].has_value() != row[9].has_value()) { fail(AdcCredentialErrorKind::invalid_record); }
            const auto time = row[9] ? number<Timestamp>(row[9]) : Timestamp{0};
            if (row[8] && time < times.created_at) { fail(AdcCredentialErrorKind::invalid_record); }
            Impl::Record record{*AccountId::from_value(id), session_cid, *role, *status, row[8], time};
            const auto* old = previous ? previous->find_by_id(id) : nullptr;
            if (record.secret && (!old || !record.same_credential(*old))) {
                PlainSecret plain;
                open(impl->key->bytes_, record.id, time, *record.secret, plain, session_cid);
            }
            const auto index = impl->records.size();
            // Reserve registered nicknames even before activation or after credential revocation.
            if (!impl->nicknames.emplace(nickname,index).second) { fail(AdcCredentialErrorKind::invalid_record); }
            impl->records.push_back(std::move(record));
            after = id;
        }
        if (result.rows.size() < 64) { break; }
    }
    transaction.commit();
    return impl;
}
adc::AuthenticationPreparation AdcAuthenticationDirectory::prepare(std::string_view nickname,std::string_view /*cid*/,
    users::Transport transport,adc::PasswordChallenge&) const {
    // LoginHub admits only a successfully verified protocol identity. Account
    // authentication is independent of CID: nickname selects the credential,
    // and only successful GPA/PAS proves the password.
    const auto* record = impl_->find_by_name(nickname);
    if (!record) { return adc::GuestAuthentication{}; }
    if (!record->admits(impl_->require_tls, transport)) { return adc::DeniedAuthentication{}; }
    return adc::PasswordAuthentication{record->id.value(),adc::Message{adc::MessageType::info,{},adc::Command::unknown,{},{},{},{},{}},record->role,true};
}
bool AdcAuthenticationDirectory::is_pinger(std::string_view nickname) const noexcept {
    const auto* record = impl_->find_by_name(nickname);
    return record && record->role == Role::pinger && record->status == Status::active && record->secret;
}
std::optional<adc::Message> AdcAuthenticationDirectory::open_challenge(std::uint64_t account,adc::PasswordChallenge& challenge) const {
    const auto* found = impl_->find_by_id(account);
    if (!found || found->status != Status::active || !found->secret) { fail(AdcCredentialErrorKind::invalid_record); }
    PlainSecret plain; open(impl_->key->bytes_,found->id,found->created_at,*found->secret,plain,found->session_cid);
    auto prepared = challenge.issue(plain.view(),adc::SessionHash::tiger192);
    if (!std::holds_alternative<adc::Message>(prepared)) { fail(AdcCredentialErrorKind::crypto); }
    return std::get<adc::Message>(std::move(prepared));
}
bool AdcAuthenticationDirectory::allows_identity(std::string_view nickname,std::string_view /*cid*/,std::optional<std::uint64_t> account) const noexcept {
    const auto* record = impl_->find_by_name(nickname);
    if (!account) { return !record; }
    // The session has already verified Tiger(PID)==CID; INF cannot change ID.
    return record && record->id.value() == *account;
}
std::optional<Role> AdcAuthenticationDirectory::revalidate(const adc::AuthenticationSource& previous, std::string_view nickname,
    users::Transport transport, std::uint64_t account) const noexcept {
    const auto* old = dynamic_cast<const AdcAuthenticationDirectory*>(&previous);
    const auto* record = impl_->find_by_name(nickname);
    const auto* proved = old ? old->impl_->find_by_name(nickname) : nullptr;
    if (!record || !proved || record->id.value() != account || proved->id != record->id ||
        !record->admits(impl_->require_tls, transport) || !record->same_credential(*proved)) { return {}; }
    return record->role;
}
} // namespace dc24h::accounts
