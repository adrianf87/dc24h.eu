#include "dc24h/accounts/management.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/accounts/password_security.hpp"
#include "dc24h/accounts/registration.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/security/roles.hpp"
#include "registration_internal.hpp"
#include "adc_storage_internal.hpp"

#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <charconv>
#include <chrono>
#include <limits>
#include <type_traits>
#include <utility>

namespace dc24h::accounts {
namespace {
[[noreturn]] void fail(ManagementErrorKind kind) { throw ManagementError(kind); }
template<class... T> database::Parameters parameters(T&&... values) {
    database::Parameters result; result.reserve(sizeof...(T));
    (result.emplace_back(std::forward<T>(values)),...); return result;
}
struct EraseResult {
    database::Result& result;
    ~EraseResult() { for (auto& row : result.rows) { for (auto& cell : row) {
        if (cell && !cell->empty()) { OPENSSL_cleanse(cell->data(),cell->size()); }
    } } }
};
struct EraseParameters {
    database::Parameters& parameters;
    ~EraseParameters() { for (auto& item : parameters) {
        if (auto* value = std::get_if<database::Bytes>(&item); value && !value->empty()) {
            OPENSSL_cleanse(value->data(),value->size());
        }
    } }
};
void valid_snapshot(const StoredAccount& value) {
    if (!value.account.valid() || value.revision == 0 ||
        value.revision >= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) { fail(ManagementErrorKind::invalid_input); }
}
void valid_credential(const database::Result& result, const StoredAccount& owner) {
    if (result.rows.size() != 1 || result.rows[0].size() != 2 || !result.rows[0][0] || !result.rows[0][1]) {
        fail(ManagementErrorKind::invalid_record);
    }
    const auto& encoded = *result.rows[0][1]; Timestamp time{};
    const auto [end,error] = std::from_chars(encoded.data(),encoded.data()+encoded.size(),time);
    if (error != std::errc{} || end != encoded.data()+encoded.size() || std::to_string(time) != encoded ||
        time < owner.account.times().created_at || time > owner.account.times().updated_at) { fail(ManagementErrorKind::invalid_record); }
}
std::string ownership_lock_name(database::Connection& c) {
    const auto name = c.scalar("SELECT DATABASE()");
    if (!name) { fail(ManagementErrorKind::schema); }
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(name->data()),name->size(),digest);
    constexpr char hex[] = "0123456789abcdef";
    std::string result = "dc24h:ownership:";
    for (unsigned i = 0; i < 24; ++i) { result += hex[digest[i] >> 4]; result += hex[digest[i] & 15]; }
    return result;
}
struct OwnershipLock {
    database::Connection& connection;
    std::string name;
    ~OwnershipLock() { try { (void)connection.scalar("SELECT RELEASE_LOCK(?)",{name}); } catch (...) {} }
};
void acquire(database::Connection& c, const std::string& name) {
    if (c.scalar("SELECT GET_LOCK(?, 0)",{name}) != "1") { fail(ManagementErrorKind::stale); }
}
void audit_ready(database::Connection& connection) {
    try { audit::Repository(connection).require_schema(); }
    catch (const audit::Error&) { fail(ManagementErrorKind::schema); }
}
void audit_append(database::Connection& connection, std::string_view action, std::uint64_t actor,
    std::uint64_t target, Timestamp time) {
    try { audit::Repository(connection).append_in_transaction(action, actor, "account", target, time); }
    catch (const audit::Error&) { fail(ManagementErrorKind::schema); }
}

bool stage4_mailbox(std::string_view email) {
    constexpr std::string_view alphanumeric = "abcdefghijklmnopqrstuvwxyz0123456789";
    constexpr std::string_view local_chars = "abcdefghijklmnopqrstuvwxyz0123456789.!#$%&'*+/=?^_`{|}~-";
    constexpr std::string_view domain_chars = "abcdefghijklmnopqrstuvwxyz0123456789.-";
    const auto at = email.find('@');
    if (email.size() > 254 || at == 0 || at == email.npos || at + 1 == email.size() ||
        email.find("..") != email.npos) { return false; }
    const auto local = email.substr(0, at);
    const auto domain = email.substr(at + 1);
    return local.find_first_not_of(local_chars) == local.npos &&
        domain.find_first_not_of(domain_chars) == domain.npos &&
        alphanumeric.find(domain.front()) != alphanumeric.npos &&
        alphanumeric.find(domain.back()) != alphanumeric.npos;
}

std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::optional<std::string> recoverable_account(database::Connection& connection, const database::Bytes& digest,
    bool lock = false) {
    const auto now = now_ms();
    auto result = connection.query(
        std::string("SELECT a.id FROM dc24h_password_resets r JOIN dc24h_accounts a ON a.id=r.account_id "
            "JOIN dc24h_emails e ON e.account_id=a.id WHERE r.token=? AND r.delivered=TRUE "
            "AND r.created_at<=? AND r.expires_at>? AND a.status='active' AND a.revision=r.revision "
            "AND e.verified_at=r.verified_at AND UNHEX(SHA2(e.email,256))=r.mailbox_digest") +
            (lock ? " FOR UPDATE" : ""), parameters(digest, now, now), {1, 1, 20, 32});
    return result.rows.empty() ? std::nullopt : std::move(result.rows.front().front());
}

}
ManagementError::ManagementError(ManagementErrorKind kind) : std::runtime_error([kind] {
    switch (kind) {
    case ManagementErrorKind::invalid_input: return "Invalid account management input";
    case ManagementErrorKind::invalid_password: return "Invalid account management password";
    case ManagementErrorKind::unauthorized: return "Account management authorization failed";
    case ManagementErrorKind::stale: return "Account management snapshot is stale";
    case ManagementErrorKind::invalid_record: return "Invalid stored account management credential";
    case ManagementErrorKind::crypto: return "Account management cryptography failed";
    case ManagementErrorKind::schema: return "Account management requires compatible current storage";
    }
    return "Account management failed";
}()),kind_(kind) {}
StoredAccount AccountManagementService::create_account(const StoredAccount& actor,
    std::optional<std::string_view> proof,std::string_view name,std::string_view password,Timestamp time) {
    valid_snapshot(actor);
    if(!security::allows(actor.account.role(),security::Permission::manage_accounts)||actor.account.status()!=Status::active){fail(ManagementErrorKind::unauthorized);}
    if(time<actor.account.times().updated_at||time>max_timestamp){fail(ManagementErrorKind::invalid_input);}
    const auto checked_name=AccountName::create(name);
    if(!checked_name){throw RegistrationError(RegistrationErrorKind::invalid_name);}
    if (proof) { detail::validate_password(*proof); }
    detail::validate_password(password);
    AccountRepository repository(connection_);repository.require_schema();
    RegistrationService(connection_).require_credentials_schema();
    audit_ready(connection_);
    if(repository.find_by_id(actor.account.id())!=actor){fail(ManagementErrorKind::stale);}
    const auto key=parameters(actor.account.id().value());
    auto captured=connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=?",key,{1,2,192,256});
    EraseResult erase_captured{captured};valid_credential(captured,actor);
    if (proof && !detail::verify_password(*proof,*captured.rows[0][0])) { fail(ManagementErrorKind::unauthorized); }
    detail::EncodedPassword verifier;detail::hash_password(password,verifier);
    auto transaction=connection_.transaction();
    if(repository.locked_in_transaction(actor.account.id())!=actor){fail(ManagementErrorKind::stale);}
    auto current=connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=? FOR UPDATE",key,{1,2,192,256});
    EraseResult erase_current{current};valid_credential(current,actor);
    if(current.rows!=captured.rows){fail(ManagementErrorKind::stale);}
    auto result=repository.insert_in_transaction({checked_name->text(),Role::registered,Status::disabled,{time,time,{}}});
    database::Parameters bound;EraseParameters erase_bound{bound};bound.reserve(3);
    bound.emplace_back(result.account.id().value());
    bound.emplace_back(database::Bytes(verifier.bytes.begin(),verifier.bytes.end()));bound.emplace_back(time);
    if(connection_.execute_prepared("INSERT INTO dc24h_account_credentials(account_id,verifier,created_at) VALUES (?,?,?)",bound).affected_rows!=1){
        fail(ManagementErrorKind::invalid_record);
    }
    audit_append(connection_, "accounts.create", actor.account.id().value(), result.account.id().value(), time);
    transaction.commit();return result;
}
StoredAccount AccountManagementService::change_password(const StoredAccount& expected,
    std::optional<std::string_view> current_password,std::string_view new_password,Timestamp time) {
    return perform(Action::change,expected,current_password,expected,new_password,time);
}
void AccountManagementService::recover_password(std::string_view token, std::string_view new_password) {
    if (token.size() != 64 || token.find_first_not_of("0123456789abcdef") != token.npos) {
        fail(ManagementErrorKind::invalid_input);
    }
    database::Bytes digest(SHA256_DIGEST_LENGTH);
    SHA256(reinterpret_cast<const unsigned char*>(token.data()), token.size(), digest.data());
    const auto account = recoverable_account(connection_, digest);
    if (!account) { fail(ManagementErrorKind::unauthorized); }
    std::uint64_t id{};
    const auto [end, error] = std::from_chars(account->data(), account->data() + account->size(), id);
    const auto key = AccountId::from_value(id);
    if (!key || error != std::errc{} || end != account->data() + account->size()) {
        fail(ManagementErrorKind::invalid_record);
    }
    const auto target = AccountRepository(connection_).find_by_id(*key);
    if (!target) { fail(ManagementErrorKind::unauthorized); }
    (void)perform(Action::change, *target, std::nullopt, *target, new_password, now_ms() / 1000, Role::registered, digest);
}
StoredAccount AccountManagementService::disable_account(const StoredAccount& actor,
    std::optional<std::string_view> actor_password,const StoredAccount& expected,Timestamp time) {
    return perform(Action::disable,actor,actor_password,expected,{},time);
}
StoredAccount AccountManagementService::reset_password(const StoredAccount& actor,
    std::optional<std::string_view> actor_password,const StoredAccount& expected,std::string_view new_password,Timestamp time) {
    return perform(Action::reset,actor,actor_password,expected,new_password,time);
}
StoredAccount AccountManagementService::activate_account(const StoredAccount& actor,
    std::optional<std::string_view> actor_password,const StoredAccount& expected,Timestamp time) {
    return perform(Action::activate,actor,actor_password,expected,{},time);
}
StoredAccount AccountManagementService::change_role(const StoredAccount& actor,
    std::optional<std::string_view> proof,const StoredAccount& target,Role role,Timestamp time) {
    return perform(Action::role,actor,proof,target,{},time,role);
}
StoredAccount AccountManagementService::perform(Action action,const StoredAccount& actor,
    std::optional<std::string_view> proof,const StoredAccount& target,std::string_view replacement,Timestamp time,Role role,
    const database::Bytes& recovery_digest) {
    try {
        valid_snapshot(actor); valid_snapshot(target);
        if(action==Action::change&&!security::allows(actor.account.role(),security::Permission::change_own_password)){fail(ManagementErrorKind::unauthorized);}
        if (actor.account.status() != Status::active ||
            (action != Action::change && (actor.account.id() == target.account.id() ||
             !security::can_manage(actor.account.role(),target.account.role())))) { fail(ManagementErrorKind::unauthorized); }
        if(action==Action::role&&!security::can_assign(actor.account.role(),target.account.role(),role)){fail(ManagementErrorKind::unauthorized);}
        if (time < actor.account.times().updated_at || time < target.account.times().updated_at || time > max_timestamp) {
            fail(ManagementErrorKind::invalid_input);
        }
        if (proof) { detail::validate_password(*proof); }
        const bool changes_password = action == Action::change || action == Action::reset;
        if (changes_password) { detail::validate_password(replacement); }
        if (action == Action::change && proof == replacement) { fail(ManagementErrorKind::invalid_password); }
        const auto next = std::get<Account>(target.account.with_access(action==Action::role?role:target.account.role(),
            action == Action::change ? target.account.status() : action == Action::activate ? Status::active : Status::disabled,time));
        AccountRepository repository(connection_);
        repository.require_schema();
        RegistrationService(connection_).require_credentials_schema();
        detail::require_adc_credentials_schema(connection_);
        audit_ready(connection_);
        if (repository.find_by_id(actor.account.id()) != actor || repository.find_by_id(target.account.id()) != target) {
            fail(ManagementErrorKind::stale);
        }
        const auto key = parameters(actor.account.id().value());
        auto captured = connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=?",key,{1,2,192,256});
        EraseResult erase_captured{captured}; valid_credential(captured,actor);
        if (proof && !detail::verify_password(*proof,*captured.rows[0][0])) { fail(ManagementErrorKind::unauthorized); }
        if (!proof && action == Action::change && detail::verify_password(replacement,*captured.rows[0][0])) {
            fail(ManagementErrorKind::invalid_password);
        }
        detail::EncodedPassword verifier;
        if (changes_password) { detail::hash_password(replacement,verifier); }
        // All expensive KDF work precedes locks. The credential record and both
        // account snapshots are checked again in the owning transaction.
        auto transaction = connection_.transaction();
        const auto lock = [&](const StoredAccount& expected) {
            if (repository.locked_in_transaction(expected.account.id()) != expected) { fail(ManagementErrorKind::stale); }
        };
        if (actor.account.id().value() < target.account.id().value()) { lock(actor); lock(target); }
        else { lock(target); if (actor.account.id() != target.account.id()) { lock(actor); } }
        auto current = connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=? FOR UPDATE",key,{1,2,192,256});
        EraseResult erase_current{current}; valid_credential(current,actor);
        if (current.rows != captured.rows) { fail(ManagementErrorKind::stale); }
        if (!recovery_digest.empty() &&
            recoverable_account(connection_, recovery_digest, true) != std::to_string(target.account.id().value())) {
            fail(ManagementErrorKind::unauthorized);
        }
        auto result = repository.update_in_transaction(target,next);
        if (changes_password) {
            database::Parameters bound; EraseParameters erase_bound{bound}; bound.reserve(3);
            bound.emplace_back(target.account.id().value());
            bound.emplace_back(database::Bytes(verifier.bytes.begin(),verifier.bytes.end()));
            bound.emplace_back(time);
            const auto written = connection_.execute_prepared(
                "INSERT INTO dc24h_account_credentials(account_id,verifier,created_at) VALUES (?,?,?) "
                "ON DUPLICATE KEY UPDATE verifier=VALUES(verifier),created_at=VALUES(created_at)",bound);
            if (written.affected_rows < 1 || written.affected_rows > 2) { fail(ManagementErrorKind::invalid_record); }
        }
        if (connection_.execute_prepared("DELETE FROM dc24h_account_adc_credentials WHERE account_id=?",
            parameters(target.account.id().value())).affected_rows > 1) { fail(ManagementErrorKind::invalid_record); }
        if (!recovery_digest.empty()) {
            // The new revision also invalidates existing sessions and login codes.
            (void)connection_.execute_prepared("DELETE FROM dc24h_password_resets WHERE account_id=?", key);
        }
        static_assert(std::is_nothrow_move_constructible_v<StoredAccount>);
        const auto audit_key = action == Action::change ? "accounts.password" : action == Action::disable ? "accounts.disable" :
            action == Action::reset ? "accounts.reset" : action == Action::activate ? "accounts.activate" : "accounts.role";
        audit_append(connection_, audit_key, actor.account.id().value(), target.account.id().value(), time);
        transaction.commit();
        return result;
    } catch (const audit::Error&) { fail(ManagementErrorKind::schema);
    } catch (const RegistrationError& error) {
        fail(error.kind() == RegistrationErrorKind::crypto ? ManagementErrorKind::crypto :
             error.kind() == RegistrationErrorKind::invalid_password ? ManagementErrorKind::invalid_password : ManagementErrorKind::schema);
    } catch (const PasswordSecurityError& error) {
        fail(error.kind() == PasswordSecurityErrorKind::invalid_record ? ManagementErrorKind::invalid_record : ManagementErrorKind::crypto);
    } catch (const AdcCredentialError&) { fail(ManagementErrorKind::schema);
    } catch (const RepositoryError& error) {
        fail(error.kind() == RepositoryErrorKind::stale ? ManagementErrorKind::stale :
             error.kind() == RepositoryErrorKind::schema ? ManagementErrorKind::schema : ManagementErrorKind::invalid_record);
    }
}

StoredAccount AccountManagementService::bootstrap_owner(std::string_view name,
    std::string_view password, Timestamp time, std::optional<std::string_view> stage4_email) {
    if (time < 0 || time > max_timestamp) { fail(ManagementErrorKind::invalid_input); }
    const auto checked = AccountName::create(name);
    if (!checked || (stage4_email && !stage4_mailbox(*stage4_email))) {
        fail(ManagementErrorKind::invalid_input);
    }
    detail::validate_password(password);
    AccountRepository repository(connection_);
    repository.require_schema();
    RegistrationService(connection_).require_credentials_schema();
    detail::require_adc_credentials_schema(connection_);
    audit_ready(connection_);
    detail::EncodedPassword verifier;
    detail::hash_password(password,verifier);
    const auto lock = ownership_lock_name(connection_);
    // MariaDB advisory locks are reference-counted; never borrow/release a
    // caller's existing acquisition. The guard covers failed acquisition too.
    if (connection_.scalar("SELECT IS_USED_LOCK(?) = CONNECTION_ID()",{lock}) == "1") { fail(ManagementErrorKind::stale); }
    OwnershipLock guard{connection_,lock}; acquire(connection_,lock);
    auto transaction = connection_.transaction();
    // Two independent Owners may exist: the hub Owner (no WebAdmin mailbox) and the WebAdmin Owner (initial_owner
    // mailbox). Each kind is still bootstrapped at most once; the other kind never counts against it.
    const bool web_tables = connection_.scalar("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() "
        "AND table_name='dc24h_emails'") == "1";
    if (stage4_email && !web_tables) { fail(ManagementErrorKind::schema); }
    const char* const owners = !web_tables ? "SELECT COUNT(*) FROM dc24h_accounts WHERE role='owner'" :
        stage4_email ? "SELECT COUNT(*) FROM dc24h_accounts a JOIN dc24h_emails e ON e.account_id=a.id "
                       "WHERE a.role='owner' AND e.initial_owner=1" :
                       "SELECT COUNT(*) FROM dc24h_accounts a WHERE a.role='owner' AND NOT EXISTS "
                       "(SELECT 1 FROM dc24h_emails e WHERE e.account_id=a.id AND e.initial_owner=1)";
    if (connection_.scalar(owners) != "0") { fail(ManagementErrorKind::unauthorized); }
    auto result = repository.insert_in_transaction({checked->text(),Role::owner,
        stage4_email ? Status::disabled : Status::active,{time,time,{}}});
    database::Parameters bound; EraseParameters erase{bound}; bound.reserve(3);
    bound.emplace_back(result.account.id().value());
    bound.emplace_back(database::Bytes(verifier.bytes.begin(),verifier.bytes.end())); bound.emplace_back(time);
    if (connection_.execute_prepared("INSERT INTO dc24h_account_credentials(account_id,verifier,created_at) VALUES (?,?,?)",bound).affected_rows != 1) {
        fail(ManagementErrorKind::invalid_record);
    }
    if (stage4_email && connection_.execute_prepared(
        "INSERT INTO dc24h_emails(account_id,email,initial_owner) VALUES (?,?,1)",
        parameters(result.account.id().value(),std::string(*stage4_email))).affected_rows != 1) {
        fail(ManagementErrorKind::invalid_record);
    }
    audit_append(connection_, "ownership.bootstrap", result.account.id().value(), result.account.id().value(), time);
    transaction.commit(); return result;
}
OwnershipTransfer AccountManagementService::transfer_ownership(const StoredAccount& owner,
    std::string_view owner_password, const StoredAccount& successor,
    std::string_view successor_password, Timestamp time) {
    valid_snapshot(owner); valid_snapshot(successor);
    if (owner.account.id() == successor.account.id() || owner.account.role() != Role::owner ||
        successor.account.role() != Role::administrator || owner.account.status() != Status::active ||
        successor.account.status() != Status::active) { fail(ManagementErrorKind::unauthorized); }
    if (time < owner.account.times().updated_at || time < successor.account.times().updated_at || time > max_timestamp) {
        fail(ManagementErrorKind::invalid_input);
    }
    detail::validate_password(owner_password); detail::validate_password(successor_password);
    AccountRepository repository(connection_); repository.require_schema();
    RegistrationService(connection_).require_credentials_schema(); detail::require_adc_credentials_schema(connection_);
    audit_ready(connection_);
    if (repository.find_by_id(owner.account.id()) != owner || repository.find_by_id(successor.account.id()) != successor) { fail(ManagementErrorKind::stale); }
    const auto capture = [&](const StoredAccount& account) {
        return connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=?",parameters(account.account.id().value()),{1,2,192,256});
    };
    auto owner_proof = capture(owner); EraseResult erase_owner{owner_proof}; valid_credential(owner_proof,owner);
    auto target_proof = capture(successor); EraseResult erase_target{target_proof}; valid_credential(target_proof,successor);
    if (!detail::verify_password(owner_password,*owner_proof.rows[0][0]) ||
        !detail::verify_password(successor_password,*target_proof.rows[0][0])) { fail(ManagementErrorKind::unauthorized); }
    const auto former = std::get<Account>(owner.account.with_access(Role::administrator,Status::disabled,time));
    const auto next = std::get<Account>(successor.account.with_access(Role::owner,Status::active,time));
    const auto lock = ownership_lock_name(connection_);
    if (connection_.scalar("SELECT IS_USED_LOCK(?) = CONNECTION_ID()",{lock}) == "1") { fail(ManagementErrorKind::stale); }
    OwnershipLock guard{connection_,lock}; acquire(connection_,lock);
    auto transaction = connection_.transaction();
    const auto check = [&](const StoredAccount& expected, const database::Result& proof) {
        if (repository.locked_in_transaction(expected.account.id()) != expected) { fail(ManagementErrorKind::stale); }
        auto current = connection_.query("SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=? FOR UPDATE",parameters(expected.account.id().value()),{1,2,192,256});
        EraseResult erase_current{current}; valid_credential(current,expected);
        if (current.rows != proof.rows) { fail(ManagementErrorKind::stale); }
    };
    if (owner.account.id().value() < successor.account.id().value()) { check(owner,owner_proof); check(successor,target_proof); }
    else { check(successor,target_proof); check(owner,owner_proof); }
    OwnershipTransfer result{repository.update_in_transaction(owner,former),repository.update_in_transaction(successor,next)};
    for (const auto& value : {owner.account.id(),successor.account.id()}) {
        if (connection_.execute_prepared("DELETE FROM dc24h_account_adc_credentials WHERE account_id=?",parameters(value.value())).affected_rows > 1) {
            fail(ManagementErrorKind::invalid_record);
        }
    }
    static_assert(std::is_nothrow_move_constructible_v<OwnershipTransfer>);
    audit_append(connection_, "ownership.transfer", owner.account.id().value(), successor.account.id().value(), time);
    transaction.commit(); return result;
}
} // namespace dc24h::accounts
