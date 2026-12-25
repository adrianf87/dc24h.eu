#include "internal.hpp"

namespace dc24h::accounts {
using namespace management_detail;

namespace {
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
bool emails_present(database::Connection& c) {
    return c.scalar("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() "
                    "AND table_name='dc24h_emails'") == "1";
}
void lock_mailbox(database::Connection& c, std::uint64_t id) {
    (void)c.query("SELECT account_id FROM dc24h_emails WHERE account_id=? FOR UPDATE",
                  parameters(id), {1, 1, 20, 32});
}
// Hub Owner transfer leaves mailboxes untouched. A WebAdmin-only Owner cannot
// transfer while another Owner exists. The sole Owner with the initial_owner
// mailbox is the shared Owner; transfer then moves that mailbox to a successor
// that has no email row.
bool transfer_moves_mailbox(database::Connection& c, const StoredAccount& owner,
    const StoredAccount& successor, bool locked) {
    if (!emails_present(c)) { return false; }
    const auto owner_id = owner.account.id().value();
    const auto successor_id = successor.account.id().value();
    if (locked) {
        if (owner_id < successor_id) { lock_mailbox(c, owner_id); lock_mailbox(c, successor_id); }
        else { lock_mailbox(c, successor_id); lock_mailbox(c, owner_id); }
    }
    if (c.scalar("SELECT COUNT(*) FROM dc24h_emails WHERE account_id=? AND initial_owner=1",
                 {std::to_string(owner_id)}) != "1") {
        return false;
    }
    if (c.scalar("SELECT COUNT(*) FROM dc24h_accounts WHERE role='owner' AND id<>?",
                 {std::to_string(owner_id)}) != "0") {
        fail(ManagementErrorKind::unauthorized);
    }
    if (c.scalar("SELECT COUNT(*) FROM dc24h_emails WHERE account_id=?",
                 {std::to_string(successor_id)}) != "0") {
        fail(ManagementErrorKind::unauthorized);
    }
    return true;
}
} // namespace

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
    // A shared Owner already holds the hub slot through the initial_owner mailbox
    // and an enrolled ADC credential. Dual-owner installs keep a mailbox Owner
    // without ADC, so Hub Owner bootstrap remains available until that share.
    if (!stage4_email && web_tables && connection_.scalar(
            "SELECT COUNT(*) FROM dc24h_accounts a JOIN dc24h_emails e ON e.account_id=a.id "
            "JOIN dc24h_account_adc_credentials c ON c.account_id=a.id "
            "WHERE a.role='owner' AND e.initial_owner=1") != "0") {
        fail(ManagementErrorKind::unauthorized);
    }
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
    const bool moves_mailbox = transfer_moves_mailbox(connection_, owner, successor, false);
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
    if (transfer_moves_mailbox(connection_, owner, successor, true) != moves_mailbox) { fail(ManagementErrorKind::stale); }
    OwnershipTransfer result{repository.update_in_transaction(owner,former),repository.update_in_transaction(successor,next)};
    if (moves_mailbox && connection_.execute_prepared(
            "UPDATE dc24h_emails SET account_id=? WHERE account_id=? AND initial_owner=1",
            parameters(successor.account.id().value(), owner.account.id().value())).affected_rows != 1) {
        fail(ManagementErrorKind::invalid_record);
    }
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
