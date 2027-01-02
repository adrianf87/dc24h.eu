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
