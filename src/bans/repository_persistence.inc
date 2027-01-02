void Repository::require_schema(){
    const auto status=database::inspect_migrations(connection_);if(status.dirty||status.pending||status.current_version<8){fail(ErrorKind::schema);}
    if(connection_.scalar("SELECT ENGINE FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_bans'")!="InnoDB"){fail(ErrorKind::schema);}
    const auto result=connection_.query("SELECT COLUMN_NAME,DATA_TYPE,IS_NULLABLE,CHARACTER_MAXIMUM_LENGTH,EXTRA,COLUMN_TYPE FROM information_schema.columns WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_bans' ORDER BY ORDINAL_POSITION",{},{10,6,128,4096});
    constexpr std::array<std::string_view,10> names{"id","kind","subject","reason","created_at","expires_at","created_by","revoked_at","revoked_by","revision"};
    if(result.rows.size()!=names.size()){fail(ErrorKind::schema);}
    for(std::size_t i=0;i<names.size();++i){const auto& row=result.rows[i];const bool bytes=i>=1&&i<=3,nullable=i==5||i==7||i==8;
        if(row[0]!=names[i]||row[1]!=(bytes?"varbinary":"bigint")||row[2]!=(nullable?"YES":"NO")||row[4]!=(i==0?"auto_increment":"")||
            (bytes&&row[3]!=(i==1?"16":i==2?"64":"256"))||(!bytes&&(!row[5]||row[5]->find("unsigned")!=std::string::npos))){fail(ErrorKind::schema);}}
    if(connection_.scalar("SELECT COUNT(*) FROM information_schema.key_column_usage WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_bans' AND REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME='dc24h_accounts' AND REFERENCED_COLUMN_NAME='id' AND ((CONSTRAINT_NAME='dc24h_bans_creator' AND COLUMN_NAME='created_by') OR (CONSTRAINT_NAME='dc24h_bans_revoker' AND COLUMN_NAME='revoked_by'))")!="2"){fail(ErrorKind::schema);}
    if(connection_.scalar("SELECT COUNT(*) FROM information_schema.statistics WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_bans' AND INDEX_NAME='PRIMARY' AND COLUMN_NAME='id' AND NON_UNIQUE=0 AND SEQ_IN_INDEX=1 AND SUB_PART IS NULL")!="1"){fail(ErrorKind::schema);}
}
std::optional<Record> Repository::find(std::uint64_t id){
    if(!id||id>std::uint64_t(std::numeric_limits<std::int64_t>::max())){fail(ErrorKind::invalid_input);}require_schema();
    const auto result=connection_.query("SELECT "+std::string(columns)+" FROM dc24h_bans WHERE id=?",params(id),{1,10,256,2048});
    return result.rows.empty()?std::nullopt:std::optional<Record>{decode(result.rows.at(0))};
}
std::optional<PolicyRecord> Repository::find_with_policy(std::uint64_t id) {
    if (!id || id > std::uint64_t(std::numeric_limits<std::int64_t>::max())) { fail(ErrorKind::invalid_input); }
    require_schema();
    // Both values use one InnoDB read view, including when a revoke commits during the lookup.
    auto result = connection_.query("SELECT " + std::string(columns) + ",(SELECT COALESCE(MAX(id),0) "
        "FROM dc24h_audit_events WHERE target_kind='ban' AND target_id=?) FROM dc24h_bans WHERE id=?",
        params(id,id), {1,11,256,2048});
    if (result.rows.empty()) { return {}; }
    auto& row = result.rows.front();
    const auto revision = number(row.back(),true);
    row.pop_back();
    return PolicyRecord{decode(row), revision};
}
std::vector<Record> Repository::list(std::uint64_t after,Filter filter,Timestamp now,std::size_t limit){
    if(after>std::uint64_t(std::numeric_limits<std::int64_t>::max())||now<0||now>accounts::max_timestamp||
       filter_key(filter).empty()||limit==0||limit>page_size+1){fail(ErrorKind::invalid_input);}require_schema();
    std::string predicate;auto parameters=params(after);
    switch(filter){
    case Filter::all:break;
    case Filter::active:predicate=" AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)";parameters.emplace_back(now);break;
    case Filter::permanent:predicate=" AND revoked_at IS NULL AND expires_at IS NULL";break;
    case Filter::temporary:predicate=" AND revoked_at IS NULL AND expires_at>?";parameters.emplace_back(now);break;
    case Filter::expired:predicate=" AND revoked_at IS NULL AND expires_at<=?";parameters.emplace_back(now);break;
    case Filter::revoked:predicate=" AND revoked_at IS NOT NULL";break;
    }
    const auto result=connection_.query("SELECT "+std::string(columns)+" FROM dc24h_bans WHERE id>?"+predicate+
        " ORDER BY id LIMIT "+std::to_string(limit),parameters,{limit,10,256,16384});
    std::vector<Record> records;records.reserve(result.rows.size());for(const auto& row:result.rows){records.push_back(decode(row));}return records;
}
std::shared_ptr<const Directory> Repository::load(Timestamp now){
    if(now<0||now>accounts::max_timestamp){fail(ErrorKind::invalid_input);}require_schema();
    auto transaction=connection_.transaction(database::Snapshot::consistent);std::vector<Rule> rules;std::uint64_t after{};
    const auto revision = policy_revision();
    for(;;){
        const auto result=connection_.query("SELECT "+std::string(columns)+" FROM dc24h_bans WHERE id>? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) ORDER BY id LIMIT 1024",params(after,now),{1024,10,256,1024*1024});
        for(const auto& row:result.rows){const auto r=decode(row);if(rules.size()==max_active_bans){fail(ErrorKind::capacity);}rules.push_back({r.kind,r.subject,r.expires_at,r.id,r.revision});after=r.id;}
        if(result.rows.size()<1024){break;}
    }
    std::vector<FeatureRule> restrictions;
    after = 0;
    for (;;) {
        const auto rows = connection_.query("SELECT id,account_id,scope,starts_at,COALESCE(shortened_until,ends_at) "
            "FROM dc24h_account_restrictions WHERE id>? AND revoked_at IS NULL AND COALESCE(shortened_until,ends_at)>? "
            "ORDER BY id LIMIT 512", params(after,now), {512,5,32,131072});
        for (const auto& row : rows.rows) {
            if (restrictions.size() == max_active_bans) { fail(ErrorKind::capacity); }
            const auto scope = row[2] ? parse_feature(*row[2]) : std::nullopt;
            if (!scope) { fail(ErrorKind::invalid_record); }
            restrictions.push_back({number(row[1]), *scope, static_cast<Timestamp>(number(row[3], true)),
                static_cast<Timestamp>(number(row[4]))});
            after = number(row[0]);
        }
        if (rows.rows.size() < 512) { break; }
    }
    const auto exceptions = connection_.query(
        "SELECT ban_id,account_id,ends_at FROM dc24h_ban_ip_exceptions "
        "WHERE revoked_at IS NULL AND ends_at>? ORDER BY id LIMIT 65", params(now), {65,3,32,8192});
    if (exceptions.rows.size() > 64) { fail(ErrorKind::capacity); }
    std::vector<IpException> exemptions;
    for (const auto& row : exceptions.rows) {
        exemptions.push_back({number(row[0]),number(row[1]),static_cast<Timestamp>(number(row[2]))});
    }
    std::vector<Duty> duties;
    after = 0;
    for (;;) {
        const auto rows = connection_.query("SELECT " + std::string(duty_columns) + " FROM dc24h_moderation_duties "
            "WHERE account_id>? ORDER BY account_id LIMIT 512", params(after), {512,7,32,131072});
        for (const auto& row : rows.rows) {
            if (duties.size() == max_active_bans) { fail(ErrorKind::capacity); }
            duties.push_back(decode_duty(row));
            after = duties.back().account_id;
        }
        if (rows.rows.size() < 512) { break; }
    }
    auto directory=std::make_shared<const Directory>(rules, revision, restrictions, exemptions, duties);
    transaction.commit();return directory;
}
std::optional<Duty> Repository::duty(std::uint64_t actor, bool lock) {
    const auto rows = connection_.query("SELECT " + std::string(duty_columns) + " FROM dc24h_moderation_duties WHERE account_id=?" +
        (lock ? " FOR UPDATE" : ""), params(actor), {1,7,32,256});
    return rows.rows.empty() ? std::nullopt : std::optional{decode_duty(rows.rows.front())};
}
std::uint64_t Repository::policy_revision() {
    // Ban mutations serialize under the catalog lock and append audit in the same transaction.
    return number(connection_.scalar(
        "SELECT COALESCE(MAX(id),0) FROM dc24h_audit_events WHERE target_kind='ban'"), true);
}
std::vector<Record> Repository::overlaps(const Record& record, Timestamp now) {
    require_schema();
    auto transaction = connection_.transaction(database::Snapshot::consistent);
    std::optional<std::string> mapped;
    if (record.kind == Kind::account) {
        mapped = connection_.scalar("SELECT MAX(cid) FROM dc24h_account_identities WHERE account_id=?", {record.subject});
    } else if (record.kind == Kind::cid) {
        mapped = connection_.scalar("SELECT MAX(account_id) FROM dc24h_account_identities WHERE cid=?", {record.subject});
    }
    std::vector<Record> matches;
    std::uint64_t after{};
    for (std::size_t scanned = 0; scanned < max_active_bans && matches.size() < page_size; scanned += 128) {
        const auto rows = connection_.query("SELECT " + std::string(columns) + " FROM dc24h_bans "
            "WHERE id>? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) ORDER BY id LIMIT 128",
            params(after,now), {128,10,256,131072});
        for (const auto& row : rows.rows) {
            auto candidate = decode(row);
            after = candidate.id;
            if (candidate.id == record.id) { continue; }
            const bool exact = record.kind == candidate.kind && record.subject == candidate.subject;
            const bool linked = record.kind != candidate.kind && candidate.kind != Kind::ip && mapped == candidate.subject;
            const bool network = record.kind == Kind::ip && candidate.kind == Kind::ip &&
                (narrower_address(record.subject, candidate.subject) || narrower_address(candidate.subject, record.subject));
            if (exact || linked || network) { matches.push_back(std::move(candidate)); }
            if (matches.size() == page_size) { break; }
        }
        if (rows.rows.size() < 128) { break; }
    }
    transaction.commit();
    return matches;
}
namespace {
Record candidate_for(std::uint64_t actor, const Proposal& proposal, Timestamp now) {
    const auto canonical = canonical_subject(proposal.kind, proposal.subject);
    if (!canonical) { fail(ErrorKind::invalid_input); }
    Record candidate{1, proposal.kind, *canonical, std::string(proposal.reason), now, proposal.expires_at, actor, {}, {}, 1};
    try { validate(candidate); } catch (const Error&) { fail(ErrorKind::invalid_input); }
    return candidate;
}
}

Record Service::create(const accounts::StoredAccount& actor, std::string_view proof, Kind kind, std::string_view subject,
    std::string_view reason, std::optional<Timestamp> expires, Timestamp now) {
    return create_impl(actor, proof, kind, subject, reason, expires, now);
}
