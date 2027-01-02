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
