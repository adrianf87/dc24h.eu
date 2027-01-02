void batch_role_exchange() {
    using accounts::Role;
    using users::AuthenticatedRoleChange;
    users::Limits limits{6, 4};
    limits.max_users_by_rank.fill(1);
    users::SessionManager sessions(limits);
    add_authenticated(sessions, 1, Role::administrator);
    add_authenticated(sessions, 2, Role::registered);
    add_authenticated(sessions, 3, Role::vip);
    add_authenticated(sessions, 4, Role::operator_);
    const auto before = sessions.capacity_usage();
    const auto revision = sessions.presence_revision();
    std::array changes{AuthenticatedRoleChange{id(1), Role::vip}, AuthenticatedRoleChange{id(2), Role::vip},
        AuthenticatedRoleChange{id(3), Role::operator_}, AuthenticatedRoleChange{id(4), Role::registered}};
    auto unordered = changes;
    std::swap(unordered.front(), unordered.back());
    invalid([&] { sessions.update_authenticated_roles(unordered); });
    auto duplicate = changes;
    duplicate[1].session = duplicate[0].session;
    invalid([&] { sessions.update_authenticated_roles(duplicate); });

    bool allocation_failed = false;
    allocation_budget = 1;
    try { sessions.update_authenticated_roles(changes); }
    catch (const std::bad_alloc&) { allocation_failed = true; }
    allocation_budget = -1;
    require(allocation_failed && sessions.capacity_usage() == before && sessions.presence_revision() == revision &&
        sessions.authenticated(id(2))->role == Role::registered, "Failed role planning mutated reservations");

    changes[1].time = users::TimePoint{} + std::chrono::seconds(1);
    sessions.update_authenticated_roles(changes);
    require(has_error(changes[0].error, users::RegistryError::role_capacity_reached) &&
        !changes[1].error && !changes[2].error && !changes[3].error, "A competing arrival broke a feasible role cycle");
    require(sessions.authenticated(id(1))->role == Role::administrator &&
        sessions.authenticated(id(2))->role == Role::vip && sessions.authenticated(id(3))->role == Role::operator_ &&
        sessions.authenticated(id(4))->role == Role::registered && sessions.capacity_usage() == before &&
        sessions.find(id(2))->last_mutation() == changes[1].time &&
        sessions.presence_revision() == revision + 3, "The role cycle changed occupancy or failed to update roles");
}

void batch_role_vacancies() {
    using accounts::Role;
    using users::AuthenticatedRoleChange;
    users::Limits limits{6, 6};
    limits.max_users_by_rank.fill(1);
    limits.max_users_by_rank[1] = 2;
    users::SessionManager sessions(limits);
    add_authenticated(sessions, 1, Role::registered);
    add_authenticated(sessions, 2, Role::registered);
    add_authenticated(sessions, 3, Role::vip);
    add_authenticated(sessions, 4, Role::operator_);
    add(sessions, 5);
    require(!sessions.identify(id(5), user("5"), {}, Role::moderator), "Cannot stage a pending welcome");

    limits.max_users_by_rank[1] = 1;
    sessions.set_user_capacity(users::UserCapacity(limits), {});
    std::array swap{AuthenticatedRoleChange{id(1), Role::vip}, AuthenticatedRoleChange{id(3), Role::registered}};
    sessions.update_authenticated_roles(swap);
    require(has_error(swap[0].error, users::RegistryError::role_capacity_reached) &&
        has_error(swap[1].error, users::RegistryError::role_capacity_reached),
        "A role above a lowered limit accepted a simultaneous arrival");

    std::array chain{AuthenticatedRoleChange{id(1), Role::vip}, AuthenticatedRoleChange{id(2), Role::vip},
        AuthenticatedRoleChange{id(3), Role::operator_}, AuthenticatedRoleChange{id(4), Role::administrator},
        AuthenticatedRoleChange{id(5), Role::owner}};
    sessions.update_authenticated_roles(chain);
    require(!chain[0].error && has_error(chain[1].error, users::RegistryError::role_capacity_reached) &&
        !chain[2].error && !chain[3].error && chain[4].error &&
        std::get<users::SessionError>(*chain[4].error) == users::SessionError::invalid_state,
        "The free slot did not propagate, or a pending welcome acquired a new role");
    require(sessions.authenticated(id(2))->role == Role::registered &&
        sessions.capacity_usage().by_rank[1].reserved == 1 &&
        sessions.capacity_usage().by_rank[3].reserved == 1 && sessions.identified_users() == 5,
        "Refused transfers released a reservation");
}
