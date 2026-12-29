#include "dc24h/api/webadmin.hpp"
#include "dc24h/accounts/account.hpp"
#include "dc24h/database/database.hpp"

namespace dc24h::api {

bool active_hub_owner(database::Connection& connection, accounts::AccountId account) {
    return connection.scalar(
        "SELECT COUNT(*) FROM dc24h_accounts a JOIN dc24h_account_adc_credentials c ON c.account_id=a.id "
        "WHERE a.id=? AND a.role='owner' AND a.status='active'", {std::to_string(account.value())}) == "1";
}

} // namespace dc24h::api
