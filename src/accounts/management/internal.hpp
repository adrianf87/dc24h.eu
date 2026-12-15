#pragma once

#include "dc24h/accounts/management.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/accounts/password_security.hpp"
#include "dc24h/accounts/registration.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/security/roles.hpp"
#include "../registration_internal.hpp"
#include "../adc_storage_internal.hpp"

#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <charconv>
#include <chrono>
#include <limits>
#include <type_traits>
#include <utility>

namespace dc24h::accounts::management_detail {

[[noreturn]] void fail(ManagementErrorKind kind);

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

void valid_snapshot(const StoredAccount& value);
void valid_credential(const database::Result& result, const StoredAccount& owner);
void audit_ready(database::Connection& connection);
void audit_append(database::Connection& connection, std::string_view action, std::uint64_t actor,
    std::uint64_t target, Timestamp time);

} // namespace dc24h::accounts::management_detail
