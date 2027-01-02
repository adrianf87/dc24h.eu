# Targets shared by Linux and Windows.

add_library(dc24h_text src/text/public_text.cpp src/text/nfc.cpp src/text/configuration_text.cpp)
target_compile_features(dc24h_text PUBLIC cxx_std_20)
set_target_properties(dc24h_text PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_text PUBLIC include)
target_link_libraries(dc24h_text PRIVATE UTF8Proc::UTF8Proc)
# Detached persistent account metadata; deliberately independent of ADC/SQL.
add_library(dc24h_accounts src/accounts/account.cpp)
target_compile_features(dc24h_accounts PUBLIC cxx_std_20)
set_target_properties(dc24h_accounts PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_accounts PUBLIC include)
target_link_libraries(dc24h_accounts PRIVATE dc24h_text UTF8Proc::UTF8Proc)
target_compile_options(dc24h_accounts PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_roles src/security/roles.cpp src/security/moderation.cpp)
target_compile_features(dc24h_roles PUBLIC cxx_std_20)
set_target_properties(dc24h_roles PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_roles PUBLIC include)
target_link_libraries(dc24h_roles PUBLIC dc24h_accounts)
target_compile_options(dc24h_roles PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_users src/users/session.cpp src/users/session_manager.cpp src/users/session_manager_views.cpp src/users/auth_sessions.cpp src/users/user.cpp src/users/connectivity.cpp
    src/users/nick_manager.cpp src/users/user_registry.cpp src/users/limits.cpp)
target_compile_features(dc24h_users PUBLIC cxx_std_20)
set_target_properties(dc24h_users PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_users PUBLIC include)
target_link_libraries(dc24h_users PUBLIC dc24h_roles PRIVATE dc24h_text)

add_library(dc24h_chat src/chat/core.cpp src/chat/anti_flood.cpp src/chat/settings.cpp)
target_compile_features(dc24h_chat PUBLIC cxx_std_20)
set_target_properties(dc24h_chat PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_chat PUBLIC include "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h_chat PUBLIC dc24h_users PRIVATE dc24h_text)

add_library(dc24h_search src/search/query.cpp src/search/security.cpp src/search/connectivity.cpp src/search/core.cpp src/search/features.cpp src/search/filters.cpp src/search/tokens.cpp)
target_compile_features(dc24h_search PUBLIC cxx_std_20)
set_target_properties(dc24h_search PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_search PUBLIC include)
target_link_libraries(dc24h_search PUBLIC dc24h_users PRIVATE dc24h_text UTF8Proc::UTF8Proc)

add_library(dc24h_transfers src/transfers/protocol_policy.cpp src/transfers/limits.cpp src/transfers/security.cpp src/transfers/token.cpp src/transfers/capabilities.cpp src/transfers/protocol.cpp src/transfers/request.cpp src/transfers/core.cpp)
target_compile_features(dc24h_transfers PUBLIC cxx_std_20)
set_target_properties(dc24h_transfers PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_transfers PUBLIC include)
target_link_libraries(dc24h_transfers PUBLIC dc24h_users PRIVATE dc24h_text)

add_library(dc24h_identity src/adc/identity_hash.cpp src/adc/tiger_identity.cpp)
target_compile_features(dc24h_identity PUBLIC cxx_std_20)
set_target_properties(dc24h_identity PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_identity PUBLIC include)
target_link_libraries(dc24h_identity PRIVATE Gcrypt::Gcrypt OpenSSL::Crypto)
add_library(dc24h_ban_model src/bans/bans.cpp)
target_compile_features(dc24h_ban_model PUBLIC cxx_std_20)
set_target_properties(dc24h_ban_model PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_ban_model PUBLIC include)
target_link_libraries(dc24h_ban_model PUBLIC dc24h_accounts dc24h_security PRIVATE dc24h_identity dc24h_text)
target_compile_options(dc24h_ban_model PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_library(dc24h_moderation src/admin/kick.cpp src/admin/mute.cpp)
target_compile_features(dc24h_moderation PUBLIC cxx_std_20)
set_target_properties(dc24h_moderation PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_moderation PUBLIC include)
target_link_libraries(dc24h_moderation PUBLIC dc24h_users dc24h_roles PRIVATE OpenSSL::Crypto)
target_compile_options(dc24h_moderation PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_library(dc24h_hublist src/hublist/settings.cpp)
target_compile_features(dc24h_hublist PUBLIC cxx_std_20)
set_target_properties(dc24h_hublist PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_hublist PUBLIC include)
target_link_libraries(dc24h_hublist PRIVATE dc24h_text)
target_compile_options(dc24h_hublist PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_adc src/adc/authentication.cpp src/adc/hublist.cpp src/adc/connection_errors.cpp src/adc/status_routing.cpp src/adc/parser.cpp src/adc/protocol_control.cpp src/adc/state.cpp src/adc/sup.cpp src/adc/sid.cpp src/adc/sid_session.cpp
    src/adc/inf.cpp src/adc/serializer.cpp src/adc/login.cpp
    src/adc/login/authentication.cpp
    src/adc/login/chat.cpp
    src/adc/login/command_help.cpp
    src/adc/login/commands.cpp
    src/adc/login/message_actions.cpp
    src/adc/login/diagnostics.cpp
    src/adc/login/dispatch.cpp
    src/adc/login/moderation.cpp
    src/adc/login/ban_enforcement.cpp
    src/adc/login/moderation_commands.cpp
    src/adc/login/output.cpp
    src/adc/login/presence.cpp
    src/adc/login/search.cpp
    src/adc/login/session.cpp
    src/adc/login/transfers.cpp
    src/adc/login/welcome.cpp
    src/adc/status.cpp src/adc/msg.cpp src/adc/sch.cpp src/adc/res.cpp src/adc/connection_routing.cpp src/adc/ctm.cpp src/adc/ctm_routing.cpp src/adc/rcm.cpp src/adc/rcm_routing.cpp src/adc/result_routing.cpp src/adc/search_routing.cpp src/adc/msg_flags.cpp src/adc/chat_validation.cpp src/adc/public_chat.cpp src/adc/private_chat.cpp src/adc/message_routing.cpp src/adc/hub_messages.cpp src/adc/user.cpp src/adc/user_login.cpp src/adc/user_list.cpp src/adc/inf_updates.cpp src/adc/user_disconnect.cpp src/adc/presence_flood.cpp)
target_compile_features(dc24h_adc PUBLIC cxx_std_20)
set_target_properties(dc24h_adc PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_adc PUBLIC include)
target_link_libraries(dc24h_adc PUBLIC dc24h_hublist dc24h_identity dc24h_ban_model dc24h_moderation dc24h_users dc24h_chat dc24h_search dc24h_transfers dc24h_security PRIVATE dc24h_text Gcrypt::Gcrypt OpenSSL::Crypto)
if(DC24H_ENABLE_LIBFUZZER)
    add_executable(adc_parser_fuzzer tests/adc_parser_fuzzer.cpp)
    target_link_libraries(adc_parser_fuzzer PRIVATE dc24h_adc)
    target_link_options(adc_parser_fuzzer PRIVATE -fsanitize=fuzzer,address ${fuzzer_runtime_link_option})
    set_target_properties(adc_parser_fuzzer PROPERTIES CXX_EXTENSIONS OFF)
    add_executable(adc_fragment_fuzzer tests/adc_fragment_fuzzer.cpp)
    target_link_libraries(adc_fragment_fuzzer PRIVATE dc24h_adc)
    target_link_options(adc_fragment_fuzzer PRIVATE -fsanitize=fuzzer,address ${fuzzer_runtime_link_option})
    set_target_properties(adc_fragment_fuzzer PROPERTIES CXX_EXTENSIONS OFF)
    foreach(profile adc adc_fragments)
        set(corpus "${CMAKE_CURRENT_BINARY_DIR}/${profile}-corpus")
        file(COPY "${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz_corpus/${profile}/" DESTINATION "${corpus}")
        foreach(bytes 16383 16384 16385)
            math(EXPR payload "${bytes} - 5")
            string(REPEAT "x" ${payload} message)
            if(profile STREQUAL "adc_fragments")
                string(APPEND message "\nHSUP ADBASE ADTIGR\n")
            endif()
            file(GENERATE OUTPUT "${corpus}/frame-${bytes}" CONTENT "HMSG ${message}")
        endforeach()
    endforeach()
endif()
set_source_files_properties(src/adc/protocol_control.cpp src/adc/presence_flood.cpp PROPERTIES
    COMPILE_OPTIONS "-Wall;-Wextra;-Wpedantic;-Wconversion;-Wshadow")

add_library(dc24h_adcs src/adcs/tls.cpp)
target_compile_features(dc24h_adcs PUBLIC cxx_std_20)
set_target_properties(dc24h_adcs PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_adcs PUBLIC include)
target_link_libraries(dc24h_adcs PUBLIC OpenSSL::SSL OpenSSL::Crypto)
set_source_files_properties(src/adcs/tls.cpp PROPERTIES
    COMPILE_OPTIONS "-Wall;-Wextra;-Wpedantic;-Wconversion;-Wshadow")

add_library(dc24h_security src/security/authentication_limits.cpp)
if(WIN32)
    target_sources(dc24h_security PRIVATE src/platform/windows/private_file.cpp)
    target_link_libraries(dc24h_security PRIVATE advapi32 ws2_32)
    target_link_libraries(dc24h_adcs PRIVATE dc24h_security)
    target_link_libraries(dc24h_users PRIVATE ws2_32)
else()
    target_sources(dc24h_security PRIVATE src/security/secret_file.cpp)
    target_link_libraries(dc24h_adc PRIVATE dc24h_logging)
endif()
target_compile_features(dc24h_security PUBLIC cxx_std_20)
set_target_properties(dc24h_security PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_security PUBLIC include)
target_link_libraries(dc24h_security PUBLIC dc24h_limits PRIVATE OpenSSL::Crypto)

option(DC24H_ENABLE_DATABASE "Build native MariaDB support" ON)
include(cmake/Migrations.cmake)
dc24h_generate_migrations("${CMAKE_CURRENT_SOURCE_DIR}/database/migrations"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/dc24h/database/migrations.hpp")
add_library(dc24h_database
    src/database/database.cpp
    src/database/migrations.cpp
    src/database/backup.cpp
    src/database/backup/decode.cpp
    src/database/backup/encode.cpp
    src/database/backup/file.cpp
    src/database/backup/restore.cpp
    src/database/backup/tables.cpp
)
if(WIN32)
    target_sources(dc24h_database PRIVATE src/platform/windows/database_backup_file.cpp)
    target_link_libraries(dc24h_database PRIVATE advapi32)
endif()
target_compile_features(dc24h_database PUBLIC cxx_std_20)
set_target_properties(dc24h_database PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_database PUBLIC include PRIVATE src/database "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h_database PRIVATE OpenSSL::Crypto dc24h_security Threads::Threads)
if(DC24H_ENABLE_DATABASE)
    find_path(MARIADB_INCLUDE_DIR NAMES mysql.h PATH_SUFFIXES mariadb REQUIRED)
    find_library(MARIADB_LIBRARY NAMES mariadb REQUIRED)
    add_library(MariaDB::ConnectorC UNKNOWN IMPORTED)
    set_target_properties(MariaDB::ConnectorC PROPERTIES
        IMPORTED_LOCATION "${MARIADB_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${MARIADB_INCLUDE_DIR}")
    target_sources(dc24h_database PRIVATE
        src/database/connection.cpp
        src/database/connection/deadline.cpp
        src/database/connection/errors.cpp
        src/database/connection/query.cpp
        src/database/connection/sql.cpp
        src/database/connection/state.cpp
        src/database/connection/statement.cpp
        src/database/connection/transaction.cpp
        src/database/connection/transport.cpp
    )
    target_link_libraries(dc24h_database PRIVATE MariaDB::ConnectorC)
else()
    target_sources(dc24h_database PRIVATE src/database/connection_disabled.cpp)
endif()

add_library(dc24h_audit src/audit/repository.cpp)
target_compile_features(dc24h_audit PUBLIC cxx_std_20)
set_target_properties(dc24h_audit PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_audit PUBLIC include)
target_link_libraries(dc24h_audit PUBLIC dc24h_database)
target_compile_options(dc24h_audit PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_account_repository src/accounts/repository.cpp)
target_compile_features(dc24h_account_repository PUBLIC cxx_std_20)
set_target_properties(dc24h_account_repository PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_account_repository PUBLIC include)
target_link_libraries(dc24h_account_repository PUBLIC dc24h_accounts dc24h_database)
target_compile_options(dc24h_account_repository PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_registration src/accounts/registration.cpp src/accounts/registration_password.cpp)
target_compile_features(dc24h_registration PUBLIC cxx_std_20)
set_target_properties(dc24h_registration PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_registration PUBLIC include PRIVATE src/accounts)
target_link_libraries(dc24h_registration PUBLIC dc24h_account_repository PRIVATE OpenSSL::Crypto UTF8Proc::UTF8Proc)
target_compile_options(dc24h_registration PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_password_security src/accounts/password_security.cpp src/accounts/password_verification.cpp)
target_compile_features(dc24h_password_security PUBLIC cxx_std_20)
set_target_properties(dc24h_password_security PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_password_security PUBLIC include PRIVATE src/accounts)
target_link_libraries(dc24h_password_security PUBLIC dc24h_registration PRIVATE OpenSSL::Crypto)
target_compile_options(dc24h_password_security PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_identity_mapping src/accounts/identity_mapping.cpp)
target_compile_features(dc24h_identity_mapping PUBLIC cxx_std_20)
set_target_properties(dc24h_identity_mapping PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_identity_mapping PUBLIC include)
target_link_libraries(dc24h_identity_mapping PUBLIC dc24h_account_repository dc24h_adc PRIVATE dc24h_text)
target_compile_options(dc24h_identity_mapping PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_account_authentication src/accounts/adc_authentication.cpp)
target_compile_features(dc24h_account_authentication PUBLIC cxx_std_20)
set_target_properties(dc24h_account_authentication PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_account_authentication PUBLIC include PRIVATE src/accounts)
target_link_libraries(dc24h_account_authentication PUBLIC dc24h_identity_mapping dc24h_password_security PRIVATE OpenSSL::Crypto dc24h_security)
target_compile_options(dc24h_account_authentication PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_account_management
    src/accounts/management.cpp
    src/accounts/management/ownership.cpp
)
target_compile_features(dc24h_account_management PUBLIC cxx_std_20)
set_target_properties(dc24h_account_management PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_account_management PUBLIC include PRIVATE src/accounts)
target_link_libraries(dc24h_account_management PUBLIC dc24h_account_authentication dc24h_roles PRIVATE OpenSSL::Crypto dc24h_audit)
target_compile_options(dc24h_account_management PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_bans src/bans/repository.cpp src/bans/plans.cpp src/bans/refresh.cpp)
target_compile_features(dc24h_bans PUBLIC cxx_std_20)
set_target_properties(dc24h_bans PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_bans PUBLIC include PRIVATE src/accounts)
target_link_libraries(dc24h_bans PUBLIC dc24h_ban_model dc24h_account_management PRIVATE OpenSSL::Crypto dc24h_audit)
target_compile_options(dc24h_bans PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(dc24h_i18n src/i18n/messages.cpp)
target_compile_features(dc24h_i18n PUBLIC cxx_std_20)
set_target_properties(dc24h_i18n PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_i18n PUBLIC include PRIVATE languages)

add_library(dc24h_admin src/admin/core.cpp src/admin/access.cpp src/admin/moderation_worker.cpp)
target_compile_features(dc24h_admin PUBLIC cxx_std_20)
set_target_properties(dc24h_admin PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_admin PUBLIC include)
target_link_libraries(dc24h_admin PUBLIC dc24h_bans dc24h_audit PRIVATE OpenSSL::Crypto Threads::Threads)
target_compile_options(dc24h_admin PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

set(dc24h_configuration_common_sources
    src/configuration/configuration.cpp
    src/configuration/ini.cpp
    src/configuration/paths.cpp
    src/configuration/profile_reader.cpp
    src/configuration/message_actions.cpp
    src/configuration/values.cpp
)

set(dc24h_logging_common_sources
    src/logging/logger.cpp
    src/logging/logger/events.cpp
    src/logging/logger/format.cpp
    src/logging/logger/json.cpp
    src/logging/logger/queue.cpp
    src/logging/logger/text.cpp
    src/logging/logger/writer.cpp
)
