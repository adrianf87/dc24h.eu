# Accounts, database and native database integration tests.

add_executable(account_webadmin_tests tests/account_webadmin_tests.cpp)
set_target_properties(account_webadmin_tests PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(account_webadmin_tests PRIVATE dc24h_account_api)
target_link_options(account_webadmin_tests PRIVATE -Wl,--wrap=OPENSSL_cleanse)
target_compile_options(account_webadmin_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_executable(database_tests tests/database_tests.cpp)
target_link_libraries(database_tests PRIVATE dc24h_database)
target_link_options(database_tests PRIVATE -Wl,--wrap=read -Wl,--wrap=__read_chk
    -Wl,--wrap=renameat2 -Wl,--wrap=fsync -Wl,--wrap=unlinkat)
target_compile_options(database_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_test(NAME database.unit COMMAND database_tests)
set_tests_properties(database.unit PROPERTIES TIMEOUT 15)
add_executable(database_core_tests tests/database_core_tests.cpp)
target_link_libraries(database_core_tests PRIVATE dc24h_database Threads::Threads)
target_compile_options(database_core_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_test(NAME database.core COMMAND database_core_tests)
set_tests_properties(database.core PROPERTIES TIMEOUT 15)
add_executable(database_resilience_tests tests/database_resilience_tests.cpp)
target_link_libraries(database_resilience_tests PRIVATE dc24h_database process_test_support Threads::Threads)
if(DC24H_ENABLE_DATABASE)
    target_compile_definitions(database_resilience_tests PRIVATE DC24H_ENABLE_DATABASE=1)
    target_link_libraries(database_resilience_tests PRIVATE MariaDB::ConnectorC)
    target_link_options(database_resilience_tests PRIVATE -Wl,--wrap=mysql_get_socket -Wl,--wrap=poll)
endif()
target_compile_features(database_resilience_tests PRIVATE cxx_std_20)
set_target_properties(database_resilience_tests PROPERTIES CXX_EXTENSIONS OFF)
target_compile_options(database_resilience_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_test(NAME database.resilience COMMAND database_resilience_tests)
set_tests_properties(database.resilience PROPERTIES TIMEOUT 15)
add_executable(database_migrations_tests tests/database_migrations_tests.cpp)
target_link_libraries(database_migrations_tests PRIVATE dc24h_database OpenSSL::Crypto Threads::Threads)
target_include_directories(database_migrations_tests PRIVATE src/database "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_compile_options(database_migrations_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_test(NAME database.migrations COMMAND database_migrations_tests)
set_tests_properties(database.migrations PROPERTIES TIMEOUT 15)
add_executable(account_repository_tests tests/account_repository_tests.cpp)
target_link_libraries(account_repository_tests PRIVATE dc24h_account_repository Threads::Threads)
target_compile_options(account_repository_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(account_repository_tests PROPERTIES CXX_EXTENSIONS OFF)
add_executable(registration_tests tests/registration_tests.cpp)
target_link_libraries(registration_tests PRIVATE dc24h_registration OpenSSL::Crypto Threads::Threads)
target_include_directories(registration_tests PRIVATE src/accounts)
target_compile_options(registration_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(registration_tests PROPERTIES CXX_EXTENSIONS OFF)
target_link_options(registration_tests PRIVATE -Wl,--wrap=RAND_bytes -Wl,--wrap=EVP_PBE_scrypt -Wl,--wrap=OPENSSL_cleanse)
add_executable(admin_core_tests tests/admin_core_tests.cpp)
target_link_libraries(admin_core_tests PRIVATE dc24h_admin)
target_compile_options(admin_core_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_test(NAME admin.core COMMAND admin_core_tests)
set_tests_properties(admin.core PROPERTIES TIMEOUT 15)
add_executable(admin_access_tests tests/admin_access_tests.cpp)
target_link_libraries(admin_access_tests PRIVATE dc24h_admin)
target_compile_options(admin_access_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_test(NAME admin.access COMMAND admin_access_tests)
set_tests_properties(admin.access PROPERTIES TIMEOUT 15)
add_executable(account_management_tests tests/account_management_tests.cpp)
target_link_libraries(account_management_tests PRIVATE dc24h_account_management OpenSSL::Crypto Threads::Threads)
target_include_directories(account_management_tests PRIVATE src/accounts)
target_compile_options(account_management_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_options(account_management_tests PRIVATE -Wl,--wrap=RAND_bytes -Wl,--wrap=EVP_PBE_scrypt -Wl,--wrap=OPENSSL_cleanse)
add_executable(adc_credential_tests tests/adc_credential_tests.cpp)
target_link_libraries(adc_credential_tests PRIVATE dc24h_account_authentication OpenSSL::Crypto)
target_compile_options(adc_credential_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_options(adc_credential_tests PRIVATE -Wl,--wrap=RAND_bytes -Wl,--wrap=OPENSSL_cleanse)
add_executable(adc_authentication_tests tests/adc_authentication_tests.cpp)
target_link_libraries(adc_authentication_tests PRIVATE dc24h_adc Gcrypt::Gcrypt OpenSSL::Crypto)
target_compile_options(adc_authentication_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_options(adc_authentication_tests PRIVATE -Wl,--wrap=RAND_bytes -Wl,--wrap=gcry_md_open -Wl,--wrap=CRYPTO_memcmp -Wl,--wrap=OPENSSL_cleanse)
add_test(NAME adc.authentication COMMAND adc_authentication_tests)
set_tests_properties(adc.authentication PROPERTIES TIMEOUT 20)
add_executable(account_security_tests tests/account_security_tests.cpp)
target_link_libraries(account_security_tests PRIVATE dc24h_adc)
target_compile_options(account_security_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(account_security_tests PROPERTIES CXX_EXTENSIONS OFF)
add_test(NAME accounts.account_security COMMAND account_security_tests)
set_tests_properties(accounts.account_security PROPERTIES TIMEOUT 30)
add_executable(password_security_tests tests/password_security_tests.cpp)
target_link_libraries(password_security_tests PRIVATE dc24h_password_security OpenSSL::Crypto Threads::Threads)
target_include_directories(password_security_tests PRIVATE src/accounts)
target_compile_options(password_security_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(password_security_tests PROPERTIES CXX_EXTENSIONS OFF)
target_link_options(password_security_tests PRIVATE -Wl,--wrap=EVP_PBE_scrypt -Wl,--wrap=CRYPTO_memcmp -Wl,--wrap=OPENSSL_cleanse)
add_test(NAME accounts.password_security COMMAND password_security_tests)
set_tests_properties(accounts.password_security PROPERTIES TIMEOUT 45)
add_executable(identity_mapping_tests tests/identity_mapping_tests.cpp)
target_link_libraries(identity_mapping_tests PRIVATE dc24h_identity_mapping Threads::Threads)
target_compile_options(identity_mapping_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(identity_mapping_tests PROPERTIES CXX_EXTENSIONS OFF)
add_test(NAME accounts.identity_mapping COMMAND identity_mapping_tests)
set_tests_properties(accounts.identity_mapping PROPERTIES TIMEOUT 15)
add_test(NAME accounts.registration COMMAND registration_tests)
set_tests_properties(accounts.registration PROPERTIES TIMEOUT 30)
find_program(NCDC_EXECUTABLE ncdc)
if(NCDC_EXECUTABLE)
    find_package(SQLite3 QUIET)
endif()
if(DC24H_ENABLE_DATABASE)
    find_program(MARIADBD_EXECUTABLE mariadbd PATHS /usr/sbin)
    find_program(MARIADB_INSTALL_DB_EXECUTABLE mariadb-install-db)
    find_program(MARIADB_CLIENT_EXECUTABLE mariadb)
    find_program(MARIADB_ADMIN_EXECUTABLE mariadb-admin)
    find_program(MARIADB_DUMP_EXECUTABLE mariadb-dump)
    if(DC24H_REQUIRE_INTEGRATION_TESTS AND NOT MARIADB_DUMP_EXECUTABLE)
        message(FATAL_ERROR "Required mariadb-dump unavailable for matched Stage I recovery")
    endif()
endif()
if(NOT DC24H_ENABLE_DATABASE)
    find_program(LDD_EXECUTABLE ldd REQUIRED)
    add_executable(database_disabled_tests tests/database_disabled_tests.cpp)
    target_link_libraries(database_disabled_tests PRIVATE beta_test_support)
    dc24h_beta_fixture(database_disabled_tests)
    add_test(NAME database.disabled COMMAND database_disabled_tests "$<TARGET_FILE:dc24h>" "${LDD_EXECUTABLE}")
    set_tests_properties(database.disabled PROPERTIES TIMEOUT 15)
elseif(MARIADBD_EXECUTABLE AND MARIADB_INSTALL_DB_EXECUTABLE AND MARIADB_CLIENT_EXECUTABLE AND MARIADB_ADMIN_EXECUTABLE)
    if(MARIADB_DUMP_EXECUTABLE)
        add_beta_fixture_test(beta.05.stage1.matched.recovery stage1_matched_recovery_tests beta_recovery_support
            "$<TARGET_FILE:dc24h>" "${CMAKE_CURRENT_SOURCE_DIR}/database/migrations")
        add_beta_fixture_test(beta.05.stage4.rollback stage4_rollback_process_tests beta_recovery_support
            "$<TARGET_FILE:dc24h>" "${CMAKE_CURRENT_SOURCE_DIR}/database/migrations")
        foreach(target stage1_matched_recovery_tests stage4_rollback_process_tests)
            target_link_libraries(${target} PRIVATE stage4_private_recovery_support stage4_performance_support Threads::Threads)
            add_dependencies(${target} dc24h)
        endforeach()
        set_tests_properties(beta.05.stage4.rollback PROPERTIES SKIP_RETURN_CODE 77)
        # Measure both MariaDB recovery rehearsals without competing CTest workloads.
        set_tests_properties(beta.05.stage1.matched.recovery beta.05.stage4.rollback
            PROPERTIES TIMEOUT 180 RUN_SERIAL TRUE
            ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    endif()
    add_executable(bans_process_tests tests/bans_process_tests.cpp)
    target_link_libraries(bans_process_tests PRIVATE adc_process_test_peer)
    target_compile_options(bans_process_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(bans_process_tests PROPERTIES CXX_EXTENSIONS OFF)
    add_dependencies(bans_process_tests dc24h)
    add_test(NAME bans.admission.process COMMAND bans_process_tests "$<TARGET_FILE:dc24h>"
        "${MARIADB_INSTALL_DB_EXECUTABLE}" "${MARIADBD_EXECUTABLE}"
        "${MARIADB_CLIENT_EXECUTABLE}" "${MARIADB_ADMIN_EXECUTABLE}")
    set_tests_properties(bans.admission.process PROPERTIES TIMEOUT 60
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_executable(database_process_tests tests/database_process_tests.cpp
        tests/database_fault_proxy.cpp tests/owner_cli_database_fixture.cpp)
    target_link_libraries(database_process_tests PRIVATE
        adc_process_test_peer api_test_support beta_test_support Threads::Threads)
    dc24h_beta_fixture(database_process_tests)
    set(database_process_arguments "${CMAKE_CURRENT_SOURCE_DIR}" "$<TARGET_FILE:dc24h>"
        "$<TARGET_FILE:database_tests>" "${MARIADB_INSTALL_DB_EXECUTABLE}" "${MARIADBD_EXECUTABLE}"
        "${MARIADB_CLIENT_EXECUTABLE}" "${MARIADB_ADMIN_EXECUTABLE}")
    add_test(NAME bans.process COMMAND database_process_tests ${database_process_arguments}
        --bans-test "$<TARGET_FILE:bans_tests>")
    set_tests_properties(bans.process PROPERTIES TIMEOUT 150
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME admin.core.process COMMAND database_process_tests ${database_process_arguments}
        --admin-core-test "$<TARGET_FILE:admin_core_tests>")
    set_tests_properties(admin.core.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME accounts.owner_cli.process COMMAND database_process_tests ${database_process_arguments}
        --owner-cli-test "$<TARGET_FILE:dc24h-owner>")
    set_tests_properties(accounts.owner_cli.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME accounts.password_security.process COMMAND database_process_tests ${database_process_arguments}
        --password-test "$<TARGET_FILE:password_security_tests>")
    set_tests_properties(accounts.password_security.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME accounts.identity_mapping.process COMMAND database_process_tests ${database_process_arguments}
        --identity-test "$<TARGET_FILE:identity_mapping_tests>")
    set_tests_properties(accounts.identity_mapping.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME accounts.registration.process COMMAND database_process_tests ${database_process_arguments}
        --registration-test "$<TARGET_FILE:registration_tests>")
    set_tests_properties(accounts.registration.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME accounts.repository.process COMMAND database_process_tests ${database_process_arguments}
        --account-test "$<TARGET_FILE:account_repository_tests>")
    set_tests_properties(accounts.repository.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    if(OPENSSL_EXECUTABLE)
        add_executable(adc_authentication_process_tests tests/adc_authentication_process_tests.cpp)
        set_target_properties(adc_authentication_process_tests PROPERTIES CXX_EXTENSIONS OFF)
        target_compile_options(adc_authentication_process_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
        target_link_libraries(adc_authentication_process_tests PRIVATE process_test_support
            Gcrypt::Gcrypt nlohmann_json::nlohmann_json dc24h_account_management)
        add_dependencies(adc_authentication_process_tests
            dc24h dc24h-owner core_startup_test_hub adc_credential_tests account_management_tests)

        set(ADC_AUTH_TEST_NCDC "-")
        if(NCDC_EXECUTABLE)
            if(SQLite3_FOUND)
                target_compile_definitions(adc_authentication_process_tests PRIVATE DC24H_TEST_NCDC)
                target_link_libraries(adc_authentication_process_tests PRIVATE SQLite::SQLite3 util)
                set(ADC_AUTH_TEST_NCDC "${NCDC_EXECUTABLE}")
            elseif(DC24H_REQUIRE_INTEGRATION_TESTS)
                message(FATAL_ERROR "Required SQLite development files missing for the ADC authentication ncdc scenarios")
            endif()
        endif()
        if(ADC_AUTH_TEST_NCDC STREQUAL "-")
            message(STATUS "ncdc or SQLite development files missing: omitting ncdc account authentication scenarios")
        endif()

        set(adc_auth_test_arguments
            "$<TARGET_FILE:dc24h>" "$<TARGET_FILE:core_startup_test_hub>"
            "${OPENSSL_EXECUTABLE}" "${ADC_AUTH_TEST_NCDC}" "${CMAKE_CURRENT_SOURCE_DIR}"
            "${MARIADB_INSTALL_DB_EXECUTABLE}" "${MARIADBD_EXECUTABLE}"
            "${MARIADB_CLIENT_EXECUTABLE}" "${MARIADB_ADMIN_EXECUTABLE}")
        add_test(NAME accounts.adc_authentication.process COMMAND adc_authentication_process_tests
            ${adc_auth_test_arguments} "$<TARGET_FILE:adc_credential_tests>" adc "$<TARGET_FILE:dc24h-owner>")
        add_test(NAME accounts.message_actions.process COMMAND adc_authentication_process_tests
            ${adc_auth_test_arguments} "$<TARGET_FILE:adc_credential_tests>" messages "$<TARGET_FILE:dc24h-owner>")
        set_tests_properties(accounts.message_actions.process PROPERTIES RUN_SERIAL TRUE TIMEOUT 65
            ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
        add_test(NAME accounts.live_refresh.process COMMAND adc_authentication_process_tests
            ${adc_auth_test_arguments} "$<TARGET_FILE:adc_credential_tests>" live "$<TARGET_FILE:dc24h-owner>")
        add_test(NAME accounts.management.process COMMAND adc_authentication_process_tests
            ${adc_auth_test_arguments} "$<TARGET_FILE:account_management_tests>" management "$<TARGET_FILE:dc24h-owner>")
        # Keep login deadlines and concurrent password derivations independent of other fixtures.
        set_tests_properties(accounts.adc_authentication.process accounts.live_refresh.process accounts.management.process PROPERTIES
            RUN_SERIAL TRUE TIMEOUT 240 ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    endif()

    add_executable(account_webadmin_process_tests
        tests/account_webadmin_process_tests.cpp tests/database_fault_proxy.cpp)
    set_target_properties(account_webadmin_process_tests PROPERTIES CXX_EXTENSIONS OFF)
    target_compile_options(account_webadmin_process_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    target_link_libraries(account_webadmin_process_tests PRIVATE
        process_test_support CURL::libcurl nlohmann_json::nlohmann_json)
    add_dependencies(account_webadmin_process_tests dc24h dc24h-account-admin account_webadmin_tests)
    add_test(NAME accounts.webadmin.process COMMAND account_webadmin_process_tests
        "$<TARGET_FILE:dc24h>" "$<TARGET_FILE:dc24h-account-admin>" "$<TARGET_FILE:account_webadmin_tests>"
        "${MARIADB_INSTALL_DB_EXECUTABLE}" "${MARIADBD_EXECUTABLE}"
        "${MARIADB_CLIENT_EXECUTABLE}" "${MARIADB_ADMIN_EXECUTABLE}")
    # Keep individual mutation and expiry deadlines while allowing for scheduler delays across the whole run.
    set_tests_properties(accounts.webadmin.process PROPERTIES RUN_SERIAL TRUE TIMEOUT 240
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME database.process COMMAND database_process_tests ${database_process_arguments})
    add_test(NAME database.core.process COMMAND database_process_tests ${database_process_arguments} --core-test "$<TARGET_FILE:database_core_tests>")
    add_test(NAME database.resilience.process COMMAND database_process_tests ${database_process_arguments}
        --resilience-test "$<TARGET_FILE:database_resilience_tests>")
    set_tests_properties(database.resilience.process PROPERTIES TIMEOUT 150
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    add_test(NAME database.migrations.process COMMAND database_process_tests ${database_process_arguments}
        --migration-test "$<TARGET_FILE:database_migrations_tests>")
    set_tests_properties(database.migrations.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    set_tests_properties(database.core.process PROPERTIES TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
    # Migration and backup/restore share the guest disk with other MariaDB fixtures.
    # Run this test in isolation so those fixtures do not consume its database deadlines.
    set_tests_properties(database.process PROPERTIES RUN_SERIAL TRUE TIMEOUT 120
        ENVIRONMENT "PATH=/usr/sbin:/usr/bin:/sbin:/bin:$ENV{PATH}")
elseif(DC24H_REQUIRE_INTEGRATION_TESTS)
    message(FATAL_ERROR "Required MariaDB server/client tools missing: database.process unavailable")
else()
    message(STATUS "MariaDB server/client tools missing: database.process unavailable")
endif()
