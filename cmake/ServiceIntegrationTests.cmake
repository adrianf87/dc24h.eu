# API, Apache, recovery and systemd integration tests.

add_executable(api_tests tests/api_tests.cpp)
target_link_libraries(api_tests PRIVATE dc24h_api)
target_link_options(api_tests PRIVATE -Wl,--wrap=OPENSSL_cleanse)
target_compile_options(api_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_test(NAME api.unit COMMAND api_tests)
set_tests_properties(api.unit PROPERTIES TIMEOUT 45)
if(OPENSSL_EXECUTABLE)
    find_program(SUDO_EXECUTABLE sudo)
    if(NOT SUDO_EXECUTABLE)
        set(SUDO_EXECUTABLE "-")
    endif()
    find_program(SETPRIV_EXECUTABLE setpriv)
    if(NOT SETPRIV_EXECUTABLE)
        set(SETPRIV_EXECUTABLE "-")
    endif()
    add_executable(api_process_tests tests/api_process_tests.cpp)
    target_include_directories(api_process_tests PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
    target_link_libraries(api_process_tests PRIVATE api_test_support adc_process_test_peer Threads::Threads)
    target_compile_options(api_process_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(api_process_tests PROPERTIES CXX_EXTENSIONS OFF)
    add_dependencies(api_process_tests dc24h)
    add_test(NAME api.process COMMAND api_process_tests
        "$<TARGET_FILE:dc24h>" "${OPENSSL_EXECUTABLE}" "${SUDO_EXECUTABLE}" "${SETPRIV_EXECUTABLE}")
    set_tests_properties(api.process PROPERTIES TIMEOUT 45)
else()
    message(STATUS "api.process unavailable: openssl is required for its ADCS scenarios")
endif()
find_program(APACHE2_EXECUTABLE apache2 PATHS /usr/sbin)
find_path(APACHE2_MODULE_DIR NAMES mod_ssl.so PATHS /usr/lib/apache2/modules)
set(apache_https_missing)
if(NOT EXISTS "${APACHE2_EXECUTABLE}")
    list(APPEND apache_https_missing "apache2")
endif()
if(NOT EXISTS "${OPENSSL_EXECUTABLE}")
    list(APPEND apache_https_missing "openssl")
endif()
foreach(module mpm_event authz_core authz_host headers dir mime alias autoindex socache_shmcb ssl)
    if(NOT EXISTS "${APACHE2_MODULE_DIR}/mod_${module}.so")
        list(APPEND apache_https_missing "mod_${module}")
    endif()
endforeach()
if(NOT apache_https_missing)
    add_library(apache_https_fixture STATIC tests/apache_https_fixture.cpp)
    target_link_libraries(apache_https_fixture PUBLIC tls_test_credentials PRIVATE CURL::libcurl Threads::Threads)
    target_compile_options(apache_https_fixture PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(apache_https_fixture PROPERTIES CXX_EXTENSIONS OFF)

    function(add_apache_test_executable target)
        add_executable(${target} tests/${target}.cpp)
        target_link_libraries(${target} PRIVATE apache_https_fixture Threads::Threads)
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
        set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
    endfunction()

    add_apache_test_executable(apache_static_preview)
    target_compile_definitions(apache_static_preview PRIVATE
        APACHE_TEST_EXECUTABLE="${APACHE2_EXECUTABLE}"
        APACHE_TEST_MODULES="${APACHE2_MODULE_DIR}"
        APACHE_TEST_OPENSSL="${OPENSSL_EXECUTABLE}")

    set(apache_network_option)
    if(DC24H_REQUIRE_APACHE_TESTS OR DC24H_REQUIRE_INTEGRATION_TESTS)
        set(apache_network_option --require-network)
    endif()
    add_apache_test_executable(apache_https_tests)
    add_test(NAME apache2.https COMMAND apache_https_tests
        "${APACHE2_EXECUTABLE}" "${APACHE2_MODULE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/config/apache2-webadmin.conf.example"
        "${CMAKE_CURRENT_SOURCE_DIR}/config/apache2-webadmin-https.conf.example"
        "${OPENSSL_EXECUTABLE}" ${apache_network_option})
    set_tests_properties(apache2.https PROPERTIES TIMEOUT 60)
    if(EXISTS "${APACHE2_MODULE_DIR}/mod_proxy.so" AND EXISTS "${APACHE2_MODULE_DIR}/mod_proxy_http.so")
        add_apache_test_executable(apache_https_proxy_tests)
        add_test(NAME apache2.https.proxy COMMAND apache_https_proxy_tests
            "${APACHE2_EXECUTABLE}" "${APACHE2_MODULE_DIR}"
            "${CMAKE_CURRENT_SOURCE_DIR}/config/apache2-webadmin-https-proxy.conf.example"
            "${OPENSSL_EXECUTABLE}")
        set_tests_properties(apache2.https.proxy PROPERTIES TIMEOUT 90)
        if(EXISTS "${APACHE2_MODULE_DIR}/mod_rewrite.so")
            add_apache_test_executable(apache_remote_gateway_tests)
            target_link_libraries(apache_remote_gateway_tests PRIVATE nlohmann_json::nlohmann_json)
            add_test(NAME apache2.remote.gateway COMMAND apache_remote_gateway_tests
                "${APACHE2_EXECUTABLE}" "${APACHE2_MODULE_DIR}"
                "${CMAKE_CURRENT_SOURCE_DIR}/config/apache2-webadmin-remote.conf.example"
                "${OPENSSL_EXECUTABLE}")
            set_tests_properties(apache2.remote.gateway PROPERTIES TIMEOUT 90)
        elseif(DC24H_REQUIRE_APACHE_TESTS OR DC24H_REQUIRE_INTEGRATION_TESTS)
            message(FATAL_ERROR "Required Apache2 rewrite module not found: apache2.remote.gateway unavailable")
        else()
            message(STATUS "Apache2 rewrite module not found: apache2.remote.gateway unavailable")
        endif()
    elseif(DC24H_REQUIRE_APACHE_TESTS OR DC24H_REQUIRE_INTEGRATION_TESTS)
        message(FATAL_ERROR "Required Apache2 proxy modules not found: apache2.https.proxy unavailable")
    else()
        message(STATUS "Apache2 proxy modules not found: apache2.https.proxy unavailable")
    endif()
else()
    list(JOIN apache_https_missing ", " apache_https_missing_text)
    if(DC24H_REQUIRE_APACHE_TESTS OR DC24H_REQUIRE_INTEGRATION_TESTS)
        message(FATAL_ERROR "apache2.https requires: ${apache_https_missing_text}")
    endif()
    message(STATUS "apache2.https unavailable. Missing: ${apache_https_missing_text}")
endif()
add_library(beta_recovery_support STATIC tests/beta_recovery_support.cpp tests/beta_sql_history.cpp)
target_link_libraries(beta_recovery_support PUBLIC stage4_private_recovery_support)
dc24h_beta_fixture(beta_recovery_support)
add_beta_fixture_test(beta.09.stage2.cold.start beta09_stage2_cold_start_tests beta_recovery_support
    "${CMAKE_CURRENT_SOURCE_DIR}/database/migrations")
add_beta_fixture_test(beta.09.stage3.recovery beta09_stage3_recovery_tests beta_recovery_support
    "${CMAKE_CURRENT_SOURCE_DIR}/database/migrations")

add_executable(beta07_recovery_preflight scripts/beta07_recovery_preflight.cpp)
target_link_libraries(beta07_recovery_preflight PRIVATE beta_recovery_support stage4_private_recovery_support)
target_compile_definitions(beta07_recovery_preflight PRIVATE
    DC24H_RECOVERY_MIGRATIONS="${CMAKE_CURRENT_SOURCE_DIR}/database/migrations")
dc24h_beta_fixture(beta07_recovery_preflight)
add_beta_fixture_test(beta.07.recovery.preflight beta07_recovery_preflight_tests beta_recovery_support
    "${CMAKE_CURRENT_SOURCE_DIR}/database/migrations" $<TARGET_FILE:beta07_recovery_preflight>)
target_link_libraries(beta07_recovery_preflight_tests PRIVATE stage4_private_recovery_support)
add_dependencies(beta07_recovery_preflight_tests beta07_recovery_preflight)
add_beta_fixture_test(beta.07.recovery.offline.capture beta07_offline_capture_tests beta_recovery_support)
add_beta_fixture_test(beta.08.fix.pass3 beta08_fix_pass3_tests beta_recovery_support
    "${CMAKE_CURRENT_SOURCE_DIR}/database/migrations")

add_executable(beta06_previous_version_rollback tests/beta06_previous_version_rollback.cpp)
target_link_libraries(beta06_previous_version_rollback PRIVATE beta_recovery_support)
dc24h_beta_fixture(beta06_previous_version_rollback)
add_executable(dc24h_stage4_migration_process_tests tests/dc24h_stage4_migration_process_tests.cpp)
target_link_libraries(dc24h_stage4_migration_process_tests PRIVATE beta_recovery_support)
dc24h_beta_fixture(dc24h_stage4_migration_process_tests)

add_beta_fixture_test(beta.08.restored.login.budget beta08_restored_login_budget_tests beta_recovery_support)
add_executable(beta08_recovery_auth scripts/beta08_recovery_auth.cpp)
target_link_libraries(beta08_recovery_auth PRIVATE beta_recovery_support)
dc24h_beta_fixture(beta08_recovery_auth)
add_beta_fixture_test(beta.08.recovery.auth beta08_recovery_auth_tests beta_recovery_support
    "${CMAKE_CURRENT_SOURCE_DIR}/database/migrations" $<TARGET_FILE:beta08_recovery_auth>)
add_dependencies(beta08_recovery_auth_tests beta08_recovery_auth)
add_beta_fixture_test(beta.08.postrollback.state beta08_postrollback_state_tests beta_recovery_support
    "${CMAKE_CURRENT_SOURCE_DIR}/webadmin")
set_tests_properties(beta.08.postrollback.state PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 55)
if(TARGET apache_https_fixture AND EXISTS "${APACHE2_MODULE_DIR}/mod_proxy.so" AND
   EXISTS "${APACHE2_MODULE_DIR}/mod_proxy_http.so" AND EXISTS "${APACHE2_MODULE_DIR}/mod_rewrite.so")
    add_library(beta_authenticated_fixture STATIC tests/beta06_authenticated_api_process_tests.cpp)
    target_link_libraries(beta_authenticated_fixture PUBLIC beta_recovery_support
        PRIVATE apache_https_fixture api_test_support CURL::libcurl Threads::Threads)
    dc24h_beta_fixture(beta_authenticated_fixture)

    add_executable(beta06_authenticated_api_process_tests tests/beta06_authenticated_api_main.cpp)
    target_link_libraries(beta06_authenticated_api_process_tests PRIVATE beta_authenticated_fixture)
    dc24h_beta_fixture(beta06_authenticated_api_process_tests)

    add_executable(beta07_dpkg_process_tests tests/beta07_dpkg_process_tests.cpp)
    target_link_libraries(beta07_dpkg_process_tests PRIVATE beta_authenticated_fixture beta09_systemd_cpp_service)
    dc24h_beta_fixture(beta07_dpkg_process_tests)
endif()
# These fixtures are invoked explicitly by the hosted VM workflow.
add_executable(tls_renewal_systemd_tests tests/tls_renewal_systemd_tests.cpp)
target_link_libraries(tls_renewal_systemd_tests PRIVATE process_test_support dc24h_tls_renewal)
add_dependencies(tls_renewal_systemd_tests dc24h-tls-renewal)
dc24h_beta_fixture(tls_renewal_systemd_tests)
if(TARGET tls_test_credentials)
    add_executable(tls_renewal_acme_tests tests/tls_renewal_acme_tests.cpp)
    target_link_libraries(tls_renewal_acme_tests PRIVATE tls_test_credentials dc24h_tls_renewal dc24h_stage4_bridge
        CURL::libcurl nlohmann_json::nlohmann_json Threads::Threads)
    dc24h_beta_fixture(tls_renewal_acme_tests)
endif()
find_program(SYSTEMD_ANALYZE_EXECUTABLE systemd-analyze)
find_program(SYSTEMD_RUN_EXECUTABLE systemd-run)
find_program(SYSTEMD_SYSUSERS_EXECUTABLE systemd-sysusers)
if(SYSTEMD_ANALYZE_EXECUTABLE AND SYSTEMD_RUN_EXECUTABLE AND SYSTEMD_SYSUSERS_EXECUTABLE)
    add_executable(systemd_sandbox_tests tests/systemd_sandbox_tests.cpp)
    target_link_libraries(systemd_sandbox_tests PRIVATE process_test_support)
    dc24h_beta_fixture(systemd_sandbox_tests)
    add_dependencies(systemd_sandbox_tests dc24h)
    add_test(NAME systemd.sandbox COMMAND systemd_sandbox_tests
        "$<TARGET_FILE:dc24h>"
        "${CMAKE_CURRENT_SOURCE_DIR}/config/dc24h.service.example"
        "${CMAKE_CURRENT_SOURCE_DIR}/config/dc24h.sysusers.example")
    set_tests_properties(systemd.sandbox PROPERTIES TIMEOUT 60)
elseif(DC24H_REQUIRE_INTEGRATION_TESTS)
    message(FATAL_ERROR "Required systemd tools missing: systemd.sandbox unavailable")
else()
    message(STATUS "systemd tools missing: systemd.sandbox unavailable")
endif()
