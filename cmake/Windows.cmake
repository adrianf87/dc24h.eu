include(CTest)
find_package(CURL 7.71 REQUIRED)
find_package(LibArchive REQUIRED)
find_package(ZLIB REQUIRED)
find_path(MAXMINDDB_INCLUDE_DIR NAMES maxminddb.h REQUIRED)
find_library(MAXMINDDB_LIBRARY NAMES maxminddb REQUIRED)
add_library(MaxMindDB::MaxMindDB UNKNOWN IMPORTED)
set_target_properties(MaxMindDB::MaxMindDB PROPERTIES
    IMPORTED_LOCATION "${MAXMINDDB_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${MAXMINDDB_INCLUDE_DIR}")
if(BUILD_TESTING)
    dc24h_portable_tests()
    foreach(suite identity authentication login)
        add_executable(adc_${suite}_tests tests/adc_${suite}_tests.cpp)
        target_link_libraries(adc_${suite}_tests PRIVATE dc24h_adc Gcrypt::Gcrypt OpenSSL::Crypto)
        add_test(NAME adc.${suite} COMMAND adc_${suite}_tests)
        set_tests_properties(adc.${suite} PROPERTIES TIMEOUT 45)
    endforeach()
    target_link_options(adc_authentication_tests PRIVATE -Wl,--wrap=RAND_bytes -Wl,--wrap=gcry_md_open -Wl,--wrap=CRYPTO_memcmp -Wl,--wrap=OPENSSL_cleanse)

    add_executable(windows_policy_polling_tests tests/windows_policy_polling_tests.cpp)
    target_compile_features(windows_policy_polling_tests PRIVATE cxx_std_20)
    target_include_directories(windows_policy_polling_tests PRIVATE include)
    target_link_libraries(windows_policy_polling_tests PRIVATE Threads::Threads)
    target_compile_options(windows_policy_polling_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    add_test(NAME database.policy_polling.windows COMMAND windows_policy_polling_tests)
    set_tests_properties(database.policy_polling.windows PROPERTIES TIMEOUT 8)
endif()

add_library(dc24h_configuration
    ${dc24h_configuration_common_sources}
    src/configuration/cli.cpp
    src/configuration/hub_profile.cpp
    src/configuration/hublist.cpp
    src/network/endpoint.cpp
    src/platform/windows/configuration_file.cpp
    src/platform/windows/configuration_storage.cpp
)
target_compile_features(dc24h_configuration PUBLIC cxx_std_20)
target_include_directories(dc24h_configuration PUBLIC include PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h_configuration PUBLIC dc24h_database dc24h_i18n
    PRIVATE dc24h_adc dc24h_security dc24h_text OpenSSL::Crypto nlohmann_json::nlohmann_json ws2_32)
target_compile_options(dc24h_configuration PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
set_target_properties(dc24h_configuration PROPERTIES CXX_EXTENSIONS OFF)

add_library(dc24h_logging ${dc24h_logging_common_sources} src/platform/windows/log_writer.cpp)
target_compile_features(dc24h_logging PUBLIC cxx_std_20)
target_include_directories(dc24h_logging PUBLIC include)
target_link_libraries(dc24h_logging PUBLIC Threads::Threads dc24h_i18n PRIVATE dc24h_security dc24h_text UTF8Proc::UTF8Proc advapi32)
target_compile_options(dc24h_logging PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(dc24h_logging PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_executable(windows_logging_tests tests/windows_logging_tests.cpp)
    target_link_libraries(windows_logging_tests PRIVATE dc24h_logging dc24h_security advapi32)
    add_test(NAME logging.windows COMMAND windows_logging_tests)
    set_tests_properties(logging.windows PROPERTIES TIMEOUT 20)
endif()

add_library(dc24h_maxmind
    src/operations/stage4/maxminddb.cpp
    src/operations/stage4/maxmind_archive.cpp
    src/platform/windows/maxmind_files.cpp
    src/network/maxmind_location.cpp
)
target_compile_features(dc24h_maxmind PUBLIC cxx_std_20)
target_include_directories(dc24h_maxmind PRIVATE include "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h_maxmind PUBLIC MaxMindDB::MaxMindDB PRIVATE dc24h_security dc24h_text OpenSSL::Crypto
    nlohmann_json::nlohmann_json CURL::libcurl LibArchive::LibArchive ZLIB::ZLIB advapi32 ws2_32)
target_compile_options(dc24h_maxmind PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(dc24h_maxmind PROPERTIES CXX_EXTENSIONS OFF)

if(BUILD_TESTING)
    add_executable(maxmind_platform_tests tests/maxmind_platform_tests.cpp)
    target_include_directories(maxmind_platform_tests PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
    target_link_libraries(maxmind_platform_tests PRIVATE dc24h_maxmind dc24h_text
        nlohmann_json::nlohmann_json LibArchive::LibArchive advapi32)
    add_test(NAME maxmind.platform COMMAND maxmind_platform_tests)
    # This fixture publishes multiple generations with durable file and rename flushes.
    set_tests_properties(maxmind.platform PROPERTIES TIMEOUT 60)
endif()

add_executable(dc24h-maxmind src/platform/windows/maxmind_main.cpp)
target_link_libraries(dc24h-maxmind PRIVATE dc24h_maxmind dc24h_security nlohmann_json::nlohmann_json OpenSSL::Crypto advapi32)
target_link_options(dc24h-maxmind PRIVATE -municode)
target_compile_options(dc24h-maxmind PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set_target_properties(dc24h-maxmind PROPERTIES CXX_EXTENSIONS OFF)

add_executable(dc24h
    src/api/configuration.cpp
    src/api/server/dashboard.cpp
    src/api/server/json.cpp
    src/api/server/status.cpp
    src/api/server/users.cpp
    src/hublist/registration.cpp
    src/platform/windows/configuration.cpp
    src/platform/windows/main.cpp
    src/platform/windows/network.cpp
    src/platform/windows/private_pipe.cpp
    src/platform/windows/status_pipe.cpp
)
target_link_libraries(dc24h PRIVATE dc24h_adc dc24h_adcs dc24h_configuration dc24h_logging dc24h_maxmind dc24h_security dc24h_text OpenSSL::Crypto
    CURL::libcurl nlohmann_json::nlohmann_json ws2_32 advapi32)
if(DC24H_ENABLE_DATABASE)
    target_compile_definitions(dc24h PRIVATE DC24H_WINDOWS_DATABASE)
    target_sources(dc24h PRIVATE
        src/platform/windows/policy.cpp
        src/platform/windows/owner_commands.cpp
        src/platform/windows/stage4_pipe.cpp
        src/api/http.cpp
        src/api/accounts/kick.cpp
        src/api/accounts/ban_projection.cpp
        src/api/accounts/live_bans.cpp
        src/api/accounts/hub_profile.cpp
        src/api/accounts/hublist.cpp
        src/api/accounts/live_language.cpp
        src/api/accounts/form.cpp
        src/api/accounts/session.cpp
        src/api/accounts/active_owner.cpp
        src/api/webadmin.cpp
        src/api/webadmin/settings.cpp
        src/api/webadmin/message_actions.cpp
        src/api/webadmin/hublist.cpp
    )
    target_link_libraries(dc24h PRIVATE dc24h_admin dc24h_bans dc24h_account_authentication)
    add_executable(dc24h-owner src/owner_admin.cpp)
    target_include_directories(dc24h-owner PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
    target_link_libraries(dc24h-owner PRIVATE dc24h_admin dc24h_configuration dc24h_security
        dc24h_account_authentication dc24h_identity_mapping dc24h_account_repository OpenSSL::Crypto ws2_32)
    target_link_options(dc24h-owner PRIVATE -municode)
    target_compile_options(dc24h-owner PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h-owner PROPERTIES CXX_EXTENSIONS OFF)
    add_executable(dc24h-account-admin
        src/platform/windows/account_admin.cpp
        src/platform/windows/local_admin.cpp
        src/platform/windows/private_pipe.cpp
        src/platform/windows/stage4_maintenance_host.cpp
        src/platform/windows/stage4_pipe.cpp
        src/api/accounts.cpp
        src/api/http.cpp
        src/api/accounts/stage4_account.cpp
        src/api/accounts/stage4_admin.cpp
        src/api/accounts/ban_decisions.cpp
        src/api/accounts/moderation_cases.cpp
        src/api/accounts/moderation_controls.cpp
        src/api/accounts/kick_history.cpp
        src/api/accounts/session.cpp
        src/api/accounts/maintenance.cpp
        src/api/accounts/bans.cpp
        src/api/accounts/ban_projection.cpp
        src/api/accounts/form.cpp
        src/api/accounts/management.cpp
        src/api/accounts/private_access.cpp
        src/api/accounts/active_owner.cpp
        src/api/accounts/host.cpp
        src/platform/windows/stage4_maintenance_audit.cpp
    )
    target_include_directories(dc24h-account-admin PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
    target_link_libraries(dc24h-account-admin PRIVATE dc24h_configuration dc24h_security dc24h_admin
        dc24h_account_management dc24h_password_security dc24h_registration dc24h_bans dc24h_moderation
        nlohmann_json::nlohmann_json OpenSSL::Crypto ws2_32 advapi32)
    target_link_options(dc24h-account-admin PRIVATE -municode)
    target_compile_options(dc24h-account-admin PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h-account-admin PROPERTIES CXX_EXTENSIONS OFF)

    add_executable(dc24h-webadmin-service src/platform/windows/webadmin_service.cpp)
    target_link_libraries(dc24h-webadmin-service PRIVATE dc24h_security advapi32 shell32 ole32 uuid)
    target_link_options(dc24h-webadmin-service PRIVATE -municode)
    target_compile_options(dc24h-webadmin-service PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h-webadmin-service PROPERTIES CXX_EXTENSIONS OFF)

    add_executable(dc24h-maintenance
        src/platform/windows/stage4_maintenance_main.cpp
        src/platform/windows/stage4_maintenance_host.cpp
        src/platform/windows/stage4_maintenance.cpp
        src/platform/windows/stage4_pipe.cpp
        src/platform/windows/private_pipe.cpp
        src/api/http.cpp
    )
    target_include_directories(dc24h-maintenance PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
    target_link_libraries(dc24h-maintenance PRIVATE dc24h_maxmind dc24h_security OpenSSL::Crypto
        nlohmann_json::nlohmann_json ws2_32 advapi32 shell32 ole32 uuid)
    target_link_options(dc24h-maintenance PRIVATE -municode)
    target_compile_options(dc24h-maintenance PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h-maintenance PROPERTIES CXX_EXTENSIONS OFF)

    set(node_api "${CMAKE_SOURCE_DIR}/webadmin/node_modules/node-api-headers")
    if(NOT EXISTS "${node_api}/include/node_api.h")
        message(FATAL_ERROR "Install the pinned WebAdmin dependencies with npm --prefix webadmin ci before building Windows Stage IV")
    endif()
    set(node_import "${CMAKE_CURRENT_BINARY_DIR}/libdc24h-node-api.a")
    add_custom_command(OUTPUT "${node_import}"
        COMMAND "${CMAKE_DLLTOOL}" -D node.exe -d "${node_api}/def/node_api.def" -l "${node_import}"
        DEPENDS "${node_api}/def/node_api.def" VERBATIM)
    add_custom_target(dc24h_node_import DEPENDS "${node_import}")
    add_library(dc24h-remote-files MODULE src/platform/windows/remote_files.cpp)
    add_dependencies(dc24h-remote-files dc24h_node_import)
    target_include_directories(dc24h-remote-files PRIVATE "${node_api}/include")
    target_link_libraries(dc24h-remote-files PRIVATE "${node_import}" dc24h_security advapi32)
    target_compile_options(dc24h-remote-files PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h-remote-files PROPERTIES CXX_EXTENSIONS OFF PREFIX "" SUFFIX ".node")

    install(TARGETS dc24h-owner dc24h-account-admin dc24h-webadmin-service dc24h-maintenance dc24h-remote-files
        RUNTIME DESTINATION bin LIBRARY DESTINATION bin)
    install(FILES webadmin/dist-server/windows-stage4.mjs webadmin/dist-server/windows-stage4-database.mjs
        webadmin/dist-server/windows-stage4-third-party.txt webadmin/dist-server/windows-remote.mjs
        webadmin/dist-server/windows-remote-third-party.txt webadmin/dist-server/remote-private-init.mjs
        webadmin/dist-server/remote-mfa-tool.mjs webadmin/dist-server/remote-passkey-recovery.mjs
        webadmin/dist-server/remote-audit-archive.mjs webadmin/dist-server/remote-incident-journal.mjs DESTINATION webadmin)
    install(DIRECTORY database/stage4/ DESTINATION database/stage4 FILES_MATCHING PATTERN "*.sql")
    install(FILES webadmin/public-stage4/index.html webadmin/public-stage4/panel-react.js
        webadmin/public-stage4/panel.css webadmin/public-stage4/panel.js webadmin/public-stage4/zasady.html
        webadmin/public-stage4/panel-base.css webadmin/public-stage4/panel-console.css
        webadmin/public-stage4/panel-operations.css webadmin/public-stage4/panel-session.js
        DESTINATION webadmin/stage4)
endif()
target_link_options(dc24h PRIVATE -municode)
target_compile_options(dc24h PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
set_target_properties(dc24h PROPERTIES CXX_EXTENSIONS OFF)

add_executable(dc24h-service-controller src/platform/windows/service_controller.cpp)
target_include_directories(dc24h-service-controller PRIVATE include "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_compile_features(dc24h-service-controller PRIVATE cxx_std_20)
target_compile_options(dc24h-service-controller PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(dc24h-service-controller PRIVATE advapi32)
set_target_properties(dc24h-service-controller PROPERTIES CXX_EXTENSIONS OFF)

# Stage an installation in a fresh directory, then collect the toolchain DLLs
# and checksum the entire tree with packaging/windows/package.ps1.
install(TARGETS dc24h dc24h-service-controller dc24h-maxmind RUNTIME DESTINATION bin)
install(FILES LICENSE packaging/windows/profile.json packaging/windows/dc24h.example.json DESTINATION .)
install(FILES packaging/windows/dc24h.ini.example DESTINATION .)
install(FILES ${DC24H_MIGRATION_FILES} DESTINATION database/migrations)
foreach(locale pl us)
    install(FILES languages/${locale}/messages.tsv DESTINATION languages/${locale})
endforeach()
install(DIRECTORY webadmin/dist/ DESTINATION webadmin/dist)
install(FILES webadmin/dist-server/windows-local.mjs DESTINATION webadmin)
