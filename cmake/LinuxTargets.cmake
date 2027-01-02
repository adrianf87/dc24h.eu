# Linux application targets and installation rules.

add_library(dc24h_benchmark src/benchmark/workload.cpp)
target_compile_features(dc24h_benchmark PUBLIC cxx_std_20)
set_target_properties(dc24h_benchmark PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_benchmark PUBLIC include)
target_link_libraries(dc24h_benchmark PUBLIC dc24h_roles)

add_library(dc24h_profile src/profile/bottleneck.cpp)
target_compile_features(dc24h_profile PUBLIC cxx_std_20)
set_target_properties(dc24h_profile PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_profile PUBLIC include)
target_link_libraries(dc24h_profile PUBLIC dc24h_roles)

add_library(dc24h_stress src/stress/soak.cpp)
target_compile_features(dc24h_stress PUBLIC cxx_std_20)
set_target_properties(dc24h_stress PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_stress PUBLIC include)
target_link_libraries(dc24h_stress PUBLIC dc24h_security dc24h_chat)

add_library(dc24h_monitoring src/monitoring/process.cpp)
target_compile_features(dc24h_monitoring PUBLIC cxx_std_20)
set_target_properties(dc24h_monitoring PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_monitoring PUBLIC include)

add_library(dc24h_api
    src/api/http.cpp
    src/api/server.cpp
    src/api/server/admission.cpp
    src/api/server/connection.cpp
    src/api/server/dashboard.cpp
    src/api/server/dispatch.cpp
    src/api/server/json.cpp
    src/api/server/status.cpp
    src/api/server/status_response.cpp
    src/api/server/token.cpp
    src/api/server/users.cpp
    src/api/server/worker.cpp
    src/api/unix_listener.cpp
    src/api/configuration.cpp
)
target_compile_features(dc24h_api PUBLIC cxx_std_20)
set_target_properties(dc24h_api PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_api PUBLIC include PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h_api PUBLIC dc24h_logging dc24h_roles PRIVATE Threads::Threads OpenSSL::Crypto dc24h_security dc24h_text)
if(DC24H_ENABLE_LIBFUZZER)
    add_executable(api_http_fuzzer tests/api_http_fuzzer.cpp src/api/http.cpp)
    target_compile_features(api_http_fuzzer PRIVATE cxx_std_20)
    set_target_properties(api_http_fuzzer PROPERTIES CXX_EXTENSIONS OFF)
    target_include_directories(api_http_fuzzer PRIVATE include)
    target_link_libraries(api_http_fuzzer PRIVATE OpenSSL::Crypto)
    target_compile_options(api_http_fuzzer PRIVATE -fsanitize=undefined -fno-sanitize-recover=undefined)
    target_link_options(api_http_fuzzer PRIVATE -fsanitize=fuzzer,address,undefined ${fuzzer_runtime_link_option})
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/api-http-corpus/get"
        CONTENT "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/api-http-corpus/form"
        CONTENT "POST /api/v1/hub/name HTTP/1.1\r\nHost: [::1]:80\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\n\r\nname=Hub")
endif()

add_library(dc24h_configuration
    ${dc24h_configuration_common_sources}
    src/configuration/cli.cpp
    src/configuration/file_io.cpp
    src/configuration/hub_profile.cpp
    src/configuration/hublist.cpp
    src/configuration/review.cpp
    src/configuration/storage.cpp
)
target_compile_features(dc24h_configuration PUBLIC cxx_std_20)
set_target_properties(dc24h_configuration PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_configuration PUBLIC include)
target_link_libraries(dc24h_configuration PUBLIC dc24h_network dc24h_logging dc24h_database dc24h_api PRIVATE dc24h_adc dc24h_text OpenSSL::Crypto nlohmann_json::nlohmann_json)

add_library(dc24h_core
    src/core/server.cpp
    src/core/shutdown_controller.cpp
    src/core/termination_signals.cpp
)
target_compile_features(dc24h_core PUBLIC cxx_std_20)
set_target_properties(dc24h_core PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_core PUBLIC include "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h_core PUBLIC Threads::Threads dc24h_network dc24h_logging dc24h_transfers)
target_compile_definitions(dc24h_core PRIVATE _POSIX_C_SOURCE=200809L)

set(dc24h_main_sources
    src/main/api.cpp
    src/main/database_refresh.cpp
    src/main/configuration.cpp
    src/main/database.cpp
    src/main/diagnostics.cpp
    src/main/hub.cpp
    src/main/hub_commands.cpp
    src/main/restart.cpp
)
add_executable(dc24h src/main.cpp)
target_sources(dc24h PRIVATE ${dc24h_main_sources})
add_library(dc24h_account_api
    src/api/accounts.cpp
    src/api/accounts/active_owner.cpp
    src/api/accounts/bans.cpp
    src/api/accounts/ban_projection.cpp
    src/api/accounts/live_bans.cpp
    src/api/accounts/ban_decisions.cpp
    src/api/accounts/moderation_cases.cpp
    src/api/accounts/moderation_controls.cpp
    src/api/accounts/certificates.cpp
    src/api/accounts/configuration.cpp
    src/api/accounts/form.cpp
    src/api/accounts/host.cpp
    src/api/accounts/hub_profile.cpp
    src/api/accounts/hublist.cpp
    src/api/accounts/kick.cpp
    src/api/accounts/kick_history.cpp
    src/api/accounts/live_language.cpp
    src/api/accounts/maintenance.cpp
    src/api/accounts/management.cpp
    src/api/accounts/private_access.cpp
    src/api/accounts/service.cpp
    src/api/accounts/session.cpp
    src/api/accounts/stage4_account.cpp
    src/api/accounts/stage4_admin.cpp
    src/api/webadmin.cpp
    src/api/webadmin/host.cpp
    src/api/webadmin/hublist.cpp
    src/api/webadmin/settings.cpp
    src/api/webadmin/message_actions.cpp
)
target_compile_features(dc24h_account_api PUBLIC cxx_std_20)
target_include_directories(dc24h_account_api PUBLIC include)
target_link_libraries(dc24h_account_api PUBLIC dc24h_api dc24h_admin dc24h_configuration PRIVATE dc24h_adc dc24h_text nlohmann_json::nlohmann_json)
target_compile_options(dc24h_account_api PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_executable(dc24h-owner src/owner_admin.cpp)
target_include_directories(dc24h-owner PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h-owner PRIVATE dc24h_admin dc24h_configuration dc24h_security
    dc24h_account_authentication dc24h_identity_mapping dc24h_account_repository)
target_compile_options(dc24h-owner PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_executable(dc24h-account-admin src/account_admin.cpp)
target_include_directories(dc24h-account-admin PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h-account-admin PRIVATE dc24h_account_api dc24h_configuration dc24h_core)
target_compile_options(dc24h-account-admin PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
# Preserve the audited DT_NEEDED entries of the installed admin tools.
# Reactor modularization allows static archive extraction to omit GeoIP and
# TLS transport objects. Retain these two shared libraries explicitly, while
# keeping the linker's previous --as-needed state for all other libraries.
foreach(target dc24h-owner dc24h-account-admin)
    target_link_libraries(${target} PRIVATE
        "-Wl,--push-state,--no-as-needed"
        MaxMindDB::MaxMindDB OpenSSL::SSL
        "-Wl,--pop-state")
endforeach()
set_target_properties(dc24h_account_api dc24h-account-admin PROPERTIES CXX_EXTENSIONS OFF)
add_executable(dc24h-service-controller src/service_control/controller.cpp)
target_include_directories(dc24h-service-controller PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_compile_features(dc24h-service-controller PRIVATE cxx_std_20)
set_target_properties(dc24h-service-controller PROPERTIES CXX_EXTENSIONS OFF)
target_compile_options(dc24h-service-controller PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_library(dc24h_hublist_registration src/hublist/registration.cpp)
target_compile_features(dc24h_hublist_registration PUBLIC cxx_std_20)
set_target_properties(dc24h_hublist_registration PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_hublist_registration PUBLIC include)
target_link_libraries(dc24h_hublist_registration PUBLIC dc24h_hublist PRIVATE CURL::libcurl dc24h_adc dc24h_logging Threads::Threads)
target_compile_options(dc24h_hublist_registration PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
set(dc24h_hub_libraries dc24h_hublist_registration dc24h_account_api dc24h_bans dc24h_core dc24h_configuration dc24h_account_authentication dc24h_monitoring)
target_link_libraries(dc24h PRIVATE ${dc24h_hub_libraries})
set_target_properties(dc24h PROPERTIES CXX_EXTENSIONS OFF)

foreach(target dc24h_transfers dc24h_text dc24h_search dc24h_chat dc24h_users dc24h_i18n dc24h_core dc24h_network dc24h_logging dc24h_adc dc24h_adcs dc24h_security dc24h_configuration dc24h_database dc24h_api dc24h_monitoring dc24h_benchmark dc24h_profile dc24h_stress dc24h)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endforeach()

include(GNUInstallDirs)
install(TARGETS dc24h dc24h-account-admin dc24h-owner dc24h-service-controller dc24h-service dc24h-install-support dc24h-install
    dc24h-public-stage2-preflight dc24h-remote-pilot-check dc24h-stage4-webadmin-bridge dc24h-stage4-vps-preflight
    dc24h-tls-renewal dc24h-tls-certbot-deploy-hook
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES config/dc24h.ini.example config/adc-accounts.ini.example config/apache2-webadmin-https-proxy.conf.example config/apache2-webadmin-remote.conf.example config/dc24h-remote-gateway.service.example config/dc24h.service.example config/dc24h.sysusers.example config/dc24h-control.service.example config/dc24h-control.sysusers.example config/49-dc24h-control.rules.example DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/dc24h)

install(FILES ${DC24H_MIGRATION_FILES} DESTINATION ${CMAKE_INSTALL_DATADIR}/dc24h/migrations)

option(DC24H_INSTALL_WEBADMIN "Install prebuilt WebAdmin assets (run npm ci and npm run build first)" OFF)
set(webadmin_example_component "")
if(DC24H_INSTALL_WEBADMIN)
    include(cmake/WebAdminInstall.cmake)
    # Verify both at configure time and during a component-only install.
    set(webadmin_configure_tool "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/dc24h-webadmin-install")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        ${webadmin_install_sources} "${webadmin_install_main}"
        "${webadmin_operations}/webadmin_install/install.hpp"
        "${webadmin_operations}/command.hpp")
    try_compile(webadmin_compiled "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/webadmin-install"
        SOURCES ${webadmin_install_sources} "${webadmin_install_main}"
        LINK_LIBRARIES ${webadmin_install_libraries}
        CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
        COPY_FILE "${webadmin_configure_tool}" OUTPUT_VARIABLE webadmin_compiler_output)
    if(NOT webadmin_compiled)
        message(FATAL_ERROR "Could not build the WebAdmin verifier:\n${webadmin_compiler_output}")
    endif()
    execute_process(COMMAND "${webadmin_configure_tool}"
        "${CMAKE_CURRENT_SOURCE_DIR}" "${DC24H_VERSION}" COMMAND_ERROR_IS_FATAL ANY)
    if(IS_ABSOLUTE "${CMAKE_INSTALL_DATADIR}")
        set(webadmin_destination "${CMAKE_INSTALL_DATADIR}/dc24h/webadmin")
    else()
        set(webadmin_destination "\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_DATADIR}/dc24h/webadmin")
    endif()
    install(CODE "
        execute_process(COMMAND \"${webadmin_configure_tool}\"
            \"${CMAKE_CURRENT_SOURCE_DIR}\" \"${DC24H_VERSION}\"
            --install \"\$ENV{DESTDIR}${webadmin_destination}\" COMMAND_ERROR_IS_FATAL ANY)
    " COMPONENT WebAdmin)
    set(webadmin_example_component COMPONENT WebAdmin)
endif()
install(FILES config/apache2-webadmin.conf.example config/apache2-webadmin-https.conf.example
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/dc24h ${webadmin_example_component})
