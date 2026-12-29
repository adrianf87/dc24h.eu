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
    foreach(suite identity authentication)
        add_executable(adc_${suite}_tests tests/adc_${suite}_tests.cpp)
        target_link_libraries(adc_${suite}_tests PRIVATE dc24h_adc Gcrypt::Gcrypt OpenSSL::Crypto)
        add_test(NAME adc.${suite} COMMAND adc_${suite}_tests)
        set_tests_properties(adc.${suite} PROPERTIES TIMEOUT 45)
    endforeach()
    target_link_options(adc_authentication_tests PRIVATE -Wl,--wrap=RAND_bytes -Wl,--wrap=gcry_md_open -Wl,--wrap=CRYPTO_memcmp -Wl,--wrap=OPENSSL_cleanse)
endif()

add_library(dc24h_configuration
    ${dc24h_configuration_common_sources}
    src/network/endpoint.cpp
    src/platform/windows/configuration_file.cpp
)
target_compile_features(dc24h_configuration PUBLIC cxx_std_20)
target_include_directories(dc24h_configuration PUBLIC include PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dc24h_configuration PUBLIC dc24h_database dc24h_i18n
    PRIVATE dc24h_adc dc24h_security dc24h_text ws2_32)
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
    set_tests_properties(maxmind.platform PROPERTIES TIMEOUT 20)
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
    target_sources(dc24h PRIVATE src/platform/windows/policy.cpp)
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
        src/platform/windows/private_pipe.cpp
        src/platform/windows/stage4_pipe.cpp
        src/api/http.cpp
        src/api/accounts/stage4_account.cpp
        src/api/accounts/stage4_admin.cpp
        src/api/accounts/session.cpp
        src/api/accounts/maintenance.cpp
        src/api/accounts/bans.cpp
        src/api/accounts/form.cpp
        src/api/accounts/management.cpp
    )
    target_include_directories(dc24h-account-admin PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
    target_link_libraries(dc24h-account-admin PRIVATE dc24h_configuration dc24h_security dc24h_admin
        dc24h_account_management dc24h_password_security dc24h_registration dc24h_bans
        nlohmann_json::nlohmann_json OpenSSL::Crypto ws2_32 advapi32)
    target_link_options(dc24h-account-admin PRIVATE -municode)
    target_compile_options(dc24h-account-admin PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h-account-admin PROPERTIES CXX_EXTENSIONS OFF)

    add_executable(dc24h-webadmin-service src/platform/windows/webadmin_service.cpp)
    target_link_libraries(dc24h-webadmin-service PRIVATE dc24h_security advapi32 shell32 ole32 uuid)
    target_link_options(dc24h-webadmin-service PRIVATE -municode)
    target_compile_options(dc24h-webadmin-service PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h-webadmin-service PROPERTIES CXX_EXTENSIONS OFF)
    install(TARGETS dc24h-owner dc24h-account-admin dc24h-webadmin-service RUNTIME DESTINATION bin)
    install(FILES webadmin/dist-server/windows-stage4.mjs webadmin/dist-server/windows-stage4-database.mjs
        webadmin/dist-server/windows-stage4-third-party.txt DESTINATION webadmin)
    install(DIRECTORY database/stage4/ DESTINATION database/stage4 FILES_MATCHING PATTERN "*.sql")
    install(FILES webadmin/public-stage4/index.html webadmin/public-stage4/panel-react.js
        webadmin/public-stage4/panel.css webadmin/public-stage4/panel.js webadmin/public-stage4/zasady.html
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
