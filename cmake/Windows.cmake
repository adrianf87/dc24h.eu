include(CTest)
find_package(CURL 7.71 REQUIRED)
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

add_executable(dc24h
    src/api/configuration.cpp
    src/api/server/dashboard.cpp
    src/api/server/json.cpp
    src/api/server/status.cpp
    src/api/server/users.cpp
    src/hublist/registration.cpp
    src/platform/windows/configuration.cpp
    src/platform/windows/diagnostics.cpp
    src/platform/windows/main.cpp
    src/platform/windows/network.cpp
    src/platform/windows/status_pipe.cpp
)
target_link_libraries(dc24h PRIVATE dc24h_adc dc24h_adcs dc24h_configuration dc24h_security dc24h_text OpenSSL::Crypto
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
    install(TARGETS dc24h-owner RUNTIME DESTINATION bin)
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
install(TARGETS dc24h dc24h-service-controller RUNTIME DESTINATION bin)
install(FILES LICENSE packaging/windows/profile.json packaging/windows/dc24h.example.json DESTINATION .)
install(FILES packaging/windows/dc24h.ini.example DESTINATION .)
install(FILES ${DC24H_MIGRATION_FILES} DESTINATION database/migrations)
foreach(locale pl us)
    install(FILES languages/${locale}/messages.tsv DESTINATION languages/${locale})
endforeach()
install(DIRECTORY webadmin/dist/ DESTINATION webadmin/dist)
install(FILES webadmin/dist-server/windows-local.mjs DESTINATION webadmin)
