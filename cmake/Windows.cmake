include(CTest)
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

add_executable(dc24h
    src/platform/windows/main.cpp
    src/platform/windows/network.cpp
    src/platform/windows/status_pipe.cpp
)
target_link_libraries(dc24h PRIVATE dc24h_adc dc24h_adcs dc24h_security OpenSSL::Crypto
    nlohmann_json::nlohmann_json ws2_32 advapi32)
if(DC24H_ENABLE_DATABASE)
    target_compile_definitions(dc24h PRIVATE DC24H_WINDOWS_DATABASE)
    target_sources(dc24h PRIVATE src/platform/windows/policy.cpp)
    target_link_libraries(dc24h PRIVATE dc24h_bans dc24h_account_authentication)
endif()
target_link_options(dc24h PRIVATE -municode)
target_compile_options(dc24h PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
set_target_properties(dc24h PROPERTIES CXX_EXTENSIONS OFF)

# Stage an installation in a fresh directory, then collect the toolchain DLLs
# and checksum the entire tree with packaging/windows/package.ps1.
install(TARGETS dc24h RUNTIME DESTINATION bin)
install(FILES LICENSE packaging/windows/profile.json packaging/windows/dc24h.example.json DESTINATION .)
install(FILES ${DC24H_MIGRATION_FILES} DESTINATION database/migrations)
foreach(locale pl us)
    install(FILES languages/${locale}/messages.tsv DESTINATION languages/${locale})
endforeach()
install(DIRECTORY webadmin/dist/ DESTINATION webadmin/dist)
install(FILES webadmin/dist-server/windows-local.mjs DESTINATION webadmin)
