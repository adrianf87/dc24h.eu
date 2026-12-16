cmake_minimum_required(VERSION 3.22)

get_filename_component(stage3_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(stage3_scripts "${stage3_root}/scripts/stage3")
set(stage3_tests "${stage3_root}/tests")

# Hosted jobs can build the qualification driver without building the hub.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(dc24h_stage3_qualification LANGUAGES CXX)
    include(CTest)
    find_package(Threads REQUIRED)
    find_package(OpenSSL 3 REQUIRED COMPONENTS SSL Crypto)
    find_package(nlohmann_json 3.10 REQUIRED)
    find_package(EXPAT REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(STAGE3_GCRYPT REQUIRED IMPORTED_TARGET libgcrypt)

    add_library(process_test_support STATIC "${stage3_tests}/process_test_support.cpp")
    target_compile_features(process_test_support PUBLIC cxx_std_20)
    target_link_libraries(process_test_support PUBLIC OpenSSL::SSL PRIVATE OpenSSL::Crypto Threads::Threads)
    add_library(beta_test_support STATIC "${stage3_tests}/beta_test_support.cpp")
    target_include_directories(beta_test_support PUBLIC "${stage3_tests}")
    target_link_libraries(beta_test_support PUBLIC process_test_support nlohmann_json::nlohmann_json)
    add_library(stage3_adc_identity STATIC "${stage3_root}/src/adc/identity_hash.cpp")
    target_compile_features(stage3_adc_identity PUBLIC cxx_std_20)
    target_include_directories(stage3_adc_identity PUBLIC "${stage3_root}/include")
    target_link_libraries(stage3_adc_identity PRIVATE OpenSSL::Crypto PkgConfig::STAGE3_GCRYPT)
    set(stage3_identity stage3_adc_identity)
else()
    set(stage3_identity dc24h_adc)
endif()

if(NOT TARGET tls_test_credentials)
    set(stage3_credentials "${stage3_tests}/tls_test_credentials.cpp")
endif()

find_library(STAGE3_UTIL_LIBRARY util REQUIRED)
add_library(stage3_qualification_support STATIC
    "${stage3_scripts}/evidence.cpp"
    "${stage3_scripts}/fixtures.cpp"
    "${stage3_scripts}/network.cpp"
    "${stage3_scripts}/public_checks.cpp"
    ${stage3_credentials})
target_include_directories(stage3_qualification_support PUBLIC "${stage3_scripts}"
    PRIVATE "${stage3_root}/include")
target_link_libraries(stage3_qualification_support PUBLIC beta_test_support
    PRIVATE EXPAT::EXPAT OpenSSL::Crypto Threads::Threads ${stage3_identity} ${STAGE3_UTIL_LIBRARY})
if(TARGET tls_test_credentials)
    target_link_libraries(stage3_qualification_support PRIVATE tls_test_credentials)
endif()

add_executable(stage3_qualification "${stage3_scripts}/run.cpp")
target_link_libraries(stage3_qualification PRIVATE stage3_qualification_support)
foreach(target stage3_qualification stage3_qualification_support)
    target_compile_features(${target} PUBLIC cxx_std_20)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
endforeach()

if(BUILD_TESTING)
    add_executable(stage3_qualification_tests "${stage3_tests}/stage3_qualification_tests.cpp")
    target_link_libraries(stage3_qualification_tests PRIVATE stage3_qualification_support)
    target_compile_options(stage3_qualification_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(stage3_qualification_tests PROPERTIES CXX_EXTENSIONS OFF)
    add_dependencies(stage3_qualification_tests stage3_qualification)
    add_test(NAME public.stage3.qualification COMMAND stage3_qualification_tests "$<TARGET_FILE:stage3_qualification>")
    set_tests_properties(public.stage3.qualification PROPERTIES TIMEOUT 30)
endif()
