cmake_minimum_required(VERSION 3.22)
project(dc24h VERSION 0.9.20 LANGUAGES CXX)

if(NOT WIN32 AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Supported systems: Linux and Windows x64")
endif()
if(WIN32)
    if(NOT MINGW OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "Use MSYS2 UCRT64 GCC for the native hub or -S cmake/portable for MSVC tests")
    endif()
    add_compile_definitions(WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
endif()

# Isolated hosted-CI hardening only. Never build a fuzz entry point into the
# service or an installed package. All linked project code gets coverage hooks.
option(DC24H_ENABLE_LIBFUZZER "Build isolated Clang/libFuzzer parser targets" OFF)

# One sanitizer per build directory. AddressSanitizer and ThreadSanitizer cannot
# share a binary. Empty is the normal Debug or Release build.
set(DC24H_SANITIZER "" CACHE STRING
    "One sanitizer for this build: address, undefined, or thread. Empty leaves the build uninstrumented.")
if(DC24H_ENABLE_LIBFUZZER)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT DC24H_SANITIZER STREQUAL "")
        message(FATAL_ERROR "libFuzzer requires Clang and no competing DC24H_SANITIZER")
    endif()
    include(CheckCXXSourceCompiles)
    include(CMakePushCheckState)
    cmake_push_check_state(RESET)
    set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer,address")
    set(fuzzer_probe [=[
        #include <cstddef>
        extern "C" int LLVMFuzzerTestOneInput(const unsigned char*, std::size_t) { return 0; }
    ]=])
    check_cxx_source_compiles("${fuzzer_probe}" DC24H_LIBFUZZER_LINKS)
    if(NOT DC24H_LIBFUZZER_LINKS)
        # Bullseye's Clang ships a libFuzzer archive built against libstdc++.
        # Pass it to the linker so -stdlib=libc++ cannot rewrite the argument.
        set(CMAKE_REQUIRED_LINK_OPTIONS "LINKER:-lstdc++")
        check_cxx_source_compiles("${fuzzer_probe}" DC24H_LIBFUZZER_LINKS_WITH_LIBSTDCXX)
        if(NOT DC24H_LIBFUZZER_LINKS_WITH_LIBSTDCXX)
            message(FATAL_ERROR "Cannot link the Clang libFuzzer runtime")
        endif()
        set(fuzzer_runtime_link_option "LINKER:-lstdc++")
    endif()
    cmake_pop_check_state()
    add_compile_options(-fsanitize=fuzzer-no-link,address -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address)
endif()
if(DC24H_SANITIZER STREQUAL "")
elseif(DC24H_SANITIZER STREQUAL "address")
    add_compile_options(-fsanitize=address -fno-omit-frame-pointer -fno-sanitize-recover=address)
    add_link_options(-fsanitize=address)
    add_compile_definitions(DC24H_SANITIZE_ADDRESS=1)
elseif(DC24H_SANITIZER STREQUAL "undefined")
    add_compile_options(-fsanitize=undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
    add_link_options(-fsanitize=undefined)
    add_compile_definitions(DC24H_SANITIZE_UNDEFINED=1)
elseif(DC24H_SANITIZER STREQUAL "thread")
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer -fno-sanitize-recover=thread)
    add_link_options(-fsanitize=thread)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        # Allocation-failure tests replace new/delete. The shared runtime
        # can coexist with these definitions and still intercept malloc/free.
        # Ask Clang for the actual library. The default runtime directory can
        # differ from the directory used by a distribution's compiler packages.
        execute_process(COMMAND "${CMAKE_CXX_COMPILER}" --print-file-name=libclang_rt.tsan.so
            OUTPUT_VARIABLE clang_tsan_runtime OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
        if(NOT IS_ABSOLUTE "${clang_tsan_runtime}")
            execute_process(COMMAND "${CMAKE_CXX_COMPILER}" "--print-file-name=libclang_rt.tsan-${CMAKE_SYSTEM_PROCESSOR}.so"
                OUTPUT_VARIABLE clang_tsan_runtime OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
        endif()
        if(NOT IS_ABSOLUTE "${clang_tsan_runtime}" OR NOT EXISTS "${clang_tsan_runtime}")
            message(FATAL_ERROR "Clang ThreadSanitizer shared runtime not found")
        endif()
        get_filename_component(clang_tsan_directory "${clang_tsan_runtime}" DIRECTORY)
        add_link_options(-shared-libsan "LINKER:-rpath,${clang_tsan_directory}")
    endif()
    add_compile_definitions(DC24H_SANITIZE_THREAD=1)
else()
    message(FATAL_ERROR "DC24H_SANITIZER must be address, undefined, thread, or empty")
endif()

# The VERSION tuple above is the package number; operators see the RC build identity.
set(DC24H_VERSION "0.9.20-rc.2+build.96")
set(DC24H_RELEASE_NAME "RC.2 Build 96")
string(TIMESTAMP DC24H_BUILD_DATE "%Y-%m-%d" UTC)
configure_file(cmake/version.hpp.in generated/dc24h/version.hpp @ONLY)
include(cmake/Portable.cmake)
find_package(Threads REQUIRED)
find_package(OpenSSL 3 REQUIRED COMPONENTS SSL Crypto)
find_package(nlohmann_json 3.10 REQUIRED)

find_path(UTF8PROC_INCLUDE_DIR NAMES utf8proc.h REQUIRED)
find_library(UTF8PROC_LIBRARY NAMES utf8proc REQUIRED)
add_library(UTF8Proc::UTF8Proc UNKNOWN IMPORTED)
set_target_properties(UTF8Proc::UTF8Proc PROPERTIES
    IMPORTED_LOCATION "${UTF8PROC_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${UTF8PROC_INCLUDE_DIR}")
find_path(GCRYPT_INCLUDE_DIR NAMES gcrypt.h REQUIRED)
find_library(GCRYPT_LIBRARY NAMES gcrypt REQUIRED)
add_library(Gcrypt::Gcrypt UNKNOWN IMPORTED)
set_target_properties(Gcrypt::Gcrypt PROPERTIES
    IMPORTED_LOCATION "${GCRYPT_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${GCRYPT_INCLUDE_DIR}")
include(cmake/SharedTargets.cmake)
# Select the OS runtime only after defining the shared protocol and SQL targets.
if(WIN32)
    include(cmake/Windows.cmake)
    return()
endif()
include(cmake/Linux.cmake)

include(cmake/LinuxTargets.cmake)
include(CTest)
option(DC24H_REQUIRE_INTEGRATION_TESTS "Fail configuration if integration-test tools are unavailable" OFF)
option(DC24H_REQUIRE_APACHE_TESTS "Require the Apache2 HTTPS integration test and its network coverage" OFF)
if(DC24H_REQUIRE_INTEGRATION_TESTS AND NOT BUILD_TESTING)
    message(FATAL_ERROR "DC24H_REQUIRE_INTEGRATION_TESTS requires BUILD_TESTING=ON")
endif()
if(DC24H_REQUIRE_APACHE_TESTS AND NOT BUILD_TESTING)
    message(FATAL_ERROR "DC24H_REQUIRE_APACHE_TESTS requires BUILD_TESTING=ON")
endif()
if(BUILD_TESTING)
    include(cmake/TestSupport.cmake)
    include(cmake/ReleaseTests.cmake)
    include(cmake/RuntimeTests.cmake)
    include(cmake/MessagingTests.cmake)
    include(cmake/CoreTests.cmake)
    include(cmake/DatabaseTests.cmake)
    include(cmake/ServiceIntegrationTests.cmake)
    include(cmake/ClientIntegrationTests.cmake)
    add_subdirectory(cmake/stage3)
    set_tests_properties(adc.parser adc.syntax adc.process adc.security PROPERTIES TIMEOUT 30)
    set_tests_properties(core.lifecycle core.process network.unit PROPERTIES TIMEOUT 30)
    set_tests_properties(network.process PROPERTIES TIMEOUT 45)
    if(DC24H_SANITIZER STREQUAL "address")
        set(dc24h_sanitizer_runtime
            "ASAN_OPTIONS=set:halt_on_error=1:abort_on_error=1:detect_leaks=1"
            "DC24H_SANITIZER=set:address")
    elseif(DC24H_SANITIZER STREQUAL "undefined")
        set(dc24h_sanitizer_runtime
            "UBSAN_OPTIONS=set:halt_on_error=1:abort_on_error=1:print_stacktrace=1"
            "DC24H_SANITIZER=set:undefined")
    elseif(DC24H_SANITIZER STREQUAL "thread")
        set(dc24h_sanitizer_runtime
            "TSAN_OPTIONS=set:halt_on_error=1:abort_on_error=1:suppressions=${CMAKE_SOURCE_DIR}/cmake/thread_sanitizer.supp"
            "DC24H_SANITIZER=set:thread")
    else()
        set(dc24h_sanitizer_runtime "")
    endif()
    get_property(dc24h_tests DIRECTORY PROPERTY TESTS)
    list(APPEND dc24h_sanitizer_runtime "DC24H_API_TEST_CLIENT=set:$<TARGET_FILE:api_test_client>")
    set_tests_properties(${dc24h_tests} PROPERTIES ENVIRONMENT_MODIFICATION "${dc24h_sanitizer_runtime}")
endif()
