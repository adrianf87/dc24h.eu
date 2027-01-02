# The same limits implementation and CTest programs run on every toolchain.
set(dc24h_root "${CMAKE_CURRENT_LIST_DIR}/..")
add_library(dc24h_limits STATIC
    "${dc24h_root}/src/security/limits.cpp"
    "${dc24h_root}/src/security/traffic_limits.cpp")
target_include_directories(dc24h_limits PUBLIC "${dc24h_root}/include")
target_compile_features(dc24h_limits PUBLIC cxx_std_20)
set_target_properties(dc24h_limits PROPERTIES CXX_EXTENSIONS OFF)

function(dc24h_portable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    endif()
endfunction()
dc24h_portable_warnings(dc24h_limits)

function(dc24h_portable_tests)
    foreach(target security_tests negotiation_tests)
        add_executable(${target} "${dc24h_root}/tests/${target}.cpp")
        target_link_libraries(${target} PRIVATE dc24h_limits)
        set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
        dc24h_portable_warnings(${target})
    endforeach()
    add_test(NAME security.unit COMMAND security_tests)
    add_test(NAME security.negotiation COMMAND negotiation_tests)
    set_tests_properties(security.unit security.negotiation PROPERTIES TIMEOUT 45)
endfunction()
