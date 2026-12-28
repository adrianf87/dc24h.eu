# Linux services, diagnostics, deployment tools and the epoll reactor.
find_package(CURL 7.68 REQUIRED)
add_library(dc24h_service_supervisor STATIC src/service/supervisor.cpp)
target_include_directories(dc24h_service_supervisor PUBLIC src/service PRIVATE include)
target_compile_features(dc24h_service_supervisor PUBLIC cxx_std_20)
target_compile_options(dc24h_service_supervisor PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(dc24h_service_supervisor PRIVATE Threads::Threads)
set_target_properties(dc24h_service_supervisor PROPERTIES CXX_EXTENSIONS OFF)
add_executable(dc24h-service src/service/main.cpp)
target_include_directories(dc24h-service PRIVATE include)
target_compile_options(dc24h-service PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(dc24h-service PRIVATE dc24h_service_supervisor)
set_target_properties(dc24h-service PROPERTIES CXX_EXTENSIONS OFF)
add_subdirectory(src/upgrade)

add_library(dc24h_stage2_preflight STATIC
    src/operations/public_stage2_preflight.cpp
    src/operations/command.cpp
    src/operations/public_stage2_preflight/host_inventory.cpp
)
target_link_libraries(dc24h_stage2_preflight PUBLIC nlohmann_json::nlohmann_json)
add_executable(dc24h-public-stage2-preflight src/operations/public_stage2_main.cpp)
target_link_libraries(dc24h-public-stage2-preflight PRIVATE dc24h_stage2_preflight)
add_library(dc24h_remote_pilot STATIC src/operations/remote_pilot_check.cpp)
target_link_libraries(dc24h_remote_pilot PRIVATE CURL::libcurl)
add_executable(dc24h-remote-pilot-check src/operations/remote_pilot_main.cpp)
target_link_libraries(dc24h-remote-pilot-check PRIVATE dc24h_remote_pilot)
foreach(target dc24h_stage2_preflight dc24h-public-stage2-preflight dc24h_remote_pilot dc24h-remote-pilot-check)
    target_include_directories(${target} PRIVATE src/operations)
    target_compile_features(${target} PRIVATE cxx_std_20)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
endforeach()

add_library(dc24h_i18n src/i18n/messages.cpp)
target_compile_features(dc24h_i18n PUBLIC cxx_std_20)
set_target_properties(dc24h_i18n PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_i18n PUBLIC include PRIVATE languages)

add_library(dc24h_logging
    src/logging/logger.cpp
    src/logging/logger/events.cpp
    src/logging/logger/format.cpp
    src/logging/logger/json.cpp
    src/logging/logger/queue.cpp
    src/logging/logger/text.cpp
    src/logging/logger/writer.cpp
    src/logging/log_writer.cpp
    src/logging/stderr_sink.cpp
)
target_compile_features(dc24h_logging PUBLIC cxx_std_20)
set_target_properties(dc24h_logging PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_logging PUBLIC include)
target_link_libraries(dc24h_logging PUBLIC Threads::Threads dc24h_i18n)

target_link_libraries(dc24h_logging PRIVATE dc24h_text UTF8Proc::UTF8Proc)
add_subdirectory(src/operations/installer)
target_link_libraries(dc24h-service PRIVATE dc24h_install_support)
add_dependencies(dc24h-service dc24h-install-support)

find_path(MAXMINDDB_INCLUDE_DIR NAMES maxminddb.h REQUIRED)
find_library(MAXMINDDB_LIBRARY NAMES maxminddb REQUIRED)
add_library(MaxMindDB::MaxMindDB UNKNOWN IMPORTED)
set_target_properties(MaxMindDB::MaxMindDB PROPERTIES
    IMPORTED_LOCATION "${MAXMINDDB_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${MAXMINDDB_INCLUDE_DIR}")
add_subdirectory(src/operations/stage4)
add_subdirectory(src/operations/tls_renewal)
add_dependencies(dc24h-service dc24h-stage4-webadmin-bridge)

add_library(dc24h_network src/network/tcp_server.cpp
    src/network/tcp_server/admission.cpp
    src/network/tcp_server/connection.cpp
    src/network/tcp_server/control.cpp
    src/network/tcp_server/deadlines.cpp
    src/network/tcp_server/diagnostics.cpp
    src/network/tcp_server/events.cpp
    src/network/tcp_server/input.cpp
    src/network/tcp_server/listener.cpp
    src/network/tcp_server/live_settings.cpp
    src/network/tcp_server/output.cpp
    src/network/tcp_server/reactor.cpp
    src/network/tcp_server/shutdown.cpp
    src/network/tcp_server/socket.cpp
    src/network/tcp_server/statistics.cpp
    src/network/tcp_server/tls.cpp
    src/network/maxmind_location.cpp
)
target_compile_features(dc24h_network PUBLIC cxx_std_20)
set_target_properties(dc24h_network PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(dc24h_network PUBLIC include)
target_link_libraries(dc24h_network PUBLIC dc24h_logging dc24h_adc dc24h_adcs dc24h_security
    PRIVATE MaxMindDB::MaxMindDB dc24h_text)
