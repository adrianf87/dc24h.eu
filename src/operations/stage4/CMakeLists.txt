find_package(LibArchive REQUIRED)
find_package(ZLIB REQUIRED)
if(NOT TARGET MaxMindDB::MaxMindDB)
    find_path(MAXMINDDB_INCLUDE_DIR NAMES maxminddb.h REQUIRED)
    find_library(MAXMINDDB_LIBRARY NAMES maxminddb REQUIRED)
    add_library(MaxMindDB::MaxMindDB UNKNOWN IMPORTED)
    set_target_properties(MaxMindDB::MaxMindDB PROPERTIES
        IMPORTED_LOCATION "${MAXMINDDB_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${MAXMINDDB_INCLUDE_DIR}")
endif()

if(NOT TARGET dc24h_private_files)
    add_library(dc24h_private_files STATIC ../private_files.cpp)
    target_include_directories(dc24h_private_files PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/../../../include")
    target_link_libraries(dc24h_private_files PRIVATE OpenSSL::Crypto)
    target_compile_features(dc24h_private_files PUBLIC cxx_std_20)
    target_compile_options(dc24h_private_files PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(dc24h_private_files PROPERTIES CXX_EXTENSIONS OFF)
endif()

add_library(dc24h_maxmind_files STATIC maxmind_files_posix.cpp)
target_link_libraries(dc24h_maxmind_files PRIVATE dc24h_private_files)

add_library(dc24h_stage4_bridge STATIC webadmin_bridge.cpp bridge_http.cpp maxminddb.cpp maxmind_archive.cpp)
target_include_directories(dc24h_stage4_bridge PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(dc24h_stage4_bridge PUBLIC nlohmann_json::nlohmann_json dc24h_private_files
    PRIVATE dc24h_maxmind_files CURL::libcurl LibArchive::LibArchive ZLIB::ZLIB MaxMindDB::MaxMindDB OpenSSL::Crypto Threads::Threads)
add_executable(dc24h-stage4-webadmin-bridge bridge_main.cpp)
target_link_libraries(dc24h-stage4-webadmin-bridge PRIVATE dc24h_stage4_bridge)

add_library(dc24h_stage4_preflight STATIC preflight.cpp)
target_include_directories(dc24h_stage4_preflight PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/..")
target_link_libraries(dc24h_stage4_preflight PUBLIC nlohmann_json::nlohmann_json)
add_executable(dc24h-stage4-vps-preflight ../../../scripts/stage4_vps_preflight.cpp ../command.cpp)
target_link_libraries(dc24h-stage4-vps-preflight PRIVATE dc24h_stage4_preflight)

foreach(target dc24h_maxmind_files dc24h_stage4_bridge dc24h-stage4-webadmin-bridge dc24h_stage4_preflight dc24h-stage4-vps-preflight)
    target_compile_features(${target} PUBLIC cxx_std_20)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
endforeach()
