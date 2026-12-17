add_library(dc24h_upgrade_support STATIC
    upgrade.cpp
    client.cpp
    upgrade/inventory.cpp
    upgrade/files.cpp
    upgrade/grants.cpp
    upgrade/journal.cpp
    upgrade/paths.cpp
    upgrade/rebuild.cpp
    upgrade/schema.cpp
)
target_include_directories(dc24h_upgrade_support PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" PRIVATE ../../include)
target_compile_features(dc24h_upgrade_support PUBLIC cxx_std_20)
target_compile_options(dc24h_upgrade_support PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(dc24h_upgrade_support PUBLIC nlohmann_json::nlohmann_json PRIVATE OpenSSL::Crypto)
set_target_properties(dc24h_upgrade_support PROPERTIES CXX_EXTENSIONS OFF)
add_executable(dc24h-upgrade-core main.cpp)
target_include_directories(dc24h-upgrade-core PRIVATE ../../include)
target_compile_options(dc24h-upgrade-core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(dc24h-upgrade-core PRIVATE dc24h_upgrade_support)
set_target_properties(dc24h-upgrade-core PROPERTIES CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
