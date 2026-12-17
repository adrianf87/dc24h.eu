cmake_minimum_required(VERSION 3.22)

# Build the installer before configuring the full server.
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    project(dc24h_install_support LANGUAGES CXX)
    find_package(Threads REQUIRED)
    find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
    find_package(CURL 7.68 REQUIRED)
    find_package(nlohmann_json 3.10 REQUIRED)
    find_path(UTF8PROC_INCLUDE_DIR NAMES utf8proc.h REQUIRED)
    find_library(UTF8PROC_LIBRARY NAMES utf8proc REQUIRED)
    add_library(UTF8Proc::UTF8Proc UNKNOWN IMPORTED)
    set_target_properties(UTF8Proc::UTF8Proc PROPERTIES
        IMPORTED_LOCATION "${UTF8PROC_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${UTF8PROC_INCLUDE_DIR}")
    add_library(dc24h_text STATIC ../../text/public_text.cpp ../../text/nfc.cpp)
    target_include_directories(dc24h_text PUBLIC ../../../include)
    target_compile_features(dc24h_text PUBLIC cxx_std_20)
    target_link_libraries(dc24h_text PRIVATE UTF8Proc::UTF8Proc)
    add_subdirectory(../../upgrade "${CMAKE_BINARY_DIR}/upgrade")
endif()

add_library(dc24h_install_support STATIC
    home.cpp
    hub_config.cpp
    service.cpp
    certificates.cpp
    certificate_control.cpp
    stage4.cpp
    web_setup.cpp
    web_form.cpp
    release.cpp
    web_database.cpp
    recovery.cpp
    ../command.cpp
)
target_include_directories(dc24h_install_support PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" PRIVATE ../../../include)
target_link_libraries(dc24h_install_support PUBLIC nlohmann_json::nlohmann_json dc24h_upgrade_support
    PRIVATE dc24h_text CURL::libcurl OpenSSL::Crypto UTF8Proc::UTF8Proc)
add_executable(dc24h-install-support main.cpp)
target_link_libraries(dc24h-install-support PRIVATE dc24h_install_support dc24h_text)
set_target_properties(dc24h-install-support PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

add_library(dc24h_installer STATIC
    install_host.cpp
    install_settings.cpp
    deployment.cpp
    terminal_install.cpp
    install_upgrade.cpp
    web_install.cpp
    web_portal.cpp
)
target_include_directories(dc24h_installer PUBLIC ../../../include)
target_link_libraries(dc24h_installer PUBLIC dc24h_install_support
    PRIVATE dc24h_text OpenSSL::Crypto UTF8Proc::UTF8Proc Threads::Threads)
add_executable(dc24h-install installer_main.cpp)
target_link_libraries(dc24h-install PRIVATE dc24h_installer)
set_target_properties(dc24h-install PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
add_dependencies(dc24h-install dc24h-install-support)

foreach(target dc24h_install_support dc24h-install-support dc24h_installer dc24h-install)
    target_compile_features(${target} PUBLIC cxx_std_20)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
endforeach()

add_executable(dc24h-stage4-init stage4_init.cpp)
target_compile_options(dc24h-stage4-init PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_compile_features(dc24h-stage4-init PRIVATE cxx_std_20)
set_target_properties(dc24h-stage4-init PROPERTIES CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
add_dependencies(dc24h-install-support dc24h-stage4-init)
