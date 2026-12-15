if(TARGET dc24h-webadmin-install)
    return()
endif()

get_filename_component(webadmin_operations "${CMAKE_CURRENT_LIST_DIR}/../src/operations" ABSOLUTE)
set(webadmin_install_sources
    "${webadmin_operations}/webadmin_install/verify.cpp"
    "${webadmin_operations}/webadmin_install/publish.cpp"
    "${webadmin_operations}/command.cpp"
)
set(webadmin_install_main "${webadmin_operations}/webadmin_install/main.cpp")
set(webadmin_install_libraries nlohmann_json::nlohmann_json OpenSSL::Crypto)
add_library(dc24h_webadmin_install STATIC ${webadmin_install_sources})
target_include_directories(dc24h_webadmin_install PUBLIC "${webadmin_operations}/webadmin_install")
target_link_libraries(dc24h_webadmin_install PUBLIC ${webadmin_install_libraries})
add_executable(dc24h-webadmin-install "${webadmin_install_main}")
target_link_libraries(dc24h-webadmin-install PRIVATE dc24h_webadmin_install)

foreach(target dc24h-webadmin-install dc24h_webadmin_install)
    target_compile_features(${target} PUBLIC cxx_std_20)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
endforeach()
