# Native amd64 toolchain installed by scripts/install-bullseye-toolchain.sh.
get_filename_component(_bullseye_prefix "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
set(CMAKE_CXX_COMPILER /usr/bin/clang++-19)
set(CMAKE_CXX_FLAGS_INIT "-stdlib=libc++ -fexperimental-library -pthread")
list(PREPEND CMAKE_PREFIX_PATH "${_bullseye_prefix}")
set(OPENSSL_ROOT_DIR "${_bullseye_prefix}")
set(CMAKE_INSTALL_RPATH "${_bullseye_prefix}/lib")
# The native installer copies built executables directly from the build tree.
# Use the final path at link time so CMake does not pad it with empty entries.
set(CMAKE_BUILD_WITH_INSTALL_RPATH TRUE)
