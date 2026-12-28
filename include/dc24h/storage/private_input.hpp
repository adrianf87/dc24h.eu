#pragma once

#include "dc24h/storage/file.hpp"

#include <fcntl.h>
#include <sys/mman.h>

namespace dc24h::storage {

inline FileDescriptor private_input(std::string_view contents) {
    FileDescriptor file(::memfd_create("dc24h-input", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (!file || ::fchmod(file.get(), 0600) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot create private command input");
    }
    write_new_file(file, contents);
    constexpr int seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (::fcntl(file.get(), F_ADD_SEALS, seals) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot seal private command input");
    }
    return file;
}

} // namespace dc24h::storage
