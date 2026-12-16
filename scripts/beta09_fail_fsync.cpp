// Test-only fsync interposer for the disposable Stage IV storage fixture.
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <dlfcn.h>
#include <unistd.h>

extern "C" int fsync(int fd) {
    static const auto actual = reinterpret_cast<int (*)(int)>(::dlsym(RTLD_NEXT, "fsync"));
    if (!actual) {
        errno = ENOSYS;
        return -1;
    }

    const char* target = std::getenv("DC24H_BETA09_FSYNC_TARGET");
    const char* prefix = std::getenv("DC24H_BETA09_FSYNC_TARGET_PREFIX");
    if ((target && *target) || (prefix && *prefix)) {
        char descriptor[64], path[4096];
        std::snprintf(descriptor, sizeof(descriptor), "/proc/self/fd/%d", fd);
        const auto count = ::readlink(descriptor, path, sizeof(path) - 1);
        if (count > 0) {
            path[count] = '\0';
            if ((target && *target && std::strcmp(path, target) == 0) ||
                (prefix && *prefix && std::strncmp(path, prefix, std::strlen(prefix)) == 0)) {
                errno = EIO;
                return -1;
            }
        }
    }
    return actual(fd);
}
