#!/usr/bin/env python3
"""Build the disposable CI LD_PRELOAD fsync fault-injector shared library."""
import argparse
import os
import subprocess
import sys


FSYNC_SHIM_SOURCE = r"""
/* Test-only LD_PRELOAD fault injector, compiled on disposable Ubuntu CI.
 * It affects an exact target or the separately selected partial-file prefix;
 * no production dependency. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int fsync(int fd) {
    static int (*actual)(int) = NULL;
    if (!actual) actual = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    if (!actual) { errno = ENOSYS; return -1; }
    const char *target = getenv("DC24H_BETA09_FSYNC_TARGET");
    const char *prefix = getenv("DC24H_BETA09_FSYNC_TARGET_PREFIX");
    if ((target && *target) || (prefix && *prefix)) {
        char proc[64], path[4096];
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        ssize_t count = readlink(proc, path, sizeof(path) - 1);
        if (count > 0) {
            path[count] = '\0';
            if ((target && *target && strcmp(path, target) == 0) ||
                (prefix && *prefix && strncmp(path, prefix, strlen(prefix)) == 0)) {
                errno = EIO;
                return -1;
            }
        }
    }
    return actual(fd);
}
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compile the disposable beta09 LD_PRELOAD fsync fault shim."
    )
    parser.add_argument("output", help="Destination path for the compiled .so shim")
    args = parser.parse_args(argv)
    compiler = os.environ.get("CC", "cc")
    result = subprocess.run(
        [
            compiler,
            "-shared",
            "-fPIC",
            "-O2",
            "-Wall",
            "-Wextra",
            "-x",
            "c",
            "-",
            "-ldl",
            "-o",
            args.output,
        ],
        input=FSYNC_SHIM_SOURCE,
        text=True,
        check=False,
    )
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
