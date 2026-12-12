"""Verify and publish the optional prebuilt WebAdmin tree on Linux."""

import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


MANIFEST = ".dc24h-build.json"
ENTRY_FILES = {"index.html", "preview.html", "remote.html", "favicon.svg"}
ASSET_PATH = re.compile(r"assets/[\w.-]+\.(?:css|js)", re.ASCII)


def verify_tree(directory):
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError("the WebAdmin tree must be a real directory")
    manifest = directory / MANIFEST
    if not stat.S_ISREG(manifest.lstat().st_mode):
        raise ValueError("the WebAdmin manifest must be a regular file")
    release = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(release, dict) or release.get("schema") != 1 or release.get("clean") is not True:
        raise ValueError("build the release from a clean Git WebAdmin checkout")
    files = release.get("files")
    if not isinstance(files, dict) or not ENTRY_FILES.issubset(files):
        raise ValueError("the manifest is missing WebAdmin entry files")
    if not all(any(name.endswith(ext) for name in files) for ext in (".css", ".js")):
        raise ValueError("the manifest is missing bundled CSS or JavaScript")
    assets = directory / "assets"
    if not stat.S_ISDIR(assets.lstat().st_mode):
        raise ValueError("assets must be a real directory")
    entries = {item.name for item in directory.iterdir()} - {MANIFEST, "assets"}
    entries.update("assets/" + item.name for item in assets.iterdir())
    if entries != files.keys():
        raise ValueError("the manifest does not match the files in the WebAdmin tree")
    for name, digest in files.items():
        path = directory / name
        if name not in ENTRY_FILES and not ASSET_PATH.fullmatch(name):
            raise ValueError("unexpected path in WebAdmin manifest")
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("a WebAdmin asset is not a regular file")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("a WebAdmin asset checksum does not match")
    return release


def verify_release(source, version):
    dist = source / "webadmin/dist"
    release = verify_tree(dist)
    head = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=source, text=True).strip()
    changes = subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=normal", "--", "webadmin"], cwd=source
    )
    if changes or release.get("version") != version or release.get("commit") != head:
        raise ValueError("the build must match the clean WebAdmin sources and version in this checkout")
    return dist, release


def publish(dist, release, destination):
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Serialize publication even when multiple installers share a prefix.
        fcntl.flock(fd, fcntl.LOCK_EX)
        return publish_locked(dist, release, destination)
    finally:
        os.close(fd)


def publish_locked(dist, release, destination):
    previous = os.path.lexists(destination)
    if previous:
        if not stat.S_ISDIR(destination.lstat().st_mode):
            raise ValueError("the WebAdmin install destination must be a real directory")
        try:
            if verify_tree(destination) == release:
                return
        except (OSError, ValueError):
            # Preserve a legacy or locally changed tree privately during upgrade.
            pass

    work = Path(tempfile.mkdtemp(prefix=".webadmin-", dir=destination.parent))
    staged = work / "webadmin"
    exchanged = False
    try:
        (staged / "assets").mkdir(parents=True)
        staged.chmod(0o755)
        (staged / "assets").chmod(0o755)
        for name in [MANIFEST, *release["files"]]:
            path = staged / name
            shutil.copyfile(dist / name, path)
            path.chmod(0o644)
        if verify_tree(staged) != release:
            raise ValueError("the WebAdmin build changed while staging")
        if previous:
            # Atomically exchange the existing and staged directories. Apache
            # keeps the same DocumentRoot without serving a mixed tree.
            rename = ctypes.CDLL(None, use_errno=True).renameat2
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            at_cwd, exchange = -100, 2
            if rename(at_cwd, os.fsencode(staged), at_cwd, os.fsencode(destination), exchange):
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error))
            exchanged = True
            print(f"Previous WebAdmin preserved under {staged}", flush=True)
        else:
            staged.rename(destination)
    finally:
        if not exchanged:
            shutil.rmtree(work)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("version")
    parser.add_argument("--install", type=Path)
    args = parser.parse_args()
    try:
        dist, release = verify_release(args.source, args.version)
        if args.install is not None:
            publish(dist, release, args.install)
    except (OSError, ValueError, UnicodeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"WebAdmin: {error}. Run npm ci and npm run build in the matching Git checkout.\n")


if __name__ == "__main__":
    main()
