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
import time


MANIFEST = ".dc24h-build.json"
RETAINED = ".dc24h-retained-assets.json"
ENTRY_FILES = {"index.html", "preview.html", "remote.html", "favicon.svg"}
ASSET_PATH = re.compile(r"assets/[\w.-]+\.(?:css|js)", re.ASCII)
WORK_DIRECTORY = re.compile(r"\.webadmin-(publish-)?[a-z0-9_]{8}")
BACKUP_LIMIT = 2
PUBLICATION_ORDER = "publication-order"


def verify_tree(directory, *, installed=False):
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
    retained = {}
    if installed and RETAINED in entries:
        inventory = directory / RETAINED
        if not stat.S_ISREG(inventory.lstat().st_mode):
            raise ValueError("the retained asset inventory must be a regular file")
        retained = json.loads(inventory.read_text(encoding="utf-8"))
        if not isinstance(retained, dict) or any(
            not ASSET_PATH.fullmatch(name) or name in files for name in retained
        ):
            raise ValueError("invalid retained WebAdmin assets")
        entries.remove(RETAINED)
    files = {**files, **retained}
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


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_directory(path):
    if not path.is_dir():
        ensure_directory(path.parent)
        path.mkdir(mode=0o755, exist_ok=True)
        sync_directory(path.parent)


def installed_release(path):
    try:
        return verify_tree(path, installed=True)
    except (OSError, ValueError):
        return None


def backup_order(work, info):
    # Older snapshots have no sequence marker. Keep compatibility with
    # their timestamp-based order, but never let directory mtime ties or
    # subsequent renames reorder newly published snapshots.
    marker = work / PUBLICATION_ORDER
    if not os.path.lexists(marker):
        return info.st_mtime_ns
    if not stat.S_ISREG(marker.lstat().st_mode):
        raise ValueError("the WebAdmin publication order must be a regular file")
    value = marker.read_text(encoding="ascii")
    if not re.fullmatch(r"[0-9]{1,30}\n", value):
        raise ValueError("invalid WebAdmin publication order")
    return int(value)


def inspect_backups(parent):
    abandoned, backups = [], []
    for work in parent.iterdir():
        kind = WORK_DIRECTORY.fullmatch(work.name)
        if kind is None:
            continue
        info = work.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            continue
        snapshot = work / "webadmin"
        marker = work / "candidate-inode"
        if kind[1]:
            # A synchronized marker records the staged inode before publication.
            # An exchange leaves the previous inode here, even if the process died.
            if not marker.is_file() or not snapshot.exists() or marker.read_text() == str(snapshot.lstat().st_ino):
                abandoned.append(work)
                continue
        elif not snapshot.is_dir() or snapshot.is_symlink() or set(work.iterdir()) != {snapshot}:
            continue
        backups.append((backup_order(work, info), work, installed_release(snapshot)))
    backups.sort(reverse=True)
    return abandoned, [(work, release) for _, work, release in backups]


def retained_assets(destination, prior, backups, release):
    sources = [(destination, prior)] + [(work / "webadmin", version) for work, version in backups]
    keep = {}
    generations = []
    current = release["files"]
    for path, version in sources:
        if version is None or version["files"] == current or version["files"] in generations:
            continue
        for name, digest in version["files"].items():
            if not ASSET_PATH.fullmatch(name):
                continue
            existing_digest = current.get(name, keep.get(name, (digest, None))[0])
            if existing_digest != digest:
                raise ValueError(f"WebAdmin asset name was reused for different content: {name}")
            if name not in current:
                keep.setdefault(name, (digest, path / name))
        generations.append(version["files"])
        if len(generations) == BACKUP_LIMIT:
            break
    return keep


def prune_backups(parent):
    abandoned, backups = inspect_backups(parent)
    verified = [work for work, release in backups if release is not None]
    unverified = [work for work, release in backups if release is None]
    # Keep two verified trees for rollback, plus the latest legacy/local tree.
    for work in abandoned + verified[BACKUP_LIMIT:] + unverified[1:]:
        shutil.rmtree(work)
    sync_directory(parent)


def publish(dist, release, destination):
    ensure_directory(destination.parent)
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Serialize publication even when multiple installers share a prefix.
        fcntl.flock(fd, fcntl.LOCK_EX)
        return publish_locked(dist, release, destination)
    finally:
        os.close(fd)


def publish_locked(dist, release, destination):
    previous = os.path.lexists(destination)
    if previous and not stat.S_ISDIR(destination.lstat().st_mode):
        raise ValueError("the WebAdmin install destination must be a real directory")
    prior = installed_release(destination) if previous else None
    _, backups = inspect_backups(destination.parent)
    if prior == release:
        # A retry may follow an error synchronizing the exchange.
        for work, _ in backups:
            sync_directory(work)
        sync_directory(destination.parent)
        prune_backups(destination.parent)
        return

    keep = retained_assets(destination, prior, backups, release)
    # Under the existing parent-directory flock, reserve a monotonic order
    # before the atomic exchange. It remains valid even after a crash or a
    # backwards wall-clock adjustment. Legacy backups participate in the
    # same ordering through their directory timestamps.
    latest = max((backup_order(work, work.lstat()) for work, _ in backups), default=0)
    order = max(time.time_ns(), latest + 1)
    work = Path(tempfile.mkdtemp(prefix=".webadmin-publish-", dir=destination.parent))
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
        for name, (_, source) in keep.items():
            path = staged / name
            shutil.copyfile(source, path)
            path.chmod(0o644)
        if keep:
            (staged / RETAINED).write_text(json.dumps({name: digest for name, (digest, _) in keep.items()}))
            (staged / RETAINED).chmod(0o644)
        if verify_tree(staged, installed=True) != release:
            raise ValueError("the WebAdmin build changed while staging")

        marker = work / "candidate-inode"
        marker.write_text(str(staged.stat().st_ino))
        order_marker = work / PUBLICATION_ORDER
        order_marker.write_text(str(order) + "\n", encoding="ascii")
        order_marker.chmod(0o600)
        files = [marker, order_marker, *(path for path in staged.iterdir() if path.is_file()), *(staged / "assets").iterdir()]
        for path in files:
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        sync_directory(staged / "assets")
        sync_directory(staged)
        sync_directory(work)
        sync_directory(destination.parent)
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
        else:
            staged.rename(destination)
        # Both parents changed in the rename. Keep the old tree until both
        # directory entries are durable, and only then enforce retention.
        sync_directory(work)
        sync_directory(destination.parent)
        if exchanged:
            print(f"Previous WebAdmin preserved under {staged}", flush=True)
    finally:
        if not exchanged:
            shutil.rmtree(work)
    prune_backups(destination.parent)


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
