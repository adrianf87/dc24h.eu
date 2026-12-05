"""Private hub storage and updates for a complete GeoLite2 database set."""

import base64
from contextlib import contextmanager
from email.utils import parsedate_to_datetime
import gzip
from http.client import HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import struct
import tarfile
import tempfile
import threading
import time
from urllib.parse import urljoin, urlsplit
import zlib


MAXMIND_UPLOAD_BYTES = 128 * 1024 * 1024
MAXMIND_UPLOAD_SECONDS = 180
MAXMIND_EDITIONS = (("ASN", 48 << 20), ("City", 128 << 20), ("Country", 24 << 20))
MAXMIND_LENGTHS = struct.Struct("!III")
MAXMIND_GENERATION = re.compile(r"set-[0-9a-f]{32}")
MAX_BUILD_EPOCH = 253402300799
COPY_BYTES = 64 * 1024
UPDATE_INTERVAL = 6 * 60 * 60
DOWNLOAD_HOST = "download.maxmind.com"
DOWNLOAD_STORAGE_HOST = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com"
UPDATE_RESULTS = {
    "updated", "up_to_date", "credentials_refused", "download_limited",
    "download_failed", "invalid_database", "storage_unavailable",
}
ARCHIVE_ERRORS = (ValueError, EOFError, gzip.BadGzipFile, tarfile.TarError, zlib.error, RecursionError)


class MaxMindError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


class UpdateCancelled(Exception):
    pass


class BoundedArchive:
    def __init__(self, source, remaining, reject_overflow=False):
        self.source = source
        self.remaining = remaining
        self.reject_overflow = reject_overflow

    def read(self, size):
        # A gzip reader must see EOF at the frame boundary, while a tar reader
        # must reject even one byte beyond the decompressed limit.
        limit = self.remaining + int(self.reject_overflow)
        data = self.source.read(limit if size < 0 else min(size, limit))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("Uncompressed archive is too large")
        return data


def extract_maxmind_database(source, length, edition, limit, destination):
    filename = edition + ".mmdb"
    compressed = BoundedArchive(source, length)
    with gzip.GzipFile(fileobj=compressed) as gzip_file:
        contents = BoundedArchive(gzip_file, limit, reject_overflow=True)
        with tarfile.open(fileobj=contents, mode="r|") as archive:
            found = False
            for index, member in enumerate(archive):
                name = member.name.removeprefix("./")
                if index >= 32:
                    raise ValueError("Too many archive members")
                if name in ("", ".") and member.isdir():
                    continue
                if (len(name) > 200 or
                        not all(re.fullmatch(r"[a-zA-Z0-9_.-]+", part) and part not in (".", "..")
                                for part in name.split("/")) or
                        not (member.isdir() or member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)) or
                        member.sparse is not None or not 0 <= member.size <= limit):
                    raise ValueError("Unexpected archive member")
                if not name.lower().endswith(".mmdb"):
                    continue
                if found or name.rsplit("/", 1)[-1] != filename or not member.isfile() or not member.size:
                    raise ValueError("Unexpected MMDB file")
                with archive.extractfile(member) as data, open(destination, "xb", opener=private_file) as installed:
                    shutil.copyfileobj(data, installed, COPY_BYTES)
                    installed.flush()
                    os.fsync(installed.fileno())
                found = True
        # Consume the gzip trailer, including CRC validation.
        while contents.read(COPY_BYTES):
            pass
        if not found or compressed.remaining:
            raise ValueError("Incomplete MaxMind archive")


def private_file(path, flags):
    return os.open(path, flags, 0o600)


def maxmind_database_details(path, edition, limit):
    import maxminddb

    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            info.st_mode & 0o077 or not 0 < info.st_size <= limit):
        raise ValueError("Invalid MMDB file")
    try:
        with maxminddb.open_database(str(path)) as database:
            metadata = database.metadata()
            if (metadata.database_type != edition or metadata.binary_format_major_version != 2 or
                    metadata.ip_version not in (4, 6) or not 0 < metadata.build_epoch <= MAX_BUILD_EPOCH):
                raise ValueError("Invalid MMDB metadata")
            database.get("0.0.0.0")
            if metadata.ip_version == 6:
                database.get("::")
            return {"edition": edition, "build_epoch": metadata.build_epoch, "size": info.st_size}
    except maxminddb.InvalidDatabaseError as error:
        raise ValueError("Unreadable MMDB file") from error


def private_directory(root):
    try:
        info = root.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise OSError("Unsafe MaxMind directory")
    return True


def current_maxmind_generation(root):
    if not private_directory(root):
        return None
    try:
        target = os.readlink(root / "current")
    except FileNotFoundError:
        return None
    if not MAXMIND_GENERATION.fullmatch(target):
        raise OSError("Unsafe MaxMind generation")
    return root / target


def sync_maxmind_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare_maxmind_databases(source, length, generation):
    # Spool to disk before extraction. A rejected archive can then receive a
    # structured HTTP error after the incoming request body has been read.
    with tempfile.TemporaryFile(dir=generation) as payload:
        remaining = length
        deadline = time.monotonic() + MAXMIND_UPLOAD_SECONDS
        while remaining:
            if time.monotonic() >= deadline:
                raise TimeoutError("MaxMind upload timed out")
            chunk = source.read1(min(COPY_BYTES, remaining))
            if not chunk:
                raise MaxMindError(400, "invalid_archives")
            payload.write(chunk)
            remaining -= len(chunk)
        payload.seek(0)
        archive_lengths = MAXMIND_LENGTHS.unpack(payload.read(MAXMIND_LENGTHS.size))
        if not all(archive_lengths) or sum(archive_lengths) + MAXMIND_LENGTHS.size != length:
            raise MaxMindError(400, "invalid_archives")
        for (kind, limit), size in zip(MAXMIND_EDITIONS, archive_lengths):
            edition = "GeoLite2-" + kind
            destination = generation / (edition + ".mmdb")
            try:
                extract_maxmind_database(payload, size, edition, limit, destination)
                maxmind_database_details(destination, edition, limit)
            except ARCHIVE_ERRORS as error:
                raise MaxMindError(400, "invalid_" + kind.lower() + "_archive") from error


def read_private_json(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or
                info.st_nlink != 1 or not 1 <= info.st_size <= 2048):
            raise OSError("Unsafe MaxMind settings file")
        return json.loads(file.read(2049))


def write_private_json(path, value):
    fd, temporary = tempfile.mkstemp(prefix=".maxmind-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as output:
            json.dump(value, output, separators=(",", ":"))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        sync_maxmind_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def valid_credentials(account_id, license_key):
    return (isinstance(account_id, str) and re.fullmatch(r"[1-9][0-9]{0,18}", account_id) and
            isinstance(license_key, str) and re.fullmatch(r"[A-Za-z0-9_]{1,128}", license_key))


@contextmanager
def maxmind_response(method, edition, credentials, deadline):
    # Follow the documented MaxMind redirect without sending Basic credentials
    # to the presigned storage endpoint.
    url = f"https://{DOWNLOAD_HOST}/geoip/databases/{edition}/download?suffix=tar.gz"
    try:
        for _ in range(4):
            target = urlsplit(url)
            host = target.hostname
            if (target.scheme != "https" or host not in (DOWNLOAD_HOST, DOWNLOAD_STORAGE_HOST) or
                    target.username is not None or target.port not in (443, None) or target.fragment or
                    not target.path.startswith("/")):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            headers = {"User-Agent": "dc24h.eu GeoLite2 updater"}
            if host == DOWNLOAD_HOST:
                headers["Authorization"] = "Basic " + credentials
            connection = HTTPSConnection(host, timeout=min(15, remaining))
            try:
                path = target.path + ("?" + target.query if target.query else "")
                connection.request(method, path, headers=headers)
                response = connection.getresponse()
                if response.status in (301, 302, 303, 307, 308):
                    location = response.getheader("Location")
                    if not location:
                        break
                    url = urljoin(url, location)
                    continue
                if response.status in (401, 403):
                    raise MaxMindError(503, "credentials_refused" if host == DOWNLOAD_HOST else "download_failed")
                if response.status == 429:
                    raise MaxMindError(503, "download_limited")
                if response.status != 200:
                    break
                yield response
                return
            finally:
                connection.close()
    except (OSError, HTTPException, ValueError) as error:
        raise MaxMindError(503, "download_failed") from error
    raise MaxMindError(503, "download_failed")


def download_stamp(response):
    value = response.getheader("Last-Modified")
    if not value:
        return None
    try:
        date = parsedate_to_datetime(value)
        epoch = int(date.timestamp()) if date.tzinfo is not None else 0
        if 0 < epoch <= MAX_BUILD_EPOCH:
            return epoch
    except (ValueError, OverflowError):
        pass
    return None


def prepare_maxmind_downloads(settings, current, generation, check):
    credentials = base64.b64encode((settings["account_id"] + ":" + settings["license_key"]).encode("ascii")).decode("ascii")
    deadline = time.monotonic() + MAXMIND_UPLOAD_SECONDS
    cached = read_private_json(current / "download-dates.json") if current else None
    if not isinstance(cached, dict):
        cached = {}
    dates = {}
    changed = False
    remaining = MAXMIND_UPLOAD_BYTES
    for kind, limit in MAXMIND_EDITIONS:
        check()
        edition = "GeoLite2-" + kind
        filename = edition + ".mmdb"
        previous = current / filename if current else None
        try:
            installed = maxmind_database_details(previous, edition, limit) if previous else None
        except (OSError, ValueError):
            installed = None
        with maxmind_response("HEAD", edition, credentials, deadline) as response:
            stamp = download_stamp(response)
        if installed and type(cached.get(edition)) is int and stamp is not None and stamp <= cached[edition]:
            os.link(previous, generation / filename)
            dates[edition] = cached[edition]
            continue
        check()
        destination = generation / filename
        with tempfile.TemporaryFile(dir=generation) as payload:
            with maxmind_response("GET", edition, credentials, deadline) as response:
                expected = response.length
                if expected is not None and not 0 < expected <= remaining:
                    raise MaxMindError(503, "download_failed")
                downloaded = 0
                while True:
                    check()
                    if time.monotonic() >= deadline:
                        raise MaxMindError(503, "download_failed")
                    chunk = response.read1(min(COPY_BYTES, remaining - downloaded + 1))
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > remaining:
                        raise MaxMindError(503, "download_failed")
                    payload.write(chunk)
                if not downloaded or (expected is not None and downloaded != expected):
                    raise MaxMindError(503, "download_failed")
                dates[edition] = download_stamp(response) or stamp
            remaining -= downloaded
            payload.seek(0)
            try:
                extract_maxmind_database(payload, downloaded, edition, limit, destination)
                database = maxmind_database_details(destination, edition, limit)
            except ARCHIVE_ERRORS as error:
                raise MaxMindError(503, "invalid_database") from error
        if installed and database["build_epoch"] < installed["build_epoch"]:
            destination.unlink()
            os.link(previous, destination)
        else:
            changed = True
    publish = changed or dates != cached
    if publish:
        write_private_json(generation / "download-dates.json", dates)
    return changed, publish


class MaxMindDatabases:
    def __init__(self, root):
        self.root = root
        self._catalog = threading.RLock()
        self._install = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._running = None

    def _create_root(self):
        try:
            self.root.mkdir(mode=0o700)
        except FileExistsError:
            private_directory(self.root)
        else:
            sync_maxmind_directory(self.root.parent)

    def _read_settings(self):
        if not private_directory(self.root):
            return None
        value = read_private_json(self.root / "automatic.json")
        if value is None:
            return None
        def date_is_valid(date):
            return type(date) is int and 0 < date <= MAX_BUILD_EPOCH

        if (not isinstance(value, dict) or set(value) != {
                "account_id", "license_key", "revision", "next_check_at", "last_checked_at", "result"
        } or not valid_credentials(value["account_id"], value["license_key"]) or
                not isinstance(value["revision"], str) or not re.fullmatch(r"[a-f0-9]{32}", value["revision"]) or
                not date_is_valid(value["next_check_at"]) or
                (value["last_checked_at"] is not None and not date_is_valid(value["last_checked_at"])) or
                (value["result"] is not None and
                 (not isinstance(value["result"], str) or value["result"] not in UPDATE_RESULTS))):
            raise ValueError("Invalid MaxMind update settings")
        return value

    def _write_settings(self, settings):
        write_private_json(self.root / "automatic.json", settings)

    def status(self):
        with self._catalog:
            current = current_maxmind_generation(self.root)
            databases = [
                maxmind_database_details(current / ("GeoLite2-" + kind + ".mmdb"), "GeoLite2-" + kind, limit)
                for kind, limit in MAXMIND_EDITIONS
            ] if current is not None else []
            state = "disabled"
            try:
                settings = self._read_settings()
            except (OSError, ValueError):
                settings, state = None, "unavailable"
            automatic = {"state": state, "last_checked_at": None, "next_check_at": None, "result": None}
            if settings:
                if self._running == settings["revision"]:
                    state = "running"
                else:
                    state = "queued" if settings["next_check_at"] <= time.time() else "enabled"
                automatic = {field: settings[field] for field in ("last_checked_at", "next_check_at", "result")}
                automatic["state"] = state
            return {"databases": databases, "automatic": automatic}

    def configure(self, fields):
        action = fields.get("action")
        with self._catalog:
            if (action == "save" and set(fields) == {"action", "account_id", "license_key"} and
                    valid_credentials(fields["account_id"], fields["license_key"])):
                self._create_root()
                self._write_settings({
                    "account_id": fields["account_id"], "license_key": fields["license_key"],
                    "revision": secrets.token_hex(16), "next_check_at": int(time.time()),
                    "last_checked_at": None, "result": None,
                })
            elif action == "disable" and set(fields) == {"action"}:
                if private_directory(self.root):
                    (self.root / "automatic.json").unlink(missing_ok=True)
                    sync_maxmind_directory(self.root)
            elif action == "check" and set(fields) == {"action"}:
                settings = self._read_settings()
                if settings is None:
                    raise MaxMindError(409, "maxminddb_not_configured")
                if self._running != settings["revision"]:
                    settings["next_check_at"] = int(time.time())
                    self._write_settings(settings)
            else:
                raise MaxMindError(400, "invalid_maxminddb_settings")
        self._wake.set()
        return self.status()

    def _install_set(self, prepare, check=None):
        self._create_root()
        current = current_maxmind_generation(self.root)
        # Recover staging directories left by an interrupted bridge.
        for entry in self.root.iterdir():
            if entry != current and MAXMIND_GENERATION.fullmatch(entry.name) and not entry.is_symlink():
                shutil.rmtree(entry)
        generation = self.root / ("set-" + secrets.token_hex(16))
        generation.mkdir(mode=0o700)
        published = False
        pending = self.root / ".current"
        try:
            changed, publish = prepare(current, generation)
            if not publish:
                return changed
            sync_maxmind_directory(generation)
            pending.unlink(missing_ok=True)
            pending.symlink_to(generation.name)
            with self._catalog:
                if check:
                    check()
                os.replace(pending, self.root / "current")
                published = True
                try:
                    sync_maxmind_directory(self.root)
                except OSError as error:
                    raise MaxMindError(503, "outcome_unknown") from error
                if current is not None:
                    shutil.rmtree(current, ignore_errors=True)
            return changed
        finally:
            pending.unlink(missing_ok=True)
            if not published:
                shutil.rmtree(generation, ignore_errors=True)

    def install_archives(self, source, length, authorize):
        def prepare(_current, generation):
            prepare_maxmind_databases(source, length, generation)
            authorize()
            return True, True

        if not self._install.acquire(blocking=False):
            raise MaxMindError(409, "maxminddb_busy")
        try:
            self._install_set(prepare)
            return self.status()
        finally:
            self._install.release()
            self._wake.set()

    def check_for_updates(self):
        if not self._install.acquire(blocking=False):
            return
        try:
            with self._catalog:
                settings = self._read_settings()
                if settings is None or settings["next_check_at"] > time.time():
                    return
                self._running = settings["revision"]

            def check():
                with self._catalog:
                    latest = self._read_settings()
                    if self._stop.is_set() or not latest or latest["revision"] != settings["revision"]:
                        raise UpdateCancelled()

            try:
                changed = self._install_set(lambda current, generation:
                    prepare_maxmind_downloads(settings, current, generation, check), check)
                result = "updated" if changed else "up_to_date"
            except UpdateCancelled:
                return
            except MaxMindError as error:
                result = error.code if error.code in UPDATE_RESULTS else "storage_unavailable"
            except (OSError, ValueError, ImportError):
                result = "storage_unavailable"
            with self._catalog:
                check()
                finished = int(time.time())
                self._write_settings({**settings, "next_check_at": finished + UPDATE_INTERVAL,
                                      "last_checked_at": finished, "result": result})
        except UpdateCancelled:
            pass
        finally:
            with self._catalog:
                self._running = None
            self._install.release()

    def run(self):
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self.check_for_updates()
            except (OSError, ValueError):
                # Retry locally when settings storage becomes available again.
                self._wake.wait(300)
            else:
                self._wake.wait(30)

    def stop(self):
        self._stop.set()
        self._wake.set()
