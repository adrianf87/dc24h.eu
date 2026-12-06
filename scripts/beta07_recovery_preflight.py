#!/usr/bin/env python3
"""Read-only, fail-closed preflight of an offline six-component recovery pair.

This command NEVER initializes MariaDB, imports SQL, restores files, or stops
writers. Operators must independently prove stopped application writers and
schema-v11 authenticity; hash matching alone cannot prove either property.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

import stage1_recovery_bundle as pair
import stage4_private_recovery_drill as private


MIGRATION_CREATE = re.compile(rb"^CREATE TABLE(?: IF NOT EXISTS)?\s+`?dc24h_schema_migrations`?\s*\($", re.I)
MIGRATION_INSERT = re.compile(rb"^INSERT INTO\s+`?dc24h_schema_migrations`?\s+VALUES\s+", re.I)
# A *necessary* check of a standard mariadb-dump export, never a SQL parser,
# schema migration, statement sanitizer or substitute for C++ inspection after
# an import on a disposable fresh MariaDB instance.
MIGRATION_ROW = re.compile(
    rb"\(\s*([1-9][0-9]*)\s*,\s*'([a-z0-9_]+)'\s*,\s*'([0-9a-f]{64})'\s*,\s*"
    rb"'([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?)'\s*,\s*'applied'\s*\)"
)


SUPPORTED_SCHEMA_VERSIONS = (11, 12, 13)


def expected_migration_identities(version_limit=11):
    """Rebuild the supported embedded migration identities from trusted SQL.

    This is an offline *source-consistency* check, not verification that a
    restored MariaDB instance contains the required schema or constraints.
    """
    root = Path(__file__).resolve().parents[1] / "database" / "migrations"
    catalog = json.loads((root / "manifest.json").read_text(encoding="utf8"))
    if not isinstance(catalog, dict) or set(catalog) != {"migrations"} or (
            not isinstance(catalog["migrations"], list) or len(catalog["migrations"]) != SUPPORTED_SCHEMA_VERSIONS[-1] or
            version_limit not in SUPPORTED_SCHEMA_VERSIONS):
        raise ValueError("Invalid trusted migration catalog")
    expected = {}
    for version, item in enumerate(catalog["migrations"], start=1):
        if (not isinstance(item, dict) or set(item) != {"version", "name", "files"} or
                type(item["version"]) is not int or item["version"] != version or
                not isinstance(item["name"], str) or
                not re.fullmatch(r"[a-z][a-z0-9_]{0,127}", item["name"]) or
                not isinstance(item["files"], list) or not 1 <= len(item["files"]) <= 32):
            raise ValueError("Invalid trusted migration identity")
        statements = []
        prefix = f"{version:04d}_{item['name']}"
        for index, filename in enumerate(item["files"]):
            if (not isinstance(filename, str) or
                    not re.fullmatch(re.escape(prefix) + r"(?:_[0-9]{2})?\.sql", filename) or
                    filename in item["files"][:index]):
                raise ValueError("Invalid trusted migration filename")
            statement = (root / filename).read_bytes()
            if not 1 <= len(statement) <= 65536 or b"\0" in statement or b"\r" in statement:
                raise ValueError("Invalid trusted migration source")
            statements.append(statement)
        payload = (statements[0] if len(statements) == 1 else
                   b"".join(str(len(statement)).encode("ascii") + b":" + statement
                            for statement in statements))
        expected[version] = (item["name"].encode("ascii"), hashlib.sha256(payload).hexdigest().encode("ascii"))
    return {version: identity for version, identity in expected.items() if version <= version_limit}


def _redacted_row_shape(values):
    """Report only the *types/count* of first-row fields, never SQL values.

    This fixed vocabulary is safe for hosted CI. A malformed export must not
    print a tuple, identifier, account, checksum, timestamp, or SQL fragment.
    """
    sample = values[:2048].lstrip()
    if not sample.startswith(b"("):
        return "missing_tuple"
    fields, start, quoted, escaped = [], 1, False, False
    for index in range(1, len(sample)):
        character = sample[index]
        if quoted:
            if escaped:
                escaped = False
            elif character == 92:
                escaped = True
            elif character == 39:
                quoted = False
            continue
        if character == 39:
            quoted = True
        elif character == 44:
            fields.append(sample[start:index].strip())
            start = index + 1
        elif character == 41:
            fields.append(sample[start:index].strip())
            break
    else:
        return "incomplete_tuple"
    if len(fields) > 8:
        return "too_many_fields"
    kinds = []
    for value in fields:
        if re.fullmatch(rb"[0-9]+", value):
            kinds.append("n")
        elif len(value) >= 2 and value.startswith(b"'") and value.endswith(b"'"):
            kinds.append("q")
        elif re.fullmatch(rb"0[xX][0-9a-fA-F]+", value):
            kinds.append("h")
        elif value.upper() == b"NULL":
            kinds.append("z")
        else:
            kinds.append("x")
    return f"fields{len(fields)}_{''.join(kinds)}"


def sql_migration_row_count(dump):
    """Require a standard offline export with an exact supported migration prefix.

    No SQL is executed, printed or parsed as trusted executable statements.
    Caller already verified this owner's SQL file and matched its paired hash.
    """
    table_count, versions = 0, {}
    identities = expected_migration_identities(SUPPORTED_SCHEMA_VERSIONS[-1])
    path = Path(dump)
    # Pin the parent directory and the opened file across the separate SQL
    # shape pass; no ancestor/path swap may redirect a later restore decision.
    with private.read_private_stream(path) as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                before.st_nlink != 1 or before.st_mode & 0o077 or
                not 0 < before.st_size <= pair.MAX_DUMP):
            raise ValueError("Unsafe SQL recovery source")
        while line := source.readline(1024 * 1024 + 1):
            stripped = line.lstrip()
            if len(line) > 1024 * 1024 or not line.endswith(b"\n"):
                if b"dc24h_schema_migrations" in stripped[:128]:
                    raise ValueError("Oversized migration export line")
                # Other tables may legitimately contain huge extended
                # INSERTs. Skip their remainder in bounded chunks, without
                # interpreting or copying their possibly private values.
                while line and not line.endswith(b"\n"):
                    line = source.readline(1024 * 1024 + 1)
                continue
            if MIGRATION_CREATE.fullmatch(stripped.rstrip(b"\r\n")):
                table_count += 1
            prefix = MIGRATION_INSERT.match(stripped)
            if not prefix:
                continue
            # A real mariadb-dump may put VALUES and its first tuple on
            # separate lines. Read only this one migration INSERT statement,
            # with a strict small bound: no other table data is interpreted.
            values = stripped[prefix.end():].strip()
            while not values.endswith(b";"):
                continuation = source.readline(64 * 1024 + 1)
                if not continuation or len(continuation) > 64 * 1024:
                    raise ValueError("Incomplete or oversized migration export")
                values += b" " + continuation.strip()
                if len(values) > 64 * 1024:
                    raise ValueError("Oversized migration export")
            matches = list(MIGRATION_ROW.finditer(values))
            if not matches:
                raise ValueError("Malformed migration export (row shape: " +
                                 _redacted_row_shape(values) + ")")
            # MariaDB versions can format separators and timestamp fractions
            # differently. Accept only whitespace around complete tuples and
            # commas, never arbitrary unparsed SQL between valid rows.
            cursor = 0
            valid = bool(matches)
            for match in matches:
                separator = values[cursor:match.start()].strip()
                if separator != (b"" if cursor == 0 else b","):
                    valid = False
                    break
                cursor = match.end()
            if not valid:
                raise ValueError("Malformed migration export (row separator)")
            if values[cursor:].strip() != b";":
                raise ValueError("Malformed migration export (row terminator)")
            for match in matches:
                version = int(match.group(1))
                if version in versions or identities.get(version) != (match.group(2), match.group(3)):
                    raise ValueError("Unexpected/duplicate migration identity")
                versions[version] = True
        after = os.fstat(source.fileno())
        if (before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns or
                before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("SQL recovery source changed during preflight")
    if table_count != 1:
        raise ValueError(f"Migration table declaration count invalid ({min(table_count, 2)})")
    if len(versions) not in SUPPORTED_SCHEMA_VERSIONS or set(versions) != set(range(1, len(versions) + 1)):
        raise ValueError(f"Applied migration row count invalid ({len(versions)})")
    return len(versions)


def preflight(dump, snapshot, pair_directory, commit_sha, sql_destination, private_destination):
    """Prove source integrity and that both chosen destinations are fresh.

    No file system changes are made; dangling symlinks are not fresh paths.
    The SQL-migration scan is a necessary offline format check; only C++ and
    MariaDB can prove imported schema/version validity on a fresh instance.
    """
    sources = [Path(dump), Path(snapshot), Path(pair_directory)]
    targets = [Path(sql_destination), Path(private_destination)]
    if any(not path.is_absolute() for path in sources + targets):
        raise ValueError("Absolute offline recovery paths required")
    if targets[0] == targets[1]:
        raise ValueError("SQL and private destinations must be separate")
    for target in targets:
        # Never stage inside either source or within the other destination.
        resolved = target.resolve(strict=False)
        for source in sources:
            original = source.resolve(strict=True)
            if resolved == original or resolved.is_relative_to(original):
                raise ValueError("Recovery target overlaps original evidence")
        for other in targets:
            if target is not other:
                another = other.resolve(strict=False)
                if resolved.is_relative_to(another) or another.is_relative_to(resolved):
                    raise ValueError("Recovery destinations overlap")
        private.private_directory(target.parent)
        if target.is_symlink() or target.exists():
            raise ValueError("Recovery target already exists")
    evidence = pair.verified_pair(sources[0], sources[1], sources[2] / pair.NAME, commit_sha)
    migration_rows = sql_migration_row_count(sources[0])
    # Checking the migration shape is a separate read from hashing the pair.
    # Reverify the complete SQL + private snapshot to reject replacements
    # between those passes; do not return a success based on stale hashes.
    pair.verified_pair(sources[0], sources[1], sources[2] / pair.NAME, commit_sha)
    # Report only an exact commit, counts and booleans. The SQL dump, private
    # material, local paths and even account/host labels are not emitted.
    return {"schema": 1, "source_sha": evidence["commit_sha"],
            "verified_components": evidence["verified_files"],
            "pair_sha256": evidence["pair_hash"], "fresh_targets_checked": 2,
            "sql_export_applied_migration_rows": migration_rows,
            "sql_export_shape_checked": True,
            "sql_export_migration_identity_checked": True,
            "schema_v11_verified_after_import": False,
            "writers_quiescent_verified": False,
            "restore_performed": False, "destructive_changes": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mariadb-dump", type=Path, required=True)
    parser.add_argument("--private-snapshot", type=Path, required=True)
    parser.add_argument("--pair-directory", type=Path, required=True)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--fresh-sql-destination", type=Path, required=True)
    parser.add_argument("--fresh-private-destination", type=Path, required=True)
    parser.add_argument("--ack-isolated", action="store_true")
    args = parser.parse_args(argv)
    if not args.ack_isolated:
        parser.error("Explicit isolated disposable fixture acknowledgement required")
    try:
        result = preflight(args.mariadb_dump, args.private_snapshot,
                           args.pair_directory, args.commit_sha,
                           args.fresh_sql_destination, args.fresh_private_destination)
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError):
        print("Recovery preflight refused; verify isolated offline evidence privately.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
