#!/usr/bin/env python3
"""FoxTrace: offline Firefox Places evidence analysis."""
import argparse
from contextlib import closing
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import tempfile
import casework
import sessionwork
import addonwork
import cachework
import pagework
import walwork
import evidence_package

VERSION = "0.10.0"
NAMES = ("places.sqlite", "places.sqlite-wal", "places.sqlite-shm")
MAX_BYTES = 512 * 1024 * 1024
MAX_EVENTS = 250_000
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def describe(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or path.is_symlink():
        raise ValueError("Not a regular evidence file: " + path.name)
    if getattr(s, "st_file_attributes", 0) & 0x400:
        raise ValueError("Reparse point rejected: " + path.name)
    if s.st_size > MAX_BYTES:
        raise ValueError("File exceeds prototype size limit: " + path.name)
    return {"size": s.st_size, "sha256": digest(path),
            "mtime_ns": s.st_mtime_ns}


def inventory(profile):
    journal = profile / "places.sqlite-journal"
    if journal.exists() or journal.is_symlink():
        raise ValueError("Rollback journal present; obtain a consistent snapshot first")
    result = {}
    for name in NAMES:
        path = profile / name
        if path.exists() or path.is_symlink():
            result[name] = describe(path)
    if "places.sqlite" not in result:
        raise ValueError("Missing places.sqlite")
    return result


def utc(raw):
    if type(raw) is not int:
        return None
    try:
        return (EPOCH + dt.timedelta(microseconds=raw)).isoformat().replace("+00:00", "Z")
    except OverflowError:
        return None


def write_json(path, obj):
    with path.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, ensure_ascii=True, indent=2, sort_keys=True)
        f.write("\n")


def parse(database):
    uri = database.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA temp_store=MEMORY")
        if hasattr(conn, "setlimit"):
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4 * 1024 * 1024)
        tables = dict(conn.execute("SELECT name,type FROM sqlite_schema"))
        required = ("moz_places", "moz_historyvisits", "moz_bookmarks")
        if any(tables.get(t) != "table" for t in required):
            raise ValueError("Unsupported Places schema")
        schema_version = conn.execute("PRAGMA user_version").fetchone()[0]
        events = []
        queries = [
            ("visit", "moz_historyvisits",
             "SELECT v.id,v.visit_date,p.url,p.title,v.visit_type,v.from_visit "
             "FROM moz_historyvisits v LEFT JOIN moz_places p ON v.place_id=p.id "
             "ORDER BY v.id"),
            ("bookmark_created", "moz_bookmarks",
             "SELECT b.id,b.dateAdded,p.url,b.title,NULL,NULL "
             "FROM moz_bookmarks b LEFT JOIN moz_places p ON b.fk=p.id "
             "WHERE b.type=1 ORDER BY b.id"),
        ]
        for kind, table, query in queries:
            for rid, raw, url, title, transition, parent in conn.execute(query):
                if len(events) >= MAX_EVENTS:
                    raise ValueError("Event limit exceeded; no complete report produced")
                if type(rid) is not int:
                    raise ValueError("Invalid record identifier")
                events.append({
                    "kind": kind, "timestamp_utc": utc(raw),
                    "timestamp_raw_us": raw if type(raw) is int else None,
                    "url": url if isinstance(url, str) else None,
                    "title": title if isinstance(title, str) else None,
                    "transition_type": transition if type(transition) is int else None,
                    "from_visit": parent if type(parent) is int else None,
                    "source": {"database": "places.sqlite", "table": table,
                               "row_id": rid, "view": "SQLite logical committed view"},
                })
        events.sort(key=lambda e: (e["timestamp_utc"] is None,
                                   e["timestamp_raw_us"] if e["timestamp_utc"] else 0,
                                   e["kind"], e["source"]["row_id"]))
        return schema_version, events


def copy_evidence(source, destination, expected):
    """Bounded, exclusive copy from an already acquired, quiescent source."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(source, flags), "rb") as src:
        initial = os.fstat(src.fileno())
        if not stat.S_ISREG(initial.st_mode) or initial.st_size != expected["size"]:
            raise ValueError("Source type or size changed: " + source.name)
        if initial.st_mtime_ns != expected["mtime_ns"]:
            raise ValueError("Source timestamp changed: " + source.name)
        remaining = expected["size"]
        h = hashlib.sha256()
        with destination.open("xb") as dst:
            while remaining:
                block = src.read(min(remaining, 1024 * 1024))
                if not block:
                    raise ValueError("Source truncated: " + source.name)
                dst.write(block)
                h.update(block)
                remaining -= len(block)
            if src.read(1):
                raise ValueError("Source grew: " + source.name)
            dst.flush()
            os.fsync(dst.fileno())
        final = os.fstat(src.fileno())
        if (initial.st_size, initial.st_mtime_ns) != (final.st_size, final.st_mtime_ns):
            raise ValueError("Source changed during copying: " + source.name)
    if h.hexdigest() != expected["sha256"] or digest(destination) != expected["sha256"]:
        raise ValueError("Copy hash mismatch: " + source.name)


def operator_provenance(operator=None, source_id=None, acquisition_ref=None):
    fields = {"operator": operator, "source_id": source_id, "acquisition_ref": acquisition_ref}
    if all(v is None for v in fields.values()):
        return None
    if any(not isinstance(v, str) or not v.strip() or len(v) > 256 or
           any(ord(c) < 32 or ord(c) == 127 for c in v) for v in fields.values()):
        raise ValueError("Provide all three provenance fields, each 1-256 printable characters")
    return {k: v.strip() for k, v in fields.items()}


def analyze(profile, output, *, operator=None, source_id=None, acquisition_ref=None):
    provenance = operator_provenance(operator, source_id, acquisition_ref)
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    profile = Path(profile).resolve(strict=True)
    output = Path(output).resolve()
    if not profile.is_dir() or output == profile or profile in output.parents:
        raise ValueError("Use a separate output directory outside the evidence profile")
    before = inventory(profile)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    marker = output / "INCOMPLETE"
    marker.touch(exist_ok=False)
    evidence = output / "evidence"
    evidence.mkdir(mode=0o700)
    copy_started = dt.datetime.now(dt.timezone.utc).isoformat()
    for name, info in before.items():
        copy_evidence(profile / name, evidence / name, info)
    if inventory(profile) != before:
        raise ValueError("Source changed during reading; use a consistent acquired snapshot")
    copy_completed = dt.datetime.now(dt.timezone.utc).isoformat()
    # SQLite is never opened against the preserved source or evidence copy.
    # Rebuild transient SHM on the disposable working copy, when needed.
    with tempfile.TemporaryDirectory(prefix="work-", dir=output) as temp:
        work = Path(temp)
        for name in ("places.sqlite", "places.sqlite-wal"):
            if name in before:
                shutil.copyfile(evidence / name, work / name)
        schema, events = parse(work / "places.sqlite")
    report = output / "timeline.jsonl"
    with report.open("x", encoding="utf-8", newline="\n") as f:
        for event in events:
            f.write(json.dumps(event, ensure_ascii=True, sort_keys=True) + "\n")
    manifest = {
        "version": VERSION, "schema_version": schema, "event_count": len(events),
        "case_id": output.name,
        "analysis_started_utc": started,
        "acquisition_mode": "previously acquired profile (operator assertion)",
        "operator_provenance": provenance,
        "copy_started_utc": copy_started,
        "copy_verified_utc": copy_completed,
        "copy_method": "exclusive bounded byte copy; source and destination SHA-256 checked",
        "source_files": before,
        "report_sha256": digest(report),
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "limitations": [
            "Explicit operator-selected, previously acquired profile only",
            "Stable hashes are not proof of atomic acquisition",
            "Logical committed SQLite view, not deleted-record carving",
            "Visit records do not establish human identity or intent",
            "Titles reflect stored metadata, not necessarily historical page content",
            "Report and evidence are sensitive; hashes are not signatures",
        ],
    }
    write_json(output / "manifest.json", manifest)
    marker.unlink()
    return len(events)


def verify(output):
    output = Path(output).resolve(strict=True)
    if (output / "INCOMPLETE").exists():
        raise ValueError("Incomplete case")
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    sources = manifest["source_files"]
    if "places.sqlite" not in sources or not set(sources).issubset(NAMES):
        raise ValueError("Invalid source inventory")
    evidence = output / "evidence"
    if evidence.is_symlink() or set(p.name for p in evidence.iterdir()) != set(sources):
        raise ValueError("Unexpected evidence directory contents")
    for name, expected in sources.items():
        actual = describe(evidence / name)
        if (actual["size"], actual["sha256"]) != (expected["size"], expected["sha256"]):
            raise ValueError("Evidence mismatch: " + name)
    if describe(output / "timeline.jsonl")["sha256"] != manifest["report_sha256"]:
        raise ValueError("Report hash mismatch")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("analyze", help="Analyze an acquired Firefox profile")
    run.add_argument("--profile", required=True)
    run.add_argument("--output", required=True, help="New case directory on investigator storage")
    run.add_argument("--authorized", action="store_true", required=True,
                     help="Confirm authorization and consistent evidence acquisition")
    run.add_argument("--operator", help="Operator identifier (all three provenance fields or none)")
    run.add_argument("--source-id", help="External evidence identifier")
    run.add_argument("--acquisition-ref", help="Reference to external acquisition/custody record")
    check = sub.add_parser("verify", help="Check saved evidence and report hashes")
    check.add_argument("--case", required=True)
    casework.add_commands(sub)
    sessionwork.add_commands(sub)
    addonwork.add_commands(sub)
    cachework.add_commands(sub)
    pagework.add_commands(sub)
    walwork.add_commands(sub)
    package = sub.add_parser('package-verify', help='Verify a collector evidence package')
    package.add_argument('--package', required=True)
    package.add_argument('--expected-manifest-sha256')
    package.add_argument('--authorized', action='store_true', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "analyze":
            print("Completed:", analyze(args.profile, args.output, operator=args.operator,
                                        source_id=args.source_id, acquisition_ref=args.acquisition_ref), "events")
        elif args.command == "verify":
            if (Path(args.case) / "acquisition.json").exists():
                print(json.dumps(casework.inspect_case(sys.modules[__name__], args.case), sort_keys=True))
                return 0
            verify(args.case)
            print("Evidence and report hashes match the manifest (not authenticated).")
        elif args.command.startswith('session-'):
            sessionwork.dispatch(args)
        elif args.command.startswith(('download-', 'extension-', 'metadata-')):
            addonwork.dispatch(sys.modules[__name__], args)
        elif args.command.startswith('cache-'):
            cachework.dispatch(args)
        elif args.command.startswith('pages-'):
            pagework.dispatch(args)
        elif args.command.startswith('wal-'):
            walwork.dispatch(args)
        elif args.command == 'package-verify':
            print(json.dumps(evidence_package.verify(args.package, args.expected_manifest_sha256), sort_keys=True))
        else:
            casework.dispatch(sys.modules[__name__], args)
    except (OSError, ValueError, sqlite3.Error, KeyError, TypeError) as exc:
        print("FoxTrace error:", str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
