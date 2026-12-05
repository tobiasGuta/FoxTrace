"""Staged examination of explicitly selected, previously acquired evidence.
Single operator, trusted offline workspace only. No live collection.
"""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
import os

MAX_META = 1024 * 1024
GENESIS = "0" * 64


def now():
    return datetime.now(timezone.utc).isoformat()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def plain_dir(path):
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or path.is_symlink() or getattr(s, "st_file_attributes", 0) & 0x400:
        raise ValueError("Expected ordinary directory: " + path.name)
    return path


def load(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400 or s.st_size > MAX_META:
        raise ValueError("Invalid metadata file: " + path.name)
    with path.open("rb") as stream:
        data = stream.read(MAX_META + 1)
    if len(data) > MAX_META:
        raise ValueError("Metadata exceeds limit")
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError("Expected metadata object")
    return result


def write(path, value):
    with path.open("xb") as stream:
        stream.write(canonical(value) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def check_paths(profile, output):
    profile = plain_dir(Path(profile).absolute()).resolve(strict=True)
    output = Path(output).resolve()
    plain_dir(output.parent)
    if profile == output or profile in output.parents or output in profile.parents:
        raise ValueError("Source and case must be separate")
    if output.exists():
        raise FileExistsError("Case already exists")
    return profile, output


def preflight(core, profile, output):
    profile, output = check_paths(profile, output)
    files = core.inventory(profile)
    # Conservative initial estimate, not a reservation or worst-case report bound.
    minimum = 3 * sum(i["size"] for i in files.values()) + 16 * 1024 * 1024
    free = shutil.disk_usage(output.parent).free
    if free < minimum:
        raise ValueError("Insufficient estimated working space")
    return {"files": sorted(files), "source_bytes": sum(i["size"] for i in files.values()),
            "estimated_minimum_bytes": minimum, "available_bytes": free,
            "limitations": "Read-only check; no storage reservation, write test or acquisition consistency guarantee"}


def entry(sequence, action, previous, manifest_digest):
    event = {"sequence": sequence, "action": action, "utc": now(),
             "previous_sha256": previous, "manifest_sha256": manifest_digest}
    return {**event, "entry_sha256": sha(event)}


def verify_entry(value, sequence, action, previous, digest):
    body = dict(value)
    checksum = body.pop("entry_sha256")
    if (set(body) != {"sequence", "action", "utc", "previous_sha256", "manifest_sha256"}
            or body["sequence"] != sequence or body["action"] != action
            or body["previous_sha256"] != previous or body["manifest_sha256"] != digest
            or checksum != sha(body)):
        raise ValueError("Custody entry mismatch")
    return checksum


def preserve(core, profile, output, *, operator, source_id, acquisition_ref):
    provenance = core.operator_provenance(operator, source_id, acquisition_ref)
    if provenance is None:
        raise ValueError("Staged preservation requires operator provenance")
    profile, output = check_paths(profile, output)
    preflight(core, profile, output)
    source = core.inventory(profile)
    output.mkdir(mode=0o700)
    marker = output / "INCOMPLETE"
    marker.touch(exist_ok=False)
    evidence = output / "evidence"
    evidence.mkdir(mode=0o700)
    started = now()
    for name, expected in source.items():
        core.copy_evidence(profile / name, evidence / name, expected)
    if core.inventory(profile) != source:
        raise ValueError("Source changed during preservation")
    manifest = {"format": 1, "version": core.VERSION, "case_id": output.name,
                "operator_provenance": provenance, "source_files": source,
                "copy_started_utc": started, "copy_verified_utc": now(),
                "scope": "Previously acquired quiescent Firefox Places files; operator assertion"}
    write(output / "acquisition.json", manifest)
    journal = output / "custody"
    journal.mkdir(mode=0o700)
    write(journal / "0001.json", entry(1, "preserved", GENESIS, core.digest(output / "acquisition.json")))
    marker.unlink()
    return inspect_case(core, output)


def verify_acquisition(core, case):
    if (case / "INCOMPLETE").exists():
        raise ValueError("Incomplete preservation")
    manifest = load(case / "acquisition.json")
    if manifest["format"] != 1 or not isinstance(manifest["case_id"], str):
        raise ValueError("Unsupported acquisition manifest")
    sources = manifest["source_files"]
    if "places.sqlite" not in sources or not set(sources).issubset(core.NAMES):
        raise ValueError("Invalid source inventory")
    evidence = plain_dir(case / "evidence")
    if set(p.name for p in evidence.iterdir()) != set(sources):
        raise ValueError("Unexpected evidence contents")
    for name, expected in sources.items():
        actual = core.describe(evidence / name)
        if (actual["size"], actual["sha256"]) != (expected["size"], expected["sha256"]):
            raise ValueError("Preserved evidence mismatch: " + name)
    journal = plain_dir(case / "custody")
    first = verify_entry(load(journal / "0001.json"), 1, "preserved", GENESIS,
                         core.digest(case / "acquisition.json"))
    return manifest, first


def inspect_case(core, case):
    case = plain_dir(Path(case).absolute()).resolve(strict=True)
    manifest, head = verify_acquisition(core, case)
    journal = case / "custody"
    names = set(p.name for p in journal.iterdir())
    analysis = case / "analysis"
    if (case / "ANALYSIS_INCOMPLETE").exists():
        raise ValueError("Analysis incomplete; preserve case for review")
    if analysis.exists() or analysis.is_symlink():
        plain_dir(analysis)
        if names != {"0001.json", "0002.json"} or set(p.name for p in analysis.iterdir()) != {"manifest.json", "timeline.jsonl"}:
            raise ValueError("Unexpected analysis or custody contents")
        report = load(analysis / "manifest.json")
        if report["acquisition_sha256"] != core.digest(case / "acquisition.json"):
            raise ValueError("Analysis source mismatch")
        if report["report_sha256"] != core.describe(analysis / "timeline.jsonl")["sha256"]:
            raise ValueError("Timeline mismatch")
        head = verify_entry(load(journal / "0002.json"), 2, "examined", head,
                            core.digest(analysis / "manifest.json"))
        state, count = "examined", report["event_count"]
    else:
        if names != {"0001.json"}:
            raise ValueError("Unexpected custody contents")
        state, count = "preserved", None
    return {"case_id": manifest["case_id"], "state": state, "event_count": count,
            "custody_head_sha256": head, "acquisition_sha256": core.digest(case / "acquisition.json"),
            "integrity": "Hashes match; not authenticated. Compare head to independently retained value."}


def examine(core, case):
    case = plain_dir(Path(case).absolute()).resolve(strict=True)
    status = inspect_case(core, case)
    if status["state"] != "preserved":
        raise ValueError("Already examined; do not overwrite")
    marker = case / "ANALYSIS_INCOMPLETE"
    marker.touch(exist_ok=False)
    manifest, head = verify_acquisition(core, case)
    with tempfile.TemporaryDirectory(prefix="work-", dir=case) as temp:
        work = Path(temp)
        for name in ("places.sqlite", "places.sqlite-wal"):
            if name in manifest["source_files"]:
                src = case / "evidence" / name
                info = core.describe(src)
                if info["sha256"] != manifest["source_files"][name]["sha256"]:
                    raise ValueError("Preserved evidence changed")
                core.copy_evidence(src, work / name, info)
        schema, events = core.parse(work / "places.sqlite")
    verify_acquisition(core, case)
    analysis = case / "analysis"
    analysis.mkdir(mode=0o700)
    report = analysis / "timeline.jsonl"
    with report.open("x", encoding="utf-8", newline="\n") as stream:
        for event in events:
            stream.write(json.dumps(event, ensure_ascii=True, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    write(analysis / "manifest.json", {"format": 1, "version": core.VERSION,
          "acquisition_sha256": status["acquisition_sha256"], "schema_version": schema,
          "event_count": len(events), "report_sha256": core.digest(report), "created_utc": now(),
          "limitations": ["Logical committed view only", "Does not establish user identity or intent"]})
    write(case / "custody" / "0002.json", entry(2, "examined", head, core.digest(analysis / "manifest.json")))
    marker.unlink()
    return inspect_case(core, case)


def fixture(output):
    output = Path(output).resolve()
    output.mkdir(mode=0o700)
    with closing(sqlite3.connect(output / "places.sqlite")) as conn, conn:
        conn.executescript("""
            CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
            CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,
                visit_date INTEGER,visit_type INTEGER,from_visit INTEGER);
            CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,fk INTEGER,dateAdded INTEGER,title TEXT,type INTEGER);
            INSERT INTO moz_places VALUES(1,'https://example.test/','Synthetic fixture');
            INSERT INTO moz_historyvisits VALUES(1,1,1000000,1,0);
            INSERT INTO moz_bookmarks VALUES(1,1,2000000,'Synthetic bookmark',1);
        """)
    write(output / "GROUND-TRUTH.json", {"synthetic": True, "expected_events": 2,
                                         "expected_kinds": ["visit", "bookmark_created"]})
    return {"synthetic": True, "expected_events": 2}


def add_commands(sub):
    for command in ("preflight", "preserve"):
        p = sub.add_parser(command, help="Check or preserve a previously acquired profile")
        p.add_argument("--profile", required=True)
        p.add_argument("--output", required=True)
        if command == "preserve":
            p.add_argument("--authorized", action="store_true", required=True)
            for flag in ("operator", "source-id", "acquisition-ref"):
                p.add_argument("--" + flag, required=True)
    for command in ("inspect", "examine"):
        p = sub.add_parser(command, help="Inspect or examine a staged case")
        p.add_argument("--case", required=True)
        if command == "examine":
            p.add_argument("--authorized", action="store_true", required=True)
    p = sub.add_parser("fixture", help="Generate synthetic Firefox Places training data")
    p.add_argument("--output", required=True)


def dispatch(core, args):
    if args.command == "fixture":
        result = fixture(args.output)
    elif args.command == "preflight":
        result = preflight(core, args.profile, args.output)
    elif args.command == "preserve":
        result = preserve(core, args.profile, args.output, operator=args.operator,
                          source_id=args.source_id, acquisition_ref=args.acquisition_ref)
    elif args.command == "examine":
        result = examine(core, args.case)
    else:
        result = inspect_case(core, args.case)
    print(json.dumps(result, sort_keys=True))
