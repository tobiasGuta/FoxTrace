"""Offline download and extension metadata research; no live profile discovery."""
from contextlib import closing
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile

import casework
import sessionwork

MAX_RECORDS = 20000
MAX_METADATA = 65536
PERMISSION_NAMES = frozenset(("tabs", "activeTab", "history", "downloads", "cookies",
                              "webRequest", "webRequestBlocking", "nativeMessaging",
                              "clipboardRead", "clipboardWrite", "management",
                              "proxy", "bookmarks", "storage", "scripting"))
ANNOTATIONS = ("downloads/metaData", "downloads/destinationFileURI",
               "downloads/destinationFileName")


def int_value(value):
    return value if type(value) is int and 0 <= value <= 2**63-1 else None


def bool_value(value):
    return value if type(value) is bool else None


def text_value(value):
    if isinstance(value, str) and len(value) <= 256 and value.isprintable():
        return value
    return None


def ms_time(value):
    raw = int_value(value)
    try:
        return (dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) +
                dt.timedelta(milliseconds=raw)).isoformat().replace("+00:00", "Z") if raw is not None else None
    except OverflowError:
        return None


def parse_metadata(value):
    if not isinstance(value, str) or len(value) > MAX_METADATA:
        return {"status": "malformed_or_oversized"}
    try:
        data = json.loads(value, object_pairs_hook=sessionwork.reject_duplicates,
                          parse_constant=sessionwork.reject_constant)
    except (ValueError, RecursionError):
        return {"status": "malformed_or_oversized"}
    if not isinstance(data, dict):
        return {"status": "malformed_or_oversized"}
    state = int_value(data.get("state"))
    return {"status": "parsed_selected_fields", "state_raw": state,
            "state_label": {1: "finished_recorded", 2: "failed_recorded",
                            3: "canceled_recorded"}.get(state, "unknown_or_other"),
            "end_time_raw_ms": int_value(data.get("endTime")),
            "end_time_utc": ms_time(data.get("endTime")),
            "file_size_recorded": int_value(data.get("fileSize")),
            "deleted_flag": bool_value(data.get("deleted"))}


def download_records(core, db):
    uri = db.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA temp_store=MEMORY")
        if hasattr(conn, "setlimit"):
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4 * 1024 * 1024)
        tables = dict(conn.execute("SELECT name,type FROM sqlite_schema"))
        if any(tables.get(t) != "table" for t in ("moz_places", "moz_historyvisits")):
            raise ValueError("Unsupported download schema")
        visits = []
        for rid, pid, raw, url in conn.execute(
            "SELECT v.id,v.place_id,v.visit_date,p.url FROM moz_historyvisits v "
            "LEFT JOIN moz_places p ON p.id=v.place_id WHERE v.visit_type=7 ORDER BY v.id"
        ):
            if len(visits) >= MAX_RECORDS:
                raise ValueError("Download visit limit exceeded")
            visits.append({"visit_row_id": int_value(rid), "place_id": int_value(pid), "visit_date_raw_us": int_value(raw),
                           "visit_date_utc": core.utc(raw), "origin": sessionwork.origin(url),
                           "transition_type": 7, "source_table": "moz_historyvisits"})
        observations = []
        anno_status = "absent"
        anno_tables = ("moz_annos", "moz_anno_attributes")
        if any(t in tables for t in anno_tables):
            if any(tables.get(t) != "table" for t in anno_tables):
                raise ValueError("Unsupported annotation schema")
            anno_status = "available"
            for rid, pid, name, content, url, added, modified in conn.execute(
                "SELECT a.id,a.place_id,n.name,CASE WHEN n.name='downloads/metaData' "
                "THEN a.content ELSE NULL END,p.url,a.dateAdded,a.lastModified "
                "FROM moz_annos a JOIN moz_anno_attributes n ON n.id=a.anno_attribute_id "
                "LEFT JOIN moz_places p ON p.id=a.place_id WHERE n.name IN (?,?,?) ORDER BY a.id",
                ANNOTATIONS
            ):
                if len(observations) >= MAX_RECORDS:
                    raise ValueError("Download annotation limit exceeded")
                observations.append({"annotation_row_id": int_value(rid), "place_id": int_value(pid),
                    "annotation_name": name, "origin": sessionwork.origin(url),
                    "date_added_raw_us": int_value(added), "date_added_utc": core.utc(added),
                    "last_modified_raw_us": int_value(modified), "last_modified_utc": core.utc(modified),
                    "metadata": parse_metadata(content) if name == "downloads/metaData" else None,
                    "source_table": "moz_annos"})
        return {"schema_version": conn.execute("PRAGMA user_version").fetchone()[0],
                "annotation_status": anno_status, "download_visits": visits,
                "url_level_annotations": observations, "visit_count": len(visits),
                "annotation_count": len(observations)}


def download_report(core, case):
    case = casework.plain_dir(Path(case).absolute()).resolve(strict=True)
    status = casework.inspect_case(core, case)
    manifest, _ = casework.verify_acquisition(core, case)
    # Working copies only. No reads from an active Firefox database.
    with tempfile.TemporaryDirectory(prefix="foxtrace-download-", dir=case.parent) as tmp:
        work = Path(tmp)
        for name in ("places.sqlite", "places.sqlite-wal"):
            if name in manifest["source_files"]:
                src = case / "evidence" / name
                info = core.describe(src)
                if info["sha256"] != manifest["source_files"][name]["sha256"]:
                    raise ValueError("Evidence changed")
                core.copy_evidence(src, work / name, info)
        records = download_records(core, work / "places.sqlite")
    if casework.inspect_case(core, case) != status:
        raise ValueError("Case changed during examination")
    return {"format": 1, "kind": "download_metadata", "source_case_id": status["case_id"],
            "acquisition_sha256": status["acquisition_sha256"],
            "source_files": manifest["source_files"],
            "limitations": ["URL-level annotations are not assigned to individual historical visits",
                            "Recorded completion does not establish file presence, integrity or execution",
                            "Local destination paths and URL paths are not exported",
                            "Legacy downloads.sqlite and live downloads are not examined",
                            "Hashes do not authenticate the original acquisition"], **records}


def permission_summary(value):
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("Unsupported permission object")
    result = {}
    for key in ("permissions", "origins"):
        entries = value.get(key)
        if entries is None:
            result[key + "_count"] = None
            continue
        if not isinstance(entries, list) or len(entries) > 4096 or any(
                not isinstance(x, str) or len(x) > 8192 for x in entries):
            raise ValueError("Unsupported permission list")
        result[key + "_count"] = len(entries)
        if key == "permissions":
            result["recognized_permission_names"] = sorted(set(entries) & PERMISSION_NAMES)
        else:
            result["broad_host_pattern_present"] = any(
                x in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for x in entries)
    return result


def extension_report(source):
    data = sessionwork.read_source(source)
    try:
        root = json.loads(data.decode("utf-8"), object_pairs_hook=sessionwork.reject_duplicates,
                          parse_constant=sessionwork.reject_constant)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid extension JSON") from exc
    if not isinstance(root, dict) or not isinstance(root.get("addons"), list):
        raise ValueError("Unsupported extensions.json structure")
    if len(root["addons"]) > MAX_RECORDS:
        raise ValueError("Add-on count limit exceeded")
    records = []
    for i, addon in enumerate(root["addons"]):
        if not isinstance(addon, dict):
            raise ValueError("Invalid add-on entry")
        records.append({"source_pointer": f"/addons/{i}", "id": text_value(addon.get("id")),
                        "version": text_value(addon.get("version")),
                        "type": text_value(addon.get("type")),
                        "active_recorded": bool_value(addon.get("active")),
                        "user_disabled_recorded": bool_value(addon.get("userDisabled")),
                        "app_disabled_recorded": bool_value(addon.get("appDisabled")),
                        "install_date_raw_ms": int_value(addon.get("installDate")),
                        "install_date_utc": ms_time(addon.get("installDate")),
                        "update_date_raw_ms": int_value(addon.get("updateDate")),
                        "update_date_utc": ms_time(addon.get("updateDate")),
                        "signed_state_raw": addon.get("signedState") if type(addon.get("signedState")) is int else None,
                        "manifest_version": int_value(addon.get("manifestVersion")),
                        "permission_metadata": {key: permission_summary(addon.get(key)) for key in
                            ("userPermissions", "optionalPermissions", "requestedPermissions")}})
    return {"format": 1, "kind": "extension_metadata",
            "source_sha256": hashlib.sha256(data).hexdigest(), "source_size": len(data),
            "schema_version": int_value(root.get("schemaVersion")), "addon_count": len(records),
            "addons": records, "limitations": [
                "Recorded state is not proof an add-on ran or performed malicious activity",
                "Permission categories describe stored manifest metadata, not effective runtime grants",
                "Host patterns summarized; unknown permissions not enumerated",
                "Signing state is raw metadata, not independent signature verification",
                "Paths, source URLs, telemetry and storage are excluded",
                "Source must be independently preserved"]}


def output_report(value, output, verify=False):
    output = Path(output)
    if verify:
        raw = sessionwork.read_source(output)
        try:
            actual = json.loads(raw.decode("utf-8"), object_pairs_hook=sessionwork.reject_duplicates,
                                parse_constant=sessionwork.reject_constant)
        except (UnicodeError, RecursionError) as exc:
            raise ValueError("Invalid report") from exc
        if actual != value:
            raise ValueError("Report does not match supplied source")
        return {"verified": True, "kind": value["kind"], "limitations": "Matches supplied source; not authenticated"}
    encoded = (json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(encoded) > sessionwork.MAX_INPUT:
        raise ValueError("Report exceeds verification size limit")
    with output.open("xb") as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    counts = {k: v for k, v in value.items() if k.endswith("_count")}
    return {"kind": value["kind"], "report_sha256": hashlib.sha256(encoded).hexdigest(), **counts}


def fixture(output):
    root = Path(output).resolve()
    root.mkdir(mode=0o700)
    profile = root / "profile"
    profile.mkdir()
    with closing(sqlite3.connect(profile / "places.sqlite")) as conn, conn:
        conn.executescript("""
          CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
          CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER,visit_type INTEGER,from_visit INTEGER);
          CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,fk INTEGER,dateAdded INTEGER,title TEXT,type INTEGER);
          CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY,name TEXT);
          CREATE TABLE moz_annos(id INTEGER PRIMARY KEY,place_id INTEGER,anno_attribute_id INTEGER,content TEXT,dateAdded INTEGER,lastModified INTEGER);
          INSERT INTO moz_places VALUES(1,'https://example.test/file?synthetic=yes','Fixture');
          INSERT INTO moz_historyvisits VALUES(1,1,1000000,7,0),(2,1,2000000,7,0),(3,1,3000000,1,0);
          INSERT INTO moz_anno_attributes VALUES(1,'downloads/metaData'),(2,'downloads/destinationFileURI');
          INSERT INTO moz_annos VALUES(1,1,1,'{"state":1,"endTime":4000,"fileSize":1234}',2000000,4000000);
          INSERT INTO moz_annos VALUES(2,1,2,'file:///synthetic/private/example.zip',2000000,4000000);
        """)
    casework.write(root / "extensions.json", {"schemaVersion": 1, "addons": [
        {"id": "training@example.test", "version": "1.0", "type": "extension",
         "active": True, "userDisabled": False, "installDate": 1000, "updateDate": 2000,
         "userPermissions": {"permissions": ["tabs", "storage"], "origins": ["<all_urls>"]},
         "optionalPermissions": {"permissions": ["history"], "origins": []},
         "path": "/synthetic/private/extension.xpi"}
    ]})
    return {"synthetic": True, "visit_count": 2, "annotation_count": 2, "addon_count": 1}


def add_commands(sub):
    p = sub.add_parser("metadata-fixture", help="Generate synthetic download and add-on metadata")
    p.add_argument("--output", required=True)
    for prefix, source in (("download", "--case"), ("extension", "--file")):
        for action in ("examine", "verify"):
            p = sub.add_parser(f"{prefix}-{action}", help=f"Examine or verify offline {prefix} metadata")
            p.add_argument(source, required=True)
            p.add_argument("--output", required=True)
            p.add_argument("--authorized", action="store_true", required=True)


def dispatch(core, args):
    if args.command == "metadata-fixture":
        result = fixture(args.output)
    else:
        target = Path(args.output).resolve()
        if args.command.startswith("download-"):
            source = Path(args.case).resolve(strict=True)
            if target == source or source in target.parents:
                raise ValueError("Report must be outside the preserved case")
            value = download_report(core, source)
        else:
            source = Path(args.file).absolute()
            if target == source.resolve() or source.resolve().parent in target.parents:
                raise ValueError("Report must be outside the source directory")
            value = extension_report(source)
        result = output_report(value, target, args.command.endswith("-verify"))
    print(json.dumps(result, sort_keys=True))
