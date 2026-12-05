"""Build and smoke-test a portable research candidate on a trusted workstation."""
from contextlib import closing
import hashlib
import json
import os
import runpy
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
VERSION = runpy.run_path(str(ROOT / "foxtrace.py"))["VERSION"]


def hash_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(directory):
    return {p.relative_to(directory).as_posix(): hash_file(p)
            for p in sorted(directory.rglob("*")) if p.is_file()}


def smoke(bundle):
    with tempfile.TemporaryDirectory(prefix="foxtrace-smoke-") as temp:
        root = Path(temp)
        media = root / "simulated USB"
        media.mkdir()
        relocated = media / "FoxTrace"
        shutil.copytree(bundle, relocated, symlinks=True)
        cases = media / "cases"
        cases.mkdir()
        profile = root / "acquired profile"
        profile.mkdir()
        cwd = root / "unrelated working directory"
        cwd.mkdir()
        db = profile / "places.sqlite"
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.executescript("""
                CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
                CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,
                    visit_date INTEGER,visit_type INTEGER,from_visit INTEGER);
                CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,fk INTEGER,
                    dateAdded INTEGER,title TEXT,type INTEGER);
                INSERT INTO moz_places VALUES(1,'https://example.test/','Fixture');
                INSERT INTO moz_historyvisits VALUES(1,1,1000000,1,0);
                INSERT INTO moz_bookmarks VALUES(1,1,2000000,'Fixture',1);
            """)
        executable = relocated / ("foxtrace.exe" if os.name == "nt" else "foxtrace")
        before = inventory(profile)
        bundle_before = inventory(relocated)
        case = cases / "case-001"

        def run(*args, ok=True):
            result = subprocess.run([str(executable), *map(str, args)],
                                    cwd=cwd, capture_output=True, text=True, timeout=60)
            if (result.returncode == 0) != ok:
                raise RuntimeError(f"Unexpected exit {result.returncode}: {result.stdout} {result.stderr}")
            return result.stdout

        if run("--version").strip() != VERSION:
            raise RuntimeError("Incorrect packaged version")
        run("--help")
        args = ("analyze", "--profile", profile, "--output", case)
        run(*args, ok=False)
        if case.exists():
            raise RuntimeError("Unauthorized invocation created output")
        run(*args, "--authorized", "--operator", "LAB-OP", "--source-id", "TEST-001",
            "--acquisition-ref", "LOG-001")
        run("verify", "--case", case)
        manifest = json.loads((case / "manifest.json").read_text())
        records = [json.loads(line) for line in (case / "timeline.jsonl").read_text().splitlines()]
        if manifest["case_id"] != "case-001" or [r["kind"] for r in records] != ["visit", "bookmark_created"]:
            raise RuntimeError("Incorrect synthetic result")
        if manifest["operator_provenance"]["source_id"] != "TEST-001":
            raise RuntimeError("Missing operator provenance")
        if manifest["source_files"]["places.sqlite"]["sha256"] != before["places.sqlite"]:
            raise RuntimeError("Incorrect source digest")
        if list(case.glob("work-*")) or (case / "INCOMPLETE").exists():
            raise RuntimeError("Unexpected temporary or incomplete case")
        run(*args, "--authorized", ok=False)
        run("verify", "--case", case)
        if inventory(profile) != before or inventory(relocated) != bundle_before or any(cwd.iterdir()):
            raise RuntimeError("Unexpected source, tool or working-directory changes")
        (case / "timeline.jsonl").write_text("tampered", encoding="utf-8")
        run("verify", "--case", case, ok=False)
        staged = cases / "case-002"
        fixture = root / "synthetic fixture"
        run("fixture", "--output", fixture)
        run("preflight", "--profile", fixture, "--output", staged)
        run("preserve", "--profile", fixture, "--output", staged, "--authorized",
            "--operator", "LAB", "--source-id", "S1", "--acquisition-ref", "A1")
        if json.loads(run("inspect", "--case", staged))["state"] != "preserved":
            raise RuntimeError("Incorrect preservation state")
        run("examine", "--case", staged, "--authorized")
        if json.loads(run("verify", "--case", staged))["event_count"] != 2:
            raise RuntimeError("Incorrect staged examination")
        session_fixture = root / "session fixture"
        run("session-fixture", "--output", session_fixture)
        session_file = session_fixture / "sessionstore.jsonlz4"
        session_report = cases / "session-report.json"
        run("session-examine", "--file", session_file, "--output", session_report, ok=False)
        if session_report.exists():
            raise RuntimeError("Unauthorized session report created")
        result = json.loads(run("session-examine", "--file", session_file,
                                "--output", session_report, "--authorized"))
        if result["entry_count"] != 3:
            raise RuntimeError("Wrong session entry count")
        run("session-verify", "--file", session_file, "--output", session_report, "--authorized")
        metadata_fixture = root / "metadata fixture"
        metadata_case = cases / "case-003"
        run("metadata-fixture", "--output", metadata_fixture)
        run("preserve", "--profile", metadata_fixture / "profile", "--output", metadata_case,
            "--authorized", "--operator", "LAB", "--source-id", "S2", "--acquisition-ref", "A2")
        download_report = cases / "download-report.json"
        extension_report = cases / "extension-report.json"
        for prefix, flag, source, report, count in (
            ("download", "--case", metadata_case, download_report, ("visit_count", 2)),
            ("extension", "--file", metadata_fixture / "extensions.json", extension_report, ("addon_count", 1))):
            args = (flag, source, "--output", report)
            run(prefix + "-examine", *args, ok=False)
            result = json.loads(run(prefix + "-examine", *args, "--authorized"))
            if result[count[0]] != count[1]:
                raise RuntimeError("Incorrect metadata count")
            run(prefix + "-verify", *args, "--authorized")
        cache_fixture = root / "cache fixture"
        run("cache-fixture", "--output", cache_fixture)
        for version in (3, 4):
            cache_file = cache_fixture / f"entry-v{version}.cache"
            cache_report = cases / f"cache-report-v{version}.json"
            args = ("--file", cache_file, "--output", cache_report)
            run("cache-examine", *args, ok=False)
            if cache_report.exists():
                raise RuntimeError("Unauthorized cache output")
            run("cache-examine", *args, "--authorized")
            result = json.loads(cache_report.read_text())
            if result["cache_version"] != version or not result["metadata_checksum_verified"] or result["data_size"] != 14:
                raise RuntimeError("Incorrect cache metadata")
            run("cache-verify", *args, "--authorized")
        page_fixture = root / "page fixture"
        truth = json.loads(run("pages-fixture", "--output", page_fixture))
        page_report = cases / "pages-report.json"
        args = ("--file", page_fixture / "training.sqlite", "--output", page_report)
        run("pages-examine", *args, ok=False)
        run("pages-examine", *args, "--authorized")
        header = json.loads(page_report.read_text())["header"]
        if (header["page_count"], header["freelist_page_count"], header["page_size"]) != (truth["page_count"], truth["freelist_count"], truth["page_size"]):
            raise RuntimeError("Physical layout disagrees with SQLite ground truth")
        run("pages-verify", *args, "--authorized")
        wal_fixture = root / "wal fixture"
        truth = json.loads(run("wal-fixture", "--output", wal_fixture))
        wal_report = cases / "wal-report.json"
        args = ("--file", wal_fixture / "training.sqlite-wal", "--output", wal_report)
        run("wal-examine", *args, ok=False)
        run("wal-examine", *args, "--authorized")
        value = json.loads(wal_report.read_text())
        if value["transaction_count"] != truth["committed_transactions"] or value["stop_reason"] != "end_of_file":
            raise RuntimeError("WAL structure disagrees with SQLite ground truth")
        run("wal-verify", *args, "--authorized")
        print("PASS: relocated bundle, authorization, output isolation, extraction, integrity, no-overwrite and tamper detection")


def collector_smoke(collector_bundle, workbench_bundle):
    with tempfile.TemporaryDirectory(prefix="foxtrace-handoff-") as temp:
        root = Path(temp)
        usb = root / "simulated USB"
        usb.mkdir()
        collector_copy = usb / "collector"
        shutil.copytree(collector_bundle, collector_copy, symlinks=True)
        source = root / "acquired profile"
        source.mkdir()
        with closing(sqlite3.connect(source / "places.sqlite")) as conn, conn:
            conn.executescript("""
                CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
                CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER,visit_type INTEGER,from_visit INTEGER);
                CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,fk INTEGER,dateAdded INTEGER,title TEXT,type INTEGER);
                INSERT INTO moz_places VALUES(1,'https://example.test/','Handoff');
                INSERT INTO moz_historyvisits VALUES(1,1,1000000,1,0);
            """)
        suffix = ".exe" if os.name == "nt" else ""
        collector = collector_copy / ("foxtrace-collector" + suffix)
        workbench = workbench_bundle / ("foxtrace" + suffix)
        package = usb / "package"
        args = ("pack","--profile",source,"--output",package,"--operator","LAB","--source-id","S1","--acquisition-ref","A1")
        def call(exe,*args,ok=True):
            r = subprocess.run([str(exe),*map(str,args)],cwd=root,capture_output=True,text=True,timeout=60)
            if (r.returncode==0)!=ok:
                raise RuntimeError(f"Unexpected handoff exit: {r.stdout} {r.stderr}")
            return r.stdout
        before = inventory(source)
        collector_before = inventory(collector_copy)
        if call(collector,"--version").strip() != VERSION:
            raise RuntimeError("Collector version mismatch")
        call(collector,"analyze","--help",ok=False)
        call(collector,*args,ok=False)
        if package.exists():
            raise RuntimeError("Unauthorized package created")
        packed = json.loads(call(collector,*args,"--authorized"))
        anchor = packed["manifest_sha256"]
        transferred = root / "transferred"
        shutil.copytree(package,transferred)
        verified = json.loads(call(workbench,"package-verify","--package",transferred,
                          "--expected-manifest-sha256",anchor,"--authorized"))
        if not verified["external_manifest_digest_matched"]:
            raise RuntimeError("Handoff verification failed")
        case = root / "analysis-case"
        call(workbench,"analyze","--profile",transferred/"artifacts","--output",case,"--authorized")
        if json.loads((case/"manifest.json").read_text())["event_count"] != 1:
            raise RuntimeError("Handoff analysis failed")
        if inventory(source)!=before or inventory(collector_copy)!=collector_before or inventory(package)!=inventory(transferred):
            raise RuntimeError("Unexpected source, package or collector changes")
        print("PASS: separate portable collector and workstation evidence handoff")


def main():
    if sys.platform not in ("linux", "win32"):
        raise SystemExit("Build candidate supports Linux and Windows only")
    subprocess.run([sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm",
                    "--onedir", "--noupx", "--name", "foxtrace", "foxtrace.py"],
                   cwd=ROOT, check=True)
    bundle = ROOT / "dist" / "foxtrace"
    shutil.copyfile(ROOT / "docs" / "FIELD-USE.md", bundle / "FIELD-USE.md")
    smoke(bundle)
    subprocess.run([sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm",
                    "--onedir", "--noupx", "--name", "foxtrace-collector", "collector.py"],
                   cwd=ROOT, check=True)
    collector_bundle = ROOT / "dist" / "foxtrace-collector"
    shutil.copyfile(ROOT / "docs" / "COLLECTOR.md", collector_bundle / "COLLECTOR.md")
    collector_smoke(collector_bundle, bundle)
    for candidate in (bundle, collector_bundle):
        checksums = candidate / "SHA256SUMS"
        checksums.write_text("".join(f"{digest}  {name}\n"
                                     for name, digest in inventory(candidate).items()), encoding="utf-8")
    platform = "windows" if os.name == "nt" else "linux"
    import platform as platform_module
    arch = platform_module.machine().lower()
    for role, candidate in (("workbench",bundle),("collector",collector_bundle)):
        archive = Path(shutil.make_archive(str(ROOT / "dist" / f"foxtrace-{role}-{VERSION}-{platform}-{arch}"),
                                           "zip" if os.name == "nt" else "gztar",
                                           root_dir=candidate.parent, base_dir=candidate.name))
        archive.with_name(archive.name + ".sha256").write_text(
            f"{hash_file(archive)}  {archive.name}\n", encoding="utf-8")
        print("Candidate archive:", archive)


if __name__ == "__main__":
    main()
