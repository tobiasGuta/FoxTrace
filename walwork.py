"""SQLite WAL structural research; no raw page contents or recovered rows.

Reference: https://www.sqlite.org/fileformat2.html#the_write_ahead_log
One explicitly selected previously acquired WAL file. No main database pairing
claim, no replay, no checkpoint, no SQLite connection to source evidence.
"""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import tempfile

import addonwork
import casework
import sessionwork

MASK = 0xffffffff
MAX_FRAMES = 16384
MAX_PAGE_NUMBER = 0xfffffffe
MAGIC = {0x377f0682: "<", 0x377f0683: ">"}


def checksum(data, endian, initial=(0, 0)):
    if endian not in ("<", ">") or len(data) % 8:
        raise ValueError("Invalid checksum input")
    a, b = initial
    for x, y in struct.iter_unpack(endian + "II", data):
        a = (a + x + b) & MASK
        b = (b + y + a) & MASK
    return a, b


def parse(data):
    if not 32 <= len(data) <= sessionwork.MAX_INPUT:
        raise ValueError("Invalid or oversized WAL")
    magic, version, size, checkpoint, salt1, salt2, c1, c2 = struct.unpack_from(">8I", data)
    endian = MAGIC.get(magic)
    if endian is None or version != 3007000:
        raise ValueError("Unsupported WAL header")
    if not 512 <= size <= 65536 or size & (size - 1):
        raise ValueError("Invalid WAL page size")
    rolling = checksum(data[:24], endian)
    if rolling != (c1, c2):
        raise ValueError("WAL header checksum mismatch")
    width = size + 24
    complete, partial = divmod(len(data)-32, width)
    if complete > MAX_FRAMES:
        raise ValueError("WAL frame count limit exceeded")
    frames, transactions = [], []
    last_commit = 0
    first_invalid = None
    reason = None
    for i in range(complete):
        offset = 32 + i*width
        page, dbsize, s1, s2, a, b = struct.unpack_from(">6I", data, offset)
        if (s1,s2) != (salt1,salt2):
            reason = "salt_mismatch"
        elif not 1 <= page <= MAX_PAGE_NUMBER or dbsize > MAX_PAGE_NUMBER:
            reason = "invalid_page_or_commit_size"
        else:
            computed = checksum(memoryview(data)[offset:offset+8], endian, rolling)
            computed = checksum(memoryview(data)[offset+24:offset+width], endian, computed)
            if computed != (a,b):
                reason = "rolling_checksum_mismatch"
        if reason is not None:
            first_invalid = i+1
            break
        rolling = computed
        frames.append({"frame": i+1, "file_offset": offset, "page_image_offset": offset+24,
                       "page_number": page, "commit_db_pages": dbsize,
                       "rolling_checksum_verified": True, "salt_matches": True})
        if dbsize:
            transactions.append({"transaction": len(transactions)+1, "first_frame": last_commit+1,
                                 "commit_frame": i+1, "database_pages_at_commit": dbsize})
            last_commit = i+1
    # Only a contiguous valid prefix can be interpreted. The last valid commit
    # bounds the committed sequence; later valid frames may be incomplete.
    for tx in transactions:
        for frame in frames[tx["first_frame"]-1:tx["commit_frame"]]:
            frame["transaction"] = tx["transaction"]
            frame["commit_status"] = "within_valid_commit"
    for frame in frames[last_commit:]:
        frame["transaction"] = None
        frame["commit_status"] = "valid_uncommitted_tail"
    # Track the latest committed WAL page references; respect truncation at
    # every commit (a later database expansion does not resurrect old pages).
    latest = {}
    for tx in transactions:
        dbsize = tx["database_pages_at_commit"]
        for frame in frames[tx["first_frame"]-1:tx["commit_frame"]]:
            page = frame["page_number"]
            old = latest.pop(page, None)
            if old is not None:
                old["page_version_status"] = "superseded_in_wal"
            if page <= dbsize:
                latest[page] = frame
            else:
                frame["page_version_status"] = "outside_commit_database_size"
        for page in list(latest):
            if page > dbsize:
                latest.pop(page)["page_version_status"] = "excluded_by_later_commit_size"
    for frame in latest.values():
        frame["page_version_status"] = "latest_committed_wal_reference"
    for frame in frames[last_commit:]:
        frame["page_version_status"] = "uncommitted_tail_not_selected"
    trailing = len(data)-(32+len(frames)*width)
    return {"format": 1, "kind": "sqlite_wal_structure",
            "source_sha256": hashlib.sha256(data).hexdigest(), "source_size": len(data),
            "header": {"magic_hex": f"0x{magic:08x}", "format_version": version,
                       "page_size": size, "checkpoint_sequence": checkpoint,
                       "salt_1_raw": salt1, "salt_2_raw": salt2,
                       "checksum_word_order": "little" if endian == "<" else "big",
                       "header_checksum_verified": True},
            "frame_size": width, "complete_physical_frame_count": complete,
            "valid_frame_count": len(frames), "committed_frame_count": last_commit,
            "uncommitted_valid_frame_count": len(frames)-last_commit,
            "transaction_count": len(transactions), "last_valid_commit_frame": last_commit or None,
            "first_invalid_frame": first_invalid, "stop_reason": reason or ("partial_frame" if partial else "end_of_file"),
            "unvalidated_trailing_bytes": trailing, "partial_physical_frame_bytes": partial,
            "latest_committed_wal_reference_count": len(latest),
            "transactions": transactions, "frames": frames,
            "limitations": [
                "Only contiguous checksum-valid WAL prefix interpreted; later bytes are not classified as corruption or deleted records",
                "Commit markers describe this WAL sequence, not an authenticated database state",
                "Latest references are WAL-only, not a reconstructed main database",
                "No main-file pairing verification, checkpoint inference, row decoding or payload export",
                "Checksums are noncryptographic; source hash requires independent evidence preservation"
            ]}


def report(source):
    return parse(sessionwork.read_source(source))


def fixture(output):
    root = Path(output).resolve()
    root.mkdir(mode=0o700)
    # Generate only synthetic records, checkpoint baseline, then retain three
    # known transactions before the writer closes and removes its live WAL.
    with tempfile.TemporaryDirectory(prefix="wal-lab-", dir=root) as temp:
        main = Path(temp)/"training.sqlite"
        with closing(sqlite3.connect(main)) as db:
            db.execute("PRAGMA page_size=1024")
            db.execute("CREATE TABLE training(id INTEGER PRIMARY KEY, value TEXT)")
            db.execute("INSERT INTO training VALUES(1,'synthetic-baseline')")
            db.commit()
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise ValueError("Cannot enable WAL for synthetic lab")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            counts = []
            for sql in (
                "UPDATE training SET value='synthetic-update' WHERE id=1",
                "INSERT INTO training VALUES(2,'synthetic-second')",
                "DELETE FROM training WHERE id=1"):
                db.execute(sql)
                db.commit()
                counts.append(db.execute("SELECT count(*) FROM training").fetchone()[0])
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            page_count = db.execute("PRAGMA page_count").fetchone()[0]
            integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
            data = main.with_name(main.name+"-wal").read_bytes()
            with (root/"training.sqlite-wal").open("xb") as out:
                out.write(data)
    truth = {"synthetic": True, "committed_transactions": 3,
             "row_counts_after_commits": counts, "page_size": page_size,
             "last_database_page_count": page_count, "integrity_check": integrity}
    casework.write(root/"GROUND-TRUTH.json", truth)
    return truth


def add_commands(sub):
    p = sub.add_parser("wal-fixture", help="Generate SQLite-engine-created WAL training evidence")
    p.add_argument("--output", required=True)
    for action in ("examine","verify"):
        p = sub.add_parser("wal-"+action, help="Examine or reproduce structural WAL metadata")
        p.add_argument("--file", required=True)
        p.add_argument("--output", required=True)
        p.add_argument("--authorized", action="store_true", required=True)


def dispatch(args):
    if args.command == "wal-fixture":
        result = fixture(args.output)
    else:
        source = Path(args.file).absolute()
        target = Path(args.output).resolve()
        if target == source.resolve() or source.resolve().parent in target.parents:
            raise ValueError("Report must be outside the source directory")
        result = addonwork.output_report(report(source), target, args.command == "wal-verify")
    print(json.dumps(result, sort_keys=True))
