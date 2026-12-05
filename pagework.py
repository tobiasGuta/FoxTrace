"""Structural SQLite main-file examination; never exports cell payloads.

Reference: https://sqlite.org/fileformat2.html
Only standalone, quiescent, non-auto-vacuum SQLite format 3 main files.
This module does not open the examined file with SQLite.
"""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct

import addonwork
import casework
import sessionwork

MAX_PAGES = 16384
TYPES = {2: "index_interior", 5: "table_interior", 10: "index_leaf", 13: "table_leaf"}


def u16(data, offset):
    return struct.unpack_from(">H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from(">I", data, offset)[0]


def header(data):
    if len(data) < 100 or data[:16] != b"SQLite format 3\0":
        raise ValueError("Invalid SQLite magic/header")
    if len(data) > sessionwork.MAX_INPUT:
        raise ValueError("Database exceeds research size limit")
    raw_size = u16(data, 16)
    size = 65536 if raw_size == 1 else raw_size
    if not 512 <= size <= 65536 or size & (size-1) or len(data) % size:
        raise ValueError("Invalid page size or truncated main file")
    pages = len(data)//size
    usable = size-data[20]
    if pages > MAX_PAGES or usable < 480:
        raise ValueError("Unsupported page count or reserved area")
    if tuple(data[18:20]) not in ((1, 1), (2, 2)):
        raise ValueError("Unsupported read/write format")
    if data[21:24] != bytes((64, 32, 32)):
        raise ValueError("Invalid payload fractions")
    if u32(data, 52) != 0 or u32(data, 64) != 0:
        raise ValueError("Auto-vacuum/pointer-map layout not supported")
    change, declared, valid_for = u32(data,24), u32(data,28), u32(data,92)
    trusted = declared != 0 and change == valid_for
    if trusted and declared != pages:
        raise ValueError("Valid header page count disagrees with physical length")
    if not trusted:
        raise ValueError("Stale or zero header page count; obtain a consistent standalone copy")
    if u32(data,44) not in (1,2,3,4) or u32(data,56) not in (1,2,3):
        raise ValueError("Unsupported schema format or text encoding")
    return {"page_size": size, "page_count": pages, "reserved_bytes": data[20],
            "usable_bytes": usable, "write_version": data[18], "read_version": data[19],
            "change_counter": change, "header_page_count": declared,
            "version_valid_for": valid_for, "header_page_count_valid": trusted,
            "freelist_first_trunk": u32(data,32), "freelist_page_count": u32(data,36),
            "schema_format": u32(data,44), "text_encoding_raw": u32(data,56),
            "user_version": u32(data,60), "sqlite_version_raw": u32(data,96)}


def freelist(data, h):
    size, usable, count = h["page_size"], h["usable_bytes"], h["page_count"]
    trunk = h["freelist_first_trunk"]
    expected = h["freelist_page_count"]
    seen = {}
    if expected >= count or bool(trunk) != bool(expected):
        raise ValueError("Inconsistent freelist header")

    def add(number, role):
        if not 2 <= number <= count or number in seen:
            raise ValueError("Invalid, duplicate or cyclic freelist page reference")
        seen[number] = role
        if len(seen) > expected:
            raise ValueError("Freelist exceeds declared count")

    while trunk:
        add(trunk, "freelist_trunk")
        offset = (trunk-1)*size
        nxt, leaves = u32(data,offset), u32(data,offset+4)
        if leaves > usable//4-2:
            raise ValueError("Freelist trunk capacity exceeded")
        for i in range(leaves):
            add(u32(data,offset+8+4*i), "freelist_leaf")
        trunk = nxt
    if len(seen) != expected:
        raise ValueError("Freelist count mismatch")
    return seen


def page_shape(page, number, h, free):
    """Check local header/pointer/freeblock shape only, not B-tree reachability."""
    start = 100 if number == 1 else 0
    usable = h["usable_bytes"]
    tag = page[start]
    if tag not in TYPES:
        raise ValueError("Unknown B-tree page type")
    interior = tag in (2,5)
    if number == 1 and tag not in (5,13):
        raise ValueError("Invalid schema root page type")
    width = 12 if interior else 8
    n = u16(page,start+3)
    first_free = u16(page,start+1)
    content = u16(page,start+5) or 65536
    fragments = page[start+7]
    pointer_end = start+width+2*n
    if not pointer_end <= content <= usable or fragments > 60:
        raise ValueError("Invalid B-tree header bounds")
    pointers = [u16(page,start+width+2*i) for i in range(n)]
    if len(set(pointers)) != n or any(not content <= p < usable for p in pointers):
        raise ValueError("Invalid cell pointers")
    freeblocks = []
    node = first_free
    prev_end = content
    while node:
        if node < prev_end or node+4 > usable:
            raise ValueError("Invalid freeblock position or cycle")
        nxt, length = u16(page,node), u16(page,node+2)
        if length < 4 or node+length > usable:
            raise ValueError("Invalid freeblock length")
        if nxt and nxt < node+length:
            raise ValueError("Overlapping or cyclic freeblocks")
        freeblocks.append((node,node+length))
        prev_end = node+length
        node = nxt
    # Sorted interval scan avoids quadratic behavior on crafted pages.
    j = 0
    for p in sorted(pointers):
        while j < len(freeblocks) and freeblocks[j][1] <= p:
            j += 1
        if j < len(freeblocks) and freeblocks[j][0] <= p < freeblocks[j][1]:
            raise ValueError("Cell pointer inside freeblock")
    if interior:
        child = u32(page,start+8)
        if not 2 <= child <= h["page_count"] or child == number or child in free:
            raise ValueError("Invalid rightmost child reference")
        for p in pointers:
            if p+4 > usable:
                raise ValueError("Truncated interior cell child reference")
            child = u32(page,p)
            if not 2 <= child <= h["page_count"] or child == number or child in free:
                raise ValueError("Invalid interior child reference")
    return {"btree_shape": TYPES[tag], "cell_count": n, "cell_content_offset": content,
            "pointer_array_end": pointer_end, "unallocated_gap_bytes": content-pointer_end,
            "freeblock_count": len(freeblocks),
            "freeblock_bytes": sum(b-a for a,b in freeblocks), "fragmented_bytes_raw": fragments}


def parse(data):
    h = header(data)
    free = freelist(data,h)
    size = h["page_size"]
    pages = []
    for number in range(1,h["page_count"]+1):
        offset = (number-1)*size
        item = {"page": number, "file_offset": offset}
        if number in free:
            item["classification"] = free[number]
        else:
            try:
                shape = page_shape(data[offset:offset+size],number,h,free)
            except ValueError:
                if number == 1:
                    raise
                item["classification"] = "unclassified"
            else:
                item.update(shape)
                item["classification"] = "schema_root" if number == 1 else "btree_shape_candidate"
        pages.append(item)
    counts = {}
    for page in pages:
        role = page["classification"]
        counts[role] = counts.get(role,0)+1
    return {"format": 1, "kind": "sqlite_physical_structure",
            "source_sha256": hashlib.sha256(data).hexdigest(), "source_size": len(data),
            "header": h, "classification_counts": counts, "pages": pages,
            "limitations": ["Standalone main file only; WAL and rollback journals are not examined",
                            "Only local B-tree shape checked, not complete cell or tree validation",
                            "Non-root B-tree-shaped pages are candidates; overflow and other pages can resemble them",
                            "Freelist membership is not proof of recoverable deleted records",
                            "No record values, row recovery, raw page bytes or browser contents exported",
                            "Source must be independently preserved; hashes do not authenticate acquisition"]}


def report(source):
    path = Path(source).absolute()
    for suffix in ("-wal","-journal","-shm"):
        sidecar = path.with_name(path.name+suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError("Sidecar present; standalone main-file scope only")
    result = parse(sessionwork.read_source(path))
    for suffix in ("-wal","-journal","-shm"):
        sidecar = path.with_name(path.name+suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError("Sidecar appeared during examination")
    return result


def fixture(output):
    root = Path(output).resolve()
    root.mkdir(mode=0o700)
    path = root/"training.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA page_size=1024")
        db.execute("PRAGMA auto_vacuum=NONE")
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("CREATE TABLE training(id INTEGER PRIMARY KEY, data BLOB)")
        db.executemany("INSERT INTO training(data) VALUES(zeroblob(850))", [()]*40)
        db.commit()
        db.execute("DELETE FROM training WHERE id>3")
        db.commit()
        truth = {name:db.execute("PRAGMA "+name).fetchone()[0]
                 for name in ("page_size","page_count","freelist_count")}
        truth["remaining_rows"] = db.execute("SELECT count(*) FROM training").fetchone()[0]
        truth["integrity_check"] = db.execute("PRAGMA integrity_check").fetchone()[0]
    casework.write(root/"GROUND-TRUTH.json", {"synthetic":True, **truth})
    return {"synthetic":True, **truth}


def add_commands(sub):
    p = sub.add_parser("pages-fixture", help="Generate a SQLite-engine-created structural lab")
    p.add_argument("--output",required=True)
    for action in ("examine","verify"):
        p = sub.add_parser("pages-"+action,help="Examine or reproduce a main-file structure report")
        p.add_argument("--file",required=True)
        p.add_argument("--output",required=True)
        p.add_argument("--authorized",action="store_true",required=True)


def dispatch(args):
    if args.command == "pages-fixture":
        result = fixture(args.output)
    else:
        source = Path(args.file).absolute()
        target = Path(args.output).resolve()
        if target == source.resolve() or source.resolve().parent in target.parents:
            raise ValueError("Report must be outside the source directory")
        result = addonwork.output_report(report(source),target,args.command=="pages-verify")
    print(json.dumps(result,sort_keys=True))
