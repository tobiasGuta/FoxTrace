"""Acquisition-only shared package contract, independent of forensic parsers.

Research use: explicitly selected, already acquired, quiescent Places files.
No browser discovery, database connection, network, execution or live snapshot.
"""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat

FORMAT = "foxtrace-evidence-package-v1"
NAMES = ("places.sqlite", "places.sqlite-wal", "places.sqlite-shm")
MAX_FILE = 512 * 1024 * 1024
MAX_MANIFEST = 65536
BLOCK = 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def ordinary(path, directory=False):
    s = path.lstat()
    if (not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
            or getattr(s, "st_file_attributes", 0) & 0x400):
        raise ValueError("Non-ordinary file or directory")
    return s


def directory(path):
    path = Path(path).absolute()
    ordinary(path, True)
    return path.resolve(strict=True)


def exists(path):
    return path.exists() or path.is_symlink()


def signature(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def same_open(path_stat, handle_stat, *, windows=os.name == "nt"):
    # Windows stat and fstat may report different file identifiers and
    # timestamp precision. Compare each API against itself across the read;
    # do not claim cross-API identity verification on Windows.
    return (path_stat.st_size == handle_stat.st_size if windows
            else signature(path_stat) == signature(handle_stat))


def read_file(path, limit, destination=None, retain=False):
    """Read bounded bytes, compare identity/stat and optionally copy exclusively."""
    before = ordinary(path)
    if before.st_size > limit:
        raise ValueError("Input exceeds size limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    chunks = []
    count = 0
    with os.fdopen(os.open(path, flags), "rb") as src:
        initial = os.fstat(src.fileno())
        if not stat.S_ISREG(initial.st_mode) or not same_open(before, initial):
            raise ValueError("Source changed before read")
        def consume(out):
            nonlocal count
            while True:
                block = src.read(min(BLOCK, limit-count+1))
                if not block:
                    break
                count += len(block)
                if count > limit:
                    raise ValueError("Input grew beyond limit")
                digest.update(block)
                if retain:
                    chunks.append(block)
                if out is not None:
                    out.write(block)
        if destination is None:
            consume(None)
        else:
            with destination.open("xb") as out:
                consume(out)
                out.flush()
                os.fsync(out.fileno())
        final = os.fstat(src.fileno())
    after = ordinary(path)
    if signature(initial) != signature(final) or signature(before) != signature(after) or not same_open(after, final) or count != before.st_size:
        raise ValueError("Source changed during read")
    return {"size": count, "sha256": digest.hexdigest(), "mtime_ns": before.st_mtime_ns}, b"".join(chunks)


def inventory(profile):
    if exists(profile / "places.sqlite-journal"):
        raise ValueError("Rollback journal present; use consistent acquired evidence")
    result = {}
    for name in NAMES:
        path = profile/name
        if exists(path):
            result[name] = read_file(path, MAX_FILE)[0]
    if "places.sqlite" not in result:
        raise ValueError("Missing Places main file")
    if "places.sqlite-shm" in result and "places.sqlite-wal" not in result:
        raise ValueError("SHM without WAL; incomplete source set")
    return result


def identifier(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 128 or not value.isprintable():
        raise ValueError("Identifiers must be printable and nonempty (max 128 characters)")
    return value.strip()


def encode(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2)+"\n").encode("ascii")


def write(path, data):
    with path.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def checksums(files, manifest_hash):
    return ("".join(f"{files[name]['sha256']}  artifacts/{name}\n" for name in sorted(files)) +
            f"{manifest_hash}  acquisition.json\n").encode("ascii")


def collect(profile, output, *, operator, source_id, acquisition_ref, collector_version):
    provenance = {key: identifier(value) for key,value in (
        ("operator",operator),("source_id",source_id),("acquisition_ref",acquisition_ref))}
    source = directory(profile)
    target = Path(output).resolve()
    directory(target.parent)
    if exists(target) or source == target or source in target.parents or target in source.parents:
        raise ValueError("Use a new package directory separate from source")
    before = inventory(source)
    if shutil.disk_usage(target.parent).free < sum(x["size"] for x in before.values()) + 1024*1024:
        raise ValueError("Insufficient estimated destination space")
    target.mkdir(mode=0o700)
    marker = target/"INCOMPLETE"
    write(marker,b"incomplete\n")
    artifacts = target/"artifacts"
    artifacts.mkdir(mode=0o700)
    started = now()
    for name, expected in before.items():
        copied, _ = read_file(source/name, MAX_FILE, artifacts/name)
        dest, _ = read_file(artifacts/name, MAX_FILE)
        if copied != expected or (dest["sha256"],dest["size"]) != (expected["sha256"],expected["size"]):
            raise ValueError("Evidence copy mismatch")
    if inventory(source) != before:
        raise ValueError("Source inventory changed")
    manifest = {"format": FORMAT, "collector_version": identifier(collector_version),
                "package_id": identifier(target.name), "scope": "previously_acquired_quiescent_places",
                "operator_provenance": provenance, "copy_started_utc": started,
                "copy_verified_utc": now(), "files": before}
    encoded = encode(manifest)
    digest = hashlib.sha256(encoded).hexdigest()
    write(target/"acquisition.json",encoded)
    write(target/"SHA256SUMS",checksums(before,digest))
    # Validate before declaring completion, then validate the completed package.
    _verify(target,digest,allow_incomplete=True)
    marker.unlink()
    return verify(target)


def no_duplicates(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest key")
        result[key] = value
    return result


def _verify(root, expected=None, allow_incomplete=False):
    names = {"artifacts","acquisition.json","SHA256SUMS"}
    if allow_incomplete:
        names.add("INCOMPLETE")
    if {p.name for p in root.iterdir()} != names:
        raise ValueError("Incomplete package or unexpected package contents")
    info, raw = read_file(root/"acquisition.json",MAX_MANIFEST,retain=True)
    actual_hash = info["sha256"]
    if expected is not None and (not isinstance(expected,str) or not HEX.fullmatch(expected) or expected != actual_hash):
        raise ValueError("Externally supplied manifest digest mismatch")
    try:
        manifest = json.loads(raw.decode("ascii"),object_pairs_hook=no_duplicates)
    except (UnicodeError,RecursionError) as exc:
        raise ValueError("Invalid manifest") from exc
    if not isinstance(manifest,dict) or set(manifest) != {"format","collector_version","package_id","scope","operator_provenance","copy_started_utc","copy_verified_utc","files"}:
        raise ValueError("Unsupported manifest schema")
    if manifest["format"] != FORMAT or manifest["scope"] != "previously_acquired_quiescent_places":
        raise ValueError("Unsupported package version or scope")
    for key in ("collector_version","package_id","copy_started_utc","copy_verified_utc"):
        identifier(manifest[key])
    provenance = manifest["operator_provenance"]
    if not isinstance(provenance,dict) or set(provenance) != {"operator","source_id","acquisition_ref"}:
        raise ValueError("Invalid provenance")
    for value in provenance.values():
        identifier(value)
    files = manifest["files"]
    if not isinstance(files,dict) or "places.sqlite" not in files or not set(files).issubset(NAMES):
        raise ValueError("Unsupported file inventory")
    if "places.sqlite-shm" in files and "places.sqlite-wal" not in files:
        raise ValueError("Incomplete WAL group")
    artifacts = directory(root/"artifacts")
    if set(files) != {p.name for p in artifacts.iterdir()}:
        raise ValueError("Unexpected artifact inventory")
    for name, record in files.items():
        if (not isinstance(record,dict) or set(record) != {"size","sha256","mtime_ns"}
                or type(record["size"]) is not int or not 0 <= record["size"] <= MAX_FILE
                or type(record["mtime_ns"]) is not int or not isinstance(record["sha256"],str)
                or not HEX.fullmatch(record["sha256"])):
            raise ValueError("Invalid file metadata")
        observed,_ = read_file(artifacts/name,MAX_FILE)
        if (observed["size"],observed["sha256"]) != (record["size"],record["sha256"]):
            raise ValueError("Artifact integrity mismatch")
    _, sums = read_file(root/"SHA256SUMS",MAX_MANIFEST,retain=True)
    if sums != checksums(files,actual_hash):
        raise ValueError("Checksum inventory mismatch")
    return {"verified":True, "format":FORMAT, "package_id":manifest["package_id"],
            "manifest_sha256":actual_hash, "artifact_count":len(files),
            "external_manifest_digest_matched":expected is not None,
            "limitations":"Internal consistency only; external hash is not a signature or proof of original acquisition"}


def verify(package, expected=None):
    return _verify(directory(package),expected)
