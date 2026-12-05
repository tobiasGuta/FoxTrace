"""Bounded, metadata-only research examination of a selected Cache2 entry.

Format references: Mozilla CacheFileMetadata.{h,cpp}, CacheHashUtils.{h,cpp}.
Checksum algorithm: Bob Jenkins' public-domain lookup2 (evahash).
No payload, HTTP header values, raw keys or context attributes are exported.
"""
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import struct

import addonwork
import sessionwork

CHUNK = 256 * 1024
MAX_METADATA = 1024 * 1024
MAX_KEY = 65536
MAX_ELEMENTS = 4096
MASK = 0xffffffff


def mix(words):
    # Jenkins lookup2, unsigned 32-bit modular arithmetic.
    for i, (direction, bits) in enumerate(
            (("r", 13), ("l", 8), ("r", 13), ("r", 12), ("l", 16),
             ("r", 5), ("r", 3), ("l", 10), ("r", 15))):
        a, b, c = i % 3, (i + 1) % 3, (i + 2) % 3
        shifted = words[c] >> bits if direction == "r" else words[c] << bits
        words[a] = (((words[a] - words[b] - words[c]) & MASK) ^ shifted) & MASK
    return words


def hash32(data):
    words = [0x9e3779b9, 0x9e3779b9, 0]
    end = len(data) // 12 * 12
    for offset in range(0, end, 12):
        values = struct.unpack_from("<III", data, offset)
        words = mix([(x + y) & MASK for x, y in zip(words, values)])
    tail = data[end:]
    words[0] = (words[0] + int.from_bytes(tail[:4], "little")) & MASK
    words[1] = (words[1] + int.from_bytes(tail[4:8], "little")) & MASK
    words[2] = (words[2] + len(data) + (int.from_bytes(tail[8:], "little") << 8)) & MASK
    return mix(words)[2]


def timestamp(raw, expiry=False):
    if raw == 0 or (expiry and raw == MASK):
        return None
    return (dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) +
            dt.timedelta(seconds=raw)).isoformat().replace("+00:00", "Z")


def parse(data, name=""):
    if not 41 <= len(data) <= sessionwork.MAX_INPUT:
        raise ValueError("Invalid Cache2 file size")
    offset = struct.unpack_from(">I", data, len(data)-4)[0]
    if offset & 0x80000000:
        raise ValueError("Encrypted or unsupported Cache2 offset flag")
    if offset > len(data)-41 or len(data)-offset > MAX_METADATA:
        raise ValueError("Invalid or oversized metadata offset")
    chunks = (offset + CHUNK - 1) // CHUNK
    header = offset + 4 + 2 * chunks
    if header + 32 > len(data)-4:
        raise ValueError("Truncated Cache2 header")
    version, fetch, fetched, modified, frecency, expiry, keysize, flags = struct.unpack_from(">8I", data, header)
    if version not in (3, 4):
        raise ValueError("Unsupported Cache2 version")
    trailer = 8 if version == 4 else 4
    end = len(data)-trailer
    if version == 4 and struct.unpack_from(">I", data, end)[0] != 4:
        raise ValueError("Version 4 trailer mismatch")
    start = header + 32
    key_end = start + keysize
    if not 0 < keysize <= MAX_KEY or key_end >= end:
        raise ValueError("Invalid Cache2 key length")
    key = data[start:key_end]
    if data[key_end] != 0 or b"\0" in key:
        raise ValueError("Invalid Cache2 key terminator")
    expected = struct.unpack_from(">I", data, offset)[0]
    if hash32(data[offset+4:end]) != expected:
        raise ValueError("Cache2 metadata checksum mismatch")
    elements = data[key_end+1:end]
    # Validate structure without decoding or exporting arbitrary element contents.
    terminators = elements.count(b"\0")
    if elements and (elements[-1] != 0 or terminators % 2 or terminators > 2*MAX_ELEMENTS):
        raise ValueError("Invalid Cache2 metadata elements")
    key_name = hashlib.sha1(key).hexdigest().upper()
    # Only recognize the unscoped key form; do not guess URI boundaries in scoped keys.
    origin = None
    if key.startswith(b":"):
        try:
            origin = sessionwork.origin(key[1:].decode("utf-8"))
        except UnicodeError:
            pass
    return {
        "format": 1, "kind": "cache2_metadata",
        "source_sha256": hashlib.sha256(data).hexdigest(), "source_size": len(data),
        "cache_version": version, "data_size": offset, "metadata_offset": offset,
        "header_offset": header, "key_offset": start, "key_size": keysize,
        "metadata_checksum_offset": offset, "metadata_checksum_raw": expected,
        "metadata_checksum_verified": True, "chunk_hash_count": chunks,
        "chunk_hashes_verified": False,
        "key_sha1": key_name,
        "filename_matches_key_sha1": name.upper() == key_name if re.fullmatch(r"[a-fA-F0-9]{40}", name) else None,
        "origin": origin, "fetch_count_raw": fetch,
        "last_fetched_raw_s": fetched, "last_fetched_utc": timestamp(fetched),
        "last_modified_raw_s": modified, "last_modified_utc": timestamp(modified),
        "expiration_raw_s": expiry, "expiration_utc": timestamp(expiry, True),
        "frecency_raw": frecency, "flags_raw": flags,
        "element_pair_count": terminators // 2, "footer_size": trailer,
        "limitations": [
            "Cache presence does not establish deliberate navigation or a person viewing content",
            "Metadata checksum is noncryptographic; data chunk checksums are not validated",
            "Only unencrypted versions 3 and 4; scoped key origins are not interpreted",
            "No resource bodies, HTTP header values or raw keys exported",
            "Source must be independently preserved; hashes do not authenticate acquisition"
        ]
    }


def report(source):
    path = Path(source).absolute()
    return parse(sessionwork.read_source(path), path.name)


def synthetic_entry(version=3, body=b"synthetic body", key=b":https://example.test/resource?synthetic=1",
                    elements=b"response-head\0HTTP/1.1 200 OK\r\nX-Lab: synthetic\r\n\0"):
    if version not in (3, 4):
        raise ValueError("Unsupported fixture version")
    # The on-disk 16-bit chunk hash array is opaque to the examiner.
    hashes = b"".join(struct.pack("<H", hash32(body[i:i+CHUNK]) & 0xffff)
                      for i in range(0, len(body), CHUNK))
    header = struct.pack(">8I", version, 2, 10, 9, 42, 60, len(key), 0)
    metadata = hashes + header + key + b"\0" + elements
    footer = (struct.pack(">I", 4) if version == 4 else b"") + struct.pack(">I", len(body))
    return body + struct.pack(">I", hash32(metadata)) + metadata + footer


def fixture(output):
    root = Path(output).resolve()
    root.mkdir(mode=0o700)
    for version in (3, 4):
        with (root / f"entry-v{version}.cache").open("xb") as stream:
            stream.write(synthetic_entry(version))
    return {"synthetic": True, "versions": [3, 4], "data_size": 14, "chunk_hash_count": 1}


def add_commands(sub):
    p = sub.add_parser("cache-fixture", help="Generate synthetic unencrypted Cache2 entries")
    p.add_argument("--output", required=True)
    for action in ("examine", "verify"):
        p = sub.add_parser("cache-" + action, help="Examine or reproduce a Cache2 metadata report")
        p.add_argument("--file", required=True, help="Explicit previously acquired cache entry")
        p.add_argument("--output", required=True, help="Separate JSON report path")
        p.add_argument("--authorized", action="store_true", required=True)


def dispatch(args):
    if args.command == "cache-fixture":
        result = fixture(args.output)
    else:
        source = Path(args.file).absolute()
        target = Path(args.output).resolve()
        if target == source.resolve() or source.resolve().parent in target.parents:
            raise ValueError("Report must be outside the source directory")
        result = addonwork.output_report(report(source), target, args.command == "cache-verify")
    print(json.dumps(result, sort_keys=True))
