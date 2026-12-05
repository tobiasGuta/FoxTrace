"""Read-only examination of one explicitly selected, already acquired session file."""
import hashlib
import json
import os
from pathlib import Path
import stat
from urllib.parse import urlsplit

MAGIC = b"mozLz40\x00"
MAX_INPUT = 20 * 1024 * 1024
MAX_OUTPUT = 16 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_TABS = 5000
MAX_WINDOWS = 500


def decode(data):
    if len(data) > MAX_INPUT or len(data) < 13 or data[:8] != MAGIC:
        raise ValueError("Invalid or oversized Mozilla LZ4 input")
    declared = int.from_bytes(data[8:12], "little")
    if not 0 < declared <= MAX_OUTPUT:
        raise ValueError("Unsupported decompressed size")
    block = memoryview(data)[12:]
    out = bytearray()
    pos = 0
    last_match_start = None

    def length(n):
        nonlocal pos
        if n == 15:
            while True:
                if pos >= len(block):
                    raise ValueError("Truncated LZ4 length")
                extra = block[pos]
                pos += 1
                n += extra
                if n > declared:
                    raise ValueError("LZ4 length exceeds declared output")
                if extra != 255:
                    break
        return n

    while pos < len(block):
        token = block[pos]
        pos += 1
        literals = length(token >> 4)
        if pos + literals > len(block) or len(out) + literals > declared:
            raise ValueError("Invalid literal length")
        out.extend(block[pos:pos + literals])
        pos += literals
        if pos == len(block):
            if len(out) != declared:
                raise ValueError("Decompressed size mismatch")
            if last_match_start is not None and (literals < 5 or declared - last_match_start < 12):
                raise ValueError("Invalid LZ4 terminal sequence")
            return bytes(out)
        if pos + 2 > len(block):
            raise ValueError("Truncated match offset")
        offset = block[pos] | (block[pos + 1] << 8)
        pos += 2
        if not 0 < offset <= len(out):
            raise ValueError("Invalid match offset")
        count = length(token & 15) + 4
        if len(out) + count > declared:
            raise ValueError("Match exceeds declared output")
        last_match_start = len(out)
        # Overlapping matches repeat the previous offset-byte sequence.
        seed = bytes(out[-offset:])
        repeats, tail = divmod(count, offset)
        out.extend(seed * repeats)
        out.extend(seed[:tail])
    raise ValueError("Missing final literal sequence")


def reject_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key")
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError("Nonstandard JSON constant")


def array(value, label):
    if not isinstance(value, list):
        raise ValueError("Expected array: " + label)
    return value


def obj(value, label):
    if not isinstance(value, dict):
        raise ValueError("Expected object: " + label)
    return value


def origin(value):
    """Minimize output: never emit userinfo, path, query, fragment or opaque URLs."""
    if not isinstance(value, str) or len(value) > 8192:
        return None
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        return None
    try:
        p = urlsplit(value)
        if p.scheme not in ("http", "https") or not p.hostname:
            return None
        host = p.hostname.encode("idna").decode("ascii").lower()
        if not host or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-:" for c in host):
            return None
        host = "[" + host + "]" if ":" in host else host
        port = p.port
        default = 80 if p.scheme == "http" else 443
        return p.scheme + "://" + host + (":" + str(port) if port is not None and port != default else "")
    except (ValueError, UnicodeError):
        return None


def index(value, count, absent_default=None):
    if value is None:
        return absent_default
    if type(value) is not int or not 1 <= value <= count:
        return None
    return value


def extract(raw):
    try:
        state = obj(json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates,
                               parse_constant=reject_constant), "session")
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid or excessively nested session JSON") from exc
    windows = array(state.get("windows"), "windows")
    if len(windows) > MAX_WINDOWS:
        raise ValueError("Window limit exceeded")
    result = []
    tabs_total = entries_total = 0
    for wi, item in enumerate(windows, 1):
        win = obj(item, "window")
        tabs = array(win.get("tabs"), "tabs")
        tabs_total += len(tabs)
        if tabs_total > MAX_TABS:
            raise ValueError("Tab limit exceeded")
        selected = index(win.get("selected"), len(tabs))
        tab_records = []
        for ti, item in enumerate(tabs, 1):
            tab = obj(item, "tab")
            entries = array(tab.get("entries"), "entries")
            entries_total += len(entries)
            if entries_total > MAX_ENTRIES:
                raise ValueError("Entry limit exceeded")
            current = index(tab.get("index"), len(entries), len(entries) or None)
            observations = []
            for ei, item in enumerate(entries, 1):
                nav = obj(item, "navigation entry")
                observations.append({"entry_index": ei, "origin": origin(nav.get("url")),
                                     "current_entry": None if current is None else ei == current,
                                     "source_pointer": f"/windows/{wi-1}/tabs/{ti-1}/entries/{ei-1}"})
            tab_records.append({"tab_index": ti, "current_entry_index": current,
                                "selected_tab": None if selected is None else selected == ti,
                                "entries": observations})
        result.append({"window_index": wi, "selected_tab_index": selected, "tabs": tab_records})
    return {"window_count": len(windows), "tab_count": tabs_total, "entry_count": entries_total,
            "windows": result}


def read_source(path):
    path = Path(path).absolute()
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400 or st.st_size > MAX_INPUT:
        raise ValueError("Session input must be an ordinary bounded file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        start = os.fstat(stream.fileno())
        if not stat.S_ISREG(start.st_mode):
            raise ValueError("Invalid source type")
        data = stream.read(MAX_INPUT + 1)
        end = os.fstat(stream.fileno())
    final = path.lstat()
    def signature(s):
        return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
    if (len(data) > MAX_INPUT or len(data) != start.st_size or
            signature(st) != signature(start) or signature(start) != signature(end)
            or signature(end) != signature(final)):
        raise ValueError("Session file changed during reading")
    return data


def report(source):
    data = read_source(source)
    raw = decode(data)
    return {"format": 1, "kind": "session_snapshot", "source_sha256": hashlib.sha256(data).hexdigest(),
            "source_size": len(data), "decoded_size": len(raw),
            "scope": "Top-level open window/tab navigation entries; origin-only",
            "limitations": ["Session state is not a confirmed visit timeline",
                            "Closed windows/tabs, nested frames and other fields excluded",
                            "No URL paths, titles, form contents, cookies or storage exported",
                            "Hashes do not authenticate acquisition; source must be independently preserved"],
            **extract(raw)}


def examine(source, output):
    source = Path(source).absolute()
    output = Path(output).resolve()
    if output == source.resolve() or source.resolve().parent in output.parents:
        raise ValueError("Report must be outside the session source directory")
    value = report(source)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=True, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    return {"entry_count": value["entry_count"], "tab_count": value["tab_count"],
            "window_count": value["window_count"], "source_sha256": value["source_sha256"],
            "report_sha256": hashlib.sha256(output.read_bytes()).hexdigest()}


def verify(source, output):
    # Reproduce the entire report from independently retained evidence.
    expected = report(source)
    path = Path(output)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400 or st.st_size > 32 * 1024 * 1024:
        raise ValueError("Invalid session report")
    with path.open("r", encoding="utf-8") as stream:
        actual = json.load(stream, object_pairs_hook=reject_duplicates, parse_constant=reject_constant)
    if actual != expected:
        raise ValueError("Session report does not match source")
    return {"verified": True, "source_sha256": expected["source_sha256"],
            "limitations": "Reproduced report matches supplied source; not authenticated"}


def literal_fixture(raw):
    n = len(raw)
    block = bytearray([min(n, 15) << 4])
    if n >= 15:
        extra = n - 15
        block.extend(b"\xff" * (extra // 255))
        block.append(extra % 255)
    block.extend(raw)
    return MAGIC + n.to_bytes(4, "little") + block


def fixture(output):
    root = Path(output).resolve()
    root.mkdir(mode=0o700)
    state = {"windows": [{"selected": 1, "tabs": [{"index": 2, "entries": [
        {"url": "https://example.test/first"},
        {"url": "https://docs.example.test/second?demo=synthetic#fragment"}
    ]}, {"entries": [{"url": "about:blank"}]}]}]}
    data = literal_fixture(json.dumps(state).encode("utf-8"))
    with (root / "sessionstore.jsonlz4").open("xb") as stream:
        stream.write(data)
    return {"synthetic": True, "windows": 1, "tabs": 2, "entries": 3}


def add_commands(sub):
    p = sub.add_parser("session-fixture", help="Generate a synthetic compressed session")
    p.add_argument("--output", required=True)
    for command in ("session-examine", "session-verify"):
        p = sub.add_parser(command, help="Examine or reproduce an origin-only session report")
        p.add_argument("--file", required=True, help="Explicit previously acquired session file")
        p.add_argument("--output", required=True, help="Separate JSON report path")
        p.add_argument("--authorized", action="store_true", required=True)


def dispatch(args):
    if args.command == "session-fixture":
        result = fixture(args.output)
    elif args.command == "session-examine":
        result = examine(args.file, args.output)
    else:
        result = verify(args.file, args.output)
    print(json.dumps(result, sort_keys=True))
