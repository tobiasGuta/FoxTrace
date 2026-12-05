import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import sessionwork as s


class TestSessions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fixture = self.root / "fixture"
        s.fixture(self.fixture)
        self.source = self.fixture / "sessionstore.jsonlz4"
        self.output = self.root / "report.json"

    def test_fixture_report(self):
        before = self.source.read_bytes()
        result = s.examine(self.source, self.output)
        self.assertEqual((result["window_count"], result["tab_count"], result["entry_count"]), (1, 2, 3))
        value = json.loads(self.output.read_text())
        entries = value["windows"][0]["tabs"][0]["entries"]
        self.assertEqual(entries[1]["origin"], "https://docs.example.test")
        self.assertEqual(entries[1]["source_pointer"], "/windows/0/tabs/0/entries/1")
        self.assertTrue(entries[1]["current_entry"])
        self.assertFalse(entries[0]["current_entry"])
        self.assertEqual(before, self.source.read_bytes())
        self.assertTrue(s.verify(self.source, self.output)["verified"])

    def test_match_overlap(self):
        # One literal 'a', 15 overlapping match bytes, five final literals.
        block = b"\x1b" + b"a" + b"\x01\x00" + b"\x50" + b"12345"
        self.assertEqual(s.decode(s.MAGIC + (21).to_bytes(4, "little") + block), b"a"*16 + b"12345")

    def test_extended_match(self):
        block = b"\x1f" + b"a" + b"\x01\x00" + b"\x01" + b"\x50" + b"12345"
        self.assertEqual(s.decode(s.MAGIC + (26).to_bytes(4, "little") + block), b"a"*21 + b"12345")

    def test_literal_extensions(self):
        for n in (1, 14, 15, 270, 525, 4096):
            self.assertEqual(s.decode(s.literal_fixture(b"x"*n)), b"x"*n)

    def test_bad_header(self):
        with self.assertRaises(ValueError):
            s.decode(b"invalid")

    def test_size_limit(self):
        with self.assertRaises(ValueError):
            s.decode(s.MAGIC + (s.MAX_OUTPUT + 1).to_bytes(4, "little") + b"\x00")

    def test_zero_offset(self):
        with self.assertRaises(ValueError):
            s.decode(s.MAGIC + (21).to_bytes(4, "little") + b"\x1ba\x00\x00\x5012345")

    def test_truncated(self):
        data = s.literal_fixture(b"hello world")
        with self.assertRaises(ValueError):
            s.decode(data[:-1])

    def test_size_mismatch(self):
        with self.assertRaises(ValueError):
            s.decode(s.MAGIC + (10).to_bytes(4, "little") + b"\x10a")

    def test_missing_terminal(self):
        with self.assertRaises(ValueError):
            s.decode(s.MAGIC + (5).to_bytes(4, "little") + b"\x10a\x01\x00")

    def test_privacy(self):
        raw = json.dumps({"windows":[{"tabs":[{"entries":[
            {"url":"https://user:pass@example.test:443/secret?token=secret#secret", "title":"secret"},
            {"url":"data:text/plain,secret"}], "formdata":{"secret":"secret"},
            "storage":{"secret":"secret"}}]}], "cookies":[{"value":"secret"}]}).encode()
        result = s.extract(raw)
        text = json.dumps(result)
        self.assertNotIn("secret", text)
        self.assertNotIn("pass", text)
        self.assertEqual(result["windows"][0]["tabs"][0]["entries"][0]["origin"], "https://example.test")
        self.assertIsNone(result["windows"][0]["tabs"][0]["entries"][1]["origin"])

    def test_bad_schema(self):
        for raw in (b"{}", b'{"windows":{}}', b'{"windows":[1]}', b'{"windows":[],"windows":[]}'):
            with self.assertRaises(ValueError):
                s.extract(raw)

    def test_entry_limit(self):
        with mock.patch.object(s, "MAX_ENTRIES", 1):
            with self.assertRaises(ValueError):
                s.report(self.source)

    def test_no_overwrite(self):
        self.output.write_text("keep")
        with self.assertRaises(FileExistsError):
            s.examine(self.source, self.output)
        self.assertEqual(self.output.read_text(), "keep")

    def test_output_isolation(self):
        with self.assertRaises(ValueError):
            s.examine(self.source, self.fixture / "report.json")

    def test_tamper(self):
        s.examine(self.source, self.output)
        value = json.loads(self.output.read_text())
        value["entry_count"] = 99
        self.output.write_text(json.dumps(value))
        with self.assertRaises(ValueError):
            s.verify(self.source, self.output)

    def test_invalid_index(self):
        data = b'{"windows":[{"selected":99,"tabs":[{"index":0,"entries":[{"url":"https://example.test"}]}]}]}'
        tab = s.extract(data)["windows"][0]["tabs"][0]
        self.assertIsNone(tab["current_entry_index"])
        self.assertIsNone(tab["entries"][0]["current_entry"])

    def test_origin(self):
        self.assertEqual(s.origin("http://[::1]:8080/a"), "http://[::1]:8080")
        self.assertIsNone(s.origin("https://example.test:bad"))
        self.assertIsNone(s.origin("file:///private/path"))

    def test_malformed_no_report(self):
        self.source.write_bytes(b"bad")
        with self.assertRaises(ValueError):
            s.examine(self.source, self.output)
        self.assertFalse(self.output.exists())
