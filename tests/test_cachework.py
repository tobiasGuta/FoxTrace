import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

import addonwork
import cachework as c


class TestCache(unittest.TestCase):
    def test_lookup2_empty(self):
        self.assertEqual(c.hash32(b""), 0xbd49d10d)

    def test_versions(self):
        for version in (3, 4):
            r = c.parse(c.synthetic_entry(version))
            self.assertEqual(r["cache_version"], version)
            self.assertEqual(r["footer_size"], 4 if version == 3 else 8)
            self.assertEqual(r["data_size"], 14)
            self.assertEqual(r["header_offset"], 20)
            self.assertEqual(r["key_offset"], 52)
            self.assertEqual(r["origin"], "https://example.test")
            self.assertEqual(r["last_fetched_utc"], "1970-01-01T00:00:10Z")
            self.assertTrue(r["metadata_checksum_verified"])
            self.assertFalse(r["chunk_hashes_verified"])

    def test_empty_body(self):
        r = c.parse(c.synthetic_entry(body=b""))
        self.assertEqual(r["chunk_hash_count"], 0)
        self.assertEqual(r["header_offset"], 4)

    def test_multiple_chunks(self):
        r = c.parse(c.synthetic_entry(body=b"a"*(c.CHUNK+1)))
        self.assertEqual(r["chunk_hash_count"], 2)
        self.assertEqual(r["header_offset"], c.CHUNK+9)

    def test_metadata_corruption(self):
        data = bytearray(c.synthetic_entry())
        data[25] ^= 1
        with self.assertRaises(ValueError):
            c.parse(data)

    def test_body_not_validated(self):
        data = bytearray(c.synthetic_entry())
        before = c.parse(data)
        data[0] ^= 1
        after = c.parse(data)
        self.assertNotEqual(before["source_sha256"], after["source_sha256"])
        self.assertTrue(after["metadata_checksum_verified"])
        self.assertFalse(after["chunk_hashes_verified"])

    def test_offset(self):
        for offset in (0xffffffff, 999999):
            with self.assertRaises(ValueError):
                c.parse(c.synthetic_entry()[:-4] + struct.pack(">I", offset))

    def test_encrypted_flag(self):
        data = c.synthetic_entry(4)
        with self.assertRaisesRegex(ValueError, "Encrypted"):
            c.parse(data[:-4] + struct.pack(">I", 0x8000000e))

    def test_wrong_trailer(self):
        data = c.synthetic_entry(4)
        with self.assertRaises(ValueError):
            c.parse(data[:-8] + struct.pack(">I", 3) + data[-4:])

    def test_unknown_version(self):
        data = bytearray(c.synthetic_entry())
        data[20:24] = struct.pack(">I", 99)
        with self.assertRaisesRegex(ValueError, "version"):
            c.parse(data)

    def test_elements(self):
        for elements in (b"bad", b"name\0", b"name\0value"):
            with self.assertRaises(ValueError):
                c.parse(c.synthetic_entry(elements=elements))

    def test_key_terminator(self):
        with self.assertRaises(ValueError):
            c.parse(c.synthetic_entry(key=b":https://example.test\0bad"))

    def test_key_filename(self):
        key = b":https://example.test/"
        data = c.synthetic_entry(key=key)
        name = hashlib.sha1(key).hexdigest().upper()
        self.assertTrue(c.parse(data, name)["filename_matches_key_sha1"])
        self.assertFalse(c.parse(data, "A"*40)["filename_matches_key_sha1"])
        self.assertIsNone(c.parse(data, "renamed")["filename_matches_key_sha1"])

    def test_redaction(self):
        data = c.synthetic_entry(key=b":https://user:secret@example.test/private?secret=yes",
                                 elements=b"response-head\0Set-Cookie: secret\0")
        text = json.dumps(c.parse(data))
        self.assertNotIn("secret", text)
        self.assertNotIn("private", text)
        self.assertNotIn("Set-Cookie", text)
        self.assertNotIn("synthetic body", text)
        self.assertIsNone(c.parse(c.synthetic_entry(key=b"Ocontext,:https://example.test/"))["origin"])

    def test_limits(self):
        with mock.patch.object(c, "MAX_METADATA", 32):
            with self.assertRaises(ValueError):
                c.parse(c.synthetic_entry())

    def test_truncations(self):
        data = c.synthetic_entry()
        for n in (0, 1, 20, len(data)-1):
            with self.assertRaises(ValueError):
                c.parse(data[:n])

    def test_fixture_report_verify(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "fixture"
            c.fixture(source)
            p = source / "entry-v3.cache"
            before = p.read_bytes()
            value = c.report(p)
            out = root / "report.json"
            addonwork.output_report(value, out)
            self.assertTrue(addonwork.output_report(c.report(p), out, True)["verified"])
            self.assertEqual(before, p.read_bytes())
            with self.assertRaises(FileExistsError):
                addonwork.output_report(value, out)
            out.write_text("{}")
            with self.assertRaises(ValueError):
                addonwork.output_report(value, out, True)

    def test_expiry_sentinel(self):
        self.assertIsNone(c.timestamp(0))
        self.assertIsNone(c.timestamp(c.MASK, True))
