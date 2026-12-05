import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

import addonwork
import walwork as w


def make_wal(specs, endian="<"):
    magic = 0x377f0682 if endian == "<" else 0x377f0683
    head = struct.pack(">6I", magic, 3007000, 512, 0, 11, 22)
    rolling = w.checksum(head, endian)
    data = head + struct.pack(">2I", *rolling)
    for page, commit in specs:
        first = struct.pack(">2I", page, commit)
        payload = bytes([page % 256])*512
        rolling = w.checksum(first+payload, endian, rolling)
        data += first + struct.pack(">4I", 11,22,*rolling) + payload
    return data


class TestWAL(unittest.TestCase):
    def test_sqlite_ground_truth(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)/"fixture"
            truth = w.fixture(root)
            source = root/"training.sqlite-wal"
            before = source.read_bytes()
            r = w.report(source)
            self.assertEqual(r["transaction_count"], truth["committed_transactions"])
            self.assertEqual(r["header"]["page_size"], truth["page_size"])
            self.assertEqual(r["transactions"][-1]["database_pages_at_commit"], truth["last_database_page_count"])
            self.assertEqual(r["stop_reason"], "end_of_file")
            self.assertEqual(r["uncommitted_valid_frame_count"], 0)
            self.assertEqual(source.read_bytes(), before)
            self.assertEqual(truth["row_counts_after_commits"], [1,2,1])
            self.assertEqual(truth["integrity_check"], "ok")

    def test_checksum_vector(self):
        self.assertEqual(w.checksum(struct.pack("<4I",1,2,3,4),"<"),(7,14))
        self.assertEqual(w.checksum(struct.pack(">4I",1,2,3,4),">"),(7,14))

    def test_byte_orders(self):
        for endian in ("<",">"):
            r = w.parse(make_wal([(2,0),(3,3),(2,3)],endian))
            self.assertEqual(r["valid_frame_count"],3)
            self.assertEqual(r["transaction_count"],2)
            self.assertEqual(r["header"]["checksum_word_order"],"little" if endian=="<" else "big")

    def test_offsets(self):
        r = w.parse(make_wal([(2,0),(3,3)]))
        self.assertEqual([x["file_offset"] for x in r["frames"]],[32,568])
        self.assertEqual(r["frames"][0]["page_image_offset"],56)

    def test_uncommitted(self):
        r = w.parse(make_wal([(2,3),(2,0),(3,0)]))
        self.assertEqual(r["committed_frame_count"],1)
        self.assertEqual(r["uncommitted_valid_frame_count"],2)
        self.assertEqual(r["frames"][0]["page_version_status"],"latest_committed_wal_reference")
        self.assertEqual(r["frames"][1]["commit_status"],"valid_uncommitted_tail")

    def test_no_commit(self):
        r = w.parse(make_wal([(2,0)]))
        self.assertEqual(r["transaction_count"],0)
        self.assertIsNone(r["last_valid_commit_frame"])

    def test_superseded(self):
        r = w.parse(make_wal([(2,0),(2,3),(2,3)]))
        self.assertEqual([x["page_version_status"] for x in r["frames"]],
                         ["superseded_in_wal","superseded_in_wal","latest_committed_wal_reference"])

    def test_truncate_and_expand(self):
        r = w.parse(make_wal([(4,4),(2,2),(3,4)]))
        self.assertEqual(r["frames"][0]["page_version_status"],"excluded_by_later_commit_size")
        self.assertEqual(r["latest_committed_wal_reference_count"],2)

    def test_outside_commit(self):
        r = w.parse(make_wal([(4,0),(2,2)]))
        self.assertEqual(r["frames"][0]["page_version_status"],"outside_commit_database_size")

    def test_header_checksum(self):
        data = bytearray(make_wal([]))
        data[15] ^= 1
        with self.assertRaises(ValueError):
            w.parse(data)

    def test_magic(self):
        with self.assertRaises(ValueError):
            w.parse(b"XXXX"+make_wal([])[4:])

    def test_page_size(self):
        data = bytearray(make_wal([]))
        struct.pack_into(">I",data,8,1000)
        with self.assertRaises(ValueError):
            w.parse(data)

    def test_salt_stop(self):
        data = bytearray(make_wal([(2,2),(2,2),(2,2)]))
        data[568+8] ^= 1
        r = w.parse(data)
        self.assertEqual(r["first_invalid_frame"],2)
        self.assertEqual(r["stop_reason"],"salt_mismatch")
        self.assertEqual(r["valid_frame_count"],1)
        self.assertEqual(r["unvalidated_trailing_bytes"],1072)

    def test_checksum_stop(self):
        data = bytearray(make_wal([(2,2),(2,2)]))
        data[-1] ^= 1
        r = w.parse(data)
        self.assertEqual(r["stop_reason"],"rolling_checksum_mismatch")
        self.assertEqual(r["committed_frame_count"],1)

    def test_partial(self):
        r = w.parse(make_wal([(2,2),(2,2)])[:-1])
        self.assertEqual(r["stop_reason"],"partial_frame")
        self.assertEqual(r["partial_physical_frame_bytes"],535)
        self.assertEqual(r["valid_frame_count"],1)

    def test_invalid_page(self):
        r = w.parse(make_wal([(0,2)]))
        self.assertEqual(r["stop_reason"],"invalid_page_or_commit_size")

    def test_header_only(self):
        r = w.parse(make_wal([]))
        self.assertEqual(r["valid_frame_count"],0)
        self.assertEqual(r["unvalidated_trailing_bytes"],0)

    def test_short(self):
        with self.assertRaises(ValueError):
            w.parse(b"x"*31)

    def test_frame_limit(self):
        with mock.patch.object(w,"MAX_FRAMES",1):
            with self.assertRaises(ValueError):
                w.parse(make_wal([(2,2),(2,2)]))

    def test_reproduce_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root/"synthetic.wal"
            source.write_bytes(make_wal([(2,2)]))
            r = w.report(source)
            out = root/"report.json"
            addonwork.output_report(r,out)
            self.assertTrue(addonwork.output_report(w.report(source),out,True)["verified"])
            with self.assertRaises(FileExistsError):
                addonwork.output_report(r,out)
            out.write_text("{}")
            with self.assertRaises(ValueError):
                addonwork.output_report(r,out,True)

    def test_payload_not_reported(self):
        data = make_wal([(65,65)])
        self.assertNotIn("AAAAAAAAAA",json.dumps(w.parse(data)))
