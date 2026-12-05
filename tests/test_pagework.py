import json
from pathlib import Path
import sqlite3
from contextlib import closing
import tempfile
import unittest
from unittest import mock

import addonwork
import pagework as p


class TestPages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.lab = self.root/"fixture"
        self.truth = p.fixture(self.lab)
        self.source = self.lab/"training.sqlite"
        self.data = self.source.read_bytes()

    def changed(self, offset, value, width=4):
        data = bytearray(self.data)
        data[offset:offset+width] = value.to_bytes(width,"big")
        return data

    def test_sqlite_ground_truth(self):
        report = p.report(self.source)
        h = report["header"]
        self.assertEqual(h["page_size"], self.truth["page_size"])
        self.assertEqual(h["page_count"], self.truth["page_count"])
        self.assertEqual(h["freelist_page_count"], self.truth["freelist_count"])
        self.assertGreater(h["freelist_page_count"],0)
        self.assertEqual(sum(v for k,v in report["classification_counts"].items() if k.startswith("freelist_")),self.truth["freelist_count"])
        self.assertEqual(self.truth["integrity_check"],"ok")
        self.assertEqual(report["pages"][0]["classification"],"schema_root")
        self.assertEqual(self.source.read_bytes(),self.data)

    def test_page_offsets(self):
        report = p.parse(self.data)
        self.assertEqual([x["file_offset"] for x in report["pages"]],
                         list(range(0,len(self.data),1024)))

    def test_magic(self):
        with self.assertRaises(ValueError):
            p.parse(b"X"+self.data[1:])

    def test_page_size(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(16,1000,2))

    def test_truncated(self):
        with self.assertRaises(ValueError):
            p.parse(self.data[:-1])

    def test_header_count(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(28,999))

    def test_stale_header(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(92,p.u32(self.data,24)^1))

    def test_auto_vacuum(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(52,3))

    def test_freelist_cycle(self):
        trunk = p.u32(self.data,32)
        with self.assertRaises(ValueError):
            p.parse(self.changed((trunk-1)*1024,trunk))

    def test_freelist_invalid_leaf(self):
        trunk = p.u32(self.data,32)
        self.assertGreater(p.u32(self.data,(trunk-1)*1024+4),0)
        with self.assertRaises(ValueError):
            p.parse(self.changed((trunk-1)*1024+8,1))

    def test_freelist_count(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(36,p.u32(self.data,36)-1))

    def test_freelist_capacity(self):
        trunk = p.u32(self.data,32)
        with self.assertRaises(ValueError):
            p.parse(self.changed((trunk-1)*1024+4,999))

    def test_root_cell_pointer(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(108,1,2))

    def test_root_type(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(100,0,1))

    def test_root_freeblock(self):
        with self.assertRaises(ValueError):
            p.parse(self.changed(101,1,2))

    def test_sidecar(self):
        for suffix in ("-wal","-journal","-shm"):
            sidecar = self.source.with_name(self.source.name+suffix)
            sidecar.touch()
            with self.assertRaises(ValueError):
                p.report(self.source)
            sidecar.unlink()

    def test_limit(self):
        with mock.patch.object(p,"MAX_PAGES",1):
            with self.assertRaises(ValueError):
                p.parse(self.data)

    def test_65536_page(self):
        path = self.root/"large.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA page_size=65536")
            db.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY)")
            db.commit()
        self.assertEqual(p.report(path)["header"]["page_size"],65536)

    def test_reproduce(self):
        out = self.root/"report.json"
        value = p.report(self.source)
        addonwork.output_report(value,out)
        self.assertTrue(addonwork.output_report(p.report(self.source),out,True)["verified"])
        out.write_text("{}")
        with self.assertRaises(ValueError):
            addonwork.output_report(value,out,True)

    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            p.fixture(self.lab)

    def test_payload_not_reported(self):
        path = self.root/"payload.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE training(data TEXT)")
            db.execute("INSERT INTO training VALUES('SYNTHETIC-PRIVATE-MARKER')")
            db.commit()
        self.assertNotIn("SYNTHETIC-PRIVATE-MARKER",json.dumps(p.report(path)))
