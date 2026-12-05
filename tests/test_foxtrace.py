from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock
import foxtrace


class TestPlaces(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.profile = self.root / "profile"
        self.profile.mkdir()
        self.db = self.profile / "places.sqlite"
        self.case = self.root / "case"
        with closing(sqlite3.connect(self.db)) as c, c:
            c.executescript("""
                CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
                CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,
                    visit_date INTEGER,visit_type INTEGER,from_visit INTEGER);
                CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,fk INTEGER,
                    dateAdded INTEGER,title TEXT,type INTEGER);
                INSERT INTO moz_places VALUES(1,'https://example.test/','Example');
                INSERT INTO moz_historyvisits VALUES(2,1,1000000,1,0);
                INSERT INTO moz_bookmarks VALUES(3,1,2000000,'Example',1);
            """)

    def test_analysis_and_integrity(self):
        initial = foxtrace.digest(self.db)
        self.assertEqual(foxtrace.analyze(self.profile, self.case), 2)
        records = [json.loads(x) for x in (self.case / "timeline.jsonl").read_text().splitlines()]
        self.assertEqual(records[0]["timestamp_utc"], "1970-01-01T00:00:01Z")
        self.assertEqual(records[0]["source"]["row_id"], 2)
        self.assertEqual(records[1]["kind"], "bookmark_created")
        self.assertEqual(initial, foxtrace.digest(self.db))
        self.assertTrue(foxtrace.verify(self.case))

    def test_case_metadata(self):
        foxtrace.analyze(self.profile, self.case)
        manifest = json.loads((self.case / "manifest.json").read_text())
        self.assertEqual(manifest["case_id"], self.case.name)
        self.assertEqual(manifest["version"], foxtrace.VERSION)
        self.assertLessEqual(manifest["analysis_started_utc"], manifest["created_utc"])
        self.assertIn("operator assertion", manifest["acquisition_mode"])

    def test_parser_closes_on_success(self):
        with closing(sqlite3.connect(self.db)) as connection:
            wrapped = mock.Mock(wraps=connection)
            with mock.patch.object(foxtrace.sqlite3, "connect", return_value=wrapped):
                foxtrace.parse(self.db)
            wrapped.close.assert_called_once()

    def test_parser_closes_on_failure(self):
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("DROP TABLE moz_bookmarks")
        with closing(sqlite3.connect(self.db)) as connection:
            wrapped = mock.Mock(wraps=connection)
            with mock.patch.object(foxtrace.sqlite3, "connect", return_value=wrapped):
                with self.assertRaises(ValueError):
                    foxtrace.parse(self.db)
            wrapped.close.assert_called_once()

    def test_provenance(self):
        foxtrace.analyze(self.profile, self.case, operator="LAB-OP",
                         source_id="TEST-001", acquisition_ref="LOG-001")
        manifest = json.loads((self.case / "manifest.json").read_text())
        self.assertEqual(manifest["operator_provenance"], {
            "operator": "LAB-OP", "source_id": "TEST-001", "acquisition_ref": "LOG-001"})
        self.assertLessEqual(manifest["copy_started_utc"], manifest["copy_verified_utc"])
        self.assertTrue(foxtrace.verify(self.case))

    def test_incomplete_provenance(self):
        with self.assertRaises(ValueError):
            foxtrace.analyze(self.profile, self.case, operator="LAB-OP")
        self.assertFalse(self.case.exists())

    def test_copy_no_overwrite(self):
        dest = self.root / "existing"
        dest.write_bytes(b"preserve")
        with self.assertRaises(FileExistsError):
            foxtrace.copy_evidence(self.db, dest, foxtrace.describe(self.db))
        self.assertEqual(dest.read_bytes(), b"preserve")

    def test_copy_detects_wrong_hash(self):
        info = foxtrace.describe(self.db)
        info["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            foxtrace.copy_evidence(self.db, self.root / "copy", info)

    def test_copy_detects_changed_size(self):
        info = foxtrace.describe(self.db)
        info["size"] += 1
        with self.assertRaises(ValueError):
            foxtrace.copy_evidence(self.db, self.root / "copy", info)
        self.assertFalse((self.root / "copy").exists())

    def test_source_change_leaves_incomplete(self):
        original = foxtrace.inventory(self.profile)
        changed = {**original, "places.sqlite": {**original["places.sqlite"], "mtime_ns": 0}}
        with mock.patch.object(foxtrace, "inventory", side_effect=[original, changed]):
            with self.assertRaises(ValueError):
                foxtrace.analyze(self.profile, self.case)
        self.assertTrue((self.case / "INCOMPLETE").exists())
        with self.assertRaises(ValueError):
            foxtrace.verify(self.case)

    def test_tampering(self):
        foxtrace.analyze(self.profile, self.case)
        (self.case / "timeline.jsonl").write_text("changed")
        with self.assertRaises(ValueError):
            foxtrace.verify(self.case)

    def test_no_overwrite(self):
        self.case.mkdir()
        with self.assertRaises(FileExistsError):
            foxtrace.analyze(self.profile, self.case)

    def test_output_inside_source(self):
        with self.assertRaises(ValueError):
            foxtrace.analyze(self.profile, self.profile / "case")

    def test_unsupported_schema(self):
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("DROP TABLE moz_bookmarks")
        with self.assertRaises(ValueError):
            foxtrace.analyze(self.profile, self.case)
        self.assertTrue((self.case / "INCOMPLETE").exists())

    def test_wal_committed_view(self):
        # Freeze a synthetic fixture while the writer is idle.
        import shutil
        c = sqlite3.connect(self.db)
        self.addCleanup(c.close)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA wal_autocheckpoint=0")
        c.execute("INSERT INTO moz_historyvisits VALUES(4,1,3000000,1,2)")
        c.commit()
        snapshot = self.root / "snapshot"
        snapshot.mkdir()
        for name in foxtrace.NAMES:
            p = self.profile / name
            if p.exists():
                shutil.copyfile(p, snapshot / name)
        self.assertEqual(foxtrace.analyze(snapshot, self.case), 3)
        self.assertTrue(foxtrace.verify(self.case))


if __name__ == "__main__":
    unittest.main()
