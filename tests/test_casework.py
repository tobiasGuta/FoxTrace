import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import casework
import foxtrace


class TestCasework(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.profile = self.root / "fixture"
        self.case = self.root / "case"
        casework.fixture(self.profile)

    def preserve(self):
        return casework.preserve(foxtrace, self.profile, self.case,
                                 operator="LAB", source_id="S1", acquisition_ref="A1")

    def test_staged(self):
        original = foxtrace.inventory(self.profile)
        first = self.preserve()
        self.assertEqual(first["state"], "preserved")
        self.assertFalse((self.case / "analysis").exists())
        result = casework.examine(foxtrace, self.case)
        self.assertEqual(result["state"], "examined")
        self.assertEqual(result["event_count"], 2)
        self.assertNotEqual(first["custody_head_sha256"], result["custody_head_sha256"])
        self.assertEqual(original, foxtrace.inventory(self.profile))
        self.assertEqual(result, casework.inspect_case(foxtrace, self.case))

    def test_evidence_tamper(self):
        self.preserve()
        (self.case / "evidence" / "places.sqlite").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            casework.examine(foxtrace, self.case)

    def test_journal_tamper(self):
        self.preserve()
        p = self.case / "custody" / "0001.json"
        event = json.loads(p.read_text())
        event["action"] = "changed"
        p.write_text(json.dumps(event))
        with self.assertRaises(ValueError):
            casework.inspect_case(foxtrace, self.case)

    def test_report_tamper(self):
        self.preserve()
        casework.examine(foxtrace, self.case)
        (self.case / "analysis" / "timeline.jsonl").write_text("changed")
        with self.assertRaises(ValueError):
            casework.inspect_case(foxtrace, self.case)

    def test_no_overwrite(self):
        self.preserve()
        with self.assertRaises(FileExistsError):
            self.preserve()
        casework.examine(foxtrace, self.case)
        with self.assertRaises(ValueError):
            casework.examine(foxtrace, self.case)

    def test_failed_examination(self):
        self.preserve()
        with mock.patch.object(foxtrace, "parse", side_effect=ValueError("bad schema")):
            with self.assertRaises(ValueError):
                casework.examine(foxtrace, self.case)
        with self.assertRaises(ValueError):
            casework.inspect_case(foxtrace, self.case)
        self.assertTrue((self.case / "ANALYSIS_INCOMPLETE").exists())

    def test_preflight(self):
        result = casework.preflight(foxtrace, self.profile, self.case)
        self.assertGreater(result["source_bytes"], 0)
        self.assertFalse(self.case.exists())
        with mock.patch.object(casework.shutil, "disk_usage", return_value=mock.Mock(free=0)):
            with self.assertRaises(ValueError):
                casework.preflight(foxtrace, self.profile, self.case)

    def test_nested_output(self):
        with self.assertRaises(ValueError):
            casework.preflight(foxtrace, self.profile, self.profile / "case")

    def test_fixture_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            casework.fixture(self.profile)

    def test_missing_journal(self):
        self.preserve()
        casework.examine(foxtrace, self.case)
        (self.case / "custody" / "0002.json").unlink()
        with self.assertRaises(ValueError):
            casework.inspect_case(foxtrace, self.case)
