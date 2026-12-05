import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import addonwork as a
import casework
import foxtrace


class TestMetadata(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fixture = self.root / "fixture"
        a.fixture(self.fixture)
        self.case = self.root / "case"
        self.extensions = self.fixture / "extensions.json"

    def preserve(self):
        casework.preserve(foxtrace, self.fixture / "profile", self.case,
                          operator="LAB", source_id="S1", acquisition_ref="A1")

    def test_download_records(self):
        self.preserve()
        report = a.download_report(foxtrace, self.case)
        self.assertEqual(report["visit_count"], 2)
        self.assertEqual(report["annotation_count"], 2)
        self.assertEqual(report["download_visits"][0]["visit_date_utc"], "1970-01-01T00:00:01Z")
        metadata = report["url_level_annotations"][0]["metadata"]
        self.assertEqual(metadata["end_time_utc"], "1970-01-01T00:00:04Z")
        self.assertEqual(metadata["state_label"], "finished_recorded")
        self.assertEqual(metadata["file_size_recorded"], 1234)
        self.assertNotIn("metadata", report["download_visits"][0])
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("?synthetic", json.dumps(report))
        self.assertEqual(casework.inspect_case(foxtrace, self.case)["state"], "preserved")

    def test_download_tamper(self):
        self.preserve()
        (self.case / "evidence" / "places.sqlite").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            a.download_report(foxtrace, self.case)

    def test_download_without_annotations(self):
        profile = self.root / "simple"
        casework.fixture(profile)
        casework.preserve(foxtrace, profile, self.case, operator="LAB", source_id="S1", acquisition_ref="A1")
        report = a.download_report(foxtrace, self.case)
        self.assertEqual(report["annotation_status"], "absent")
        self.assertEqual(report["visit_count"], 0)

    def test_download_record_limit(self):
        self.preserve()
        with mock.patch.object(a, "MAX_RECORDS", 1):
            with self.assertRaises(ValueError):
                a.download_report(foxtrace, self.case)

    def test_metadata_bad(self):
        for raw in ("{", "[]", '{"state":1,"state":2}', '{"state":NaN}'):
            self.assertEqual(a.parse_metadata(raw)["status"], "malformed_or_oversized")

    def test_metadata_unknown(self):
        result = a.parse_metadata('{"state":99,"endTime":true,"fileSize":-1,"secret":"hidden"}')
        self.assertEqual(result["state_label"], "unknown_or_other")
        self.assertIsNone(result["end_time_utc"])
        self.assertIsNone(result["file_size_recorded"])
        self.assertNotIn("secret", result)

    def test_extensions(self):
        before = self.extensions.read_bytes()
        report = a.extension_report(self.extensions)
        self.assertEqual(report["addon_count"], 1)
        addon = report["addons"][0]
        self.assertEqual(addon["source_pointer"], "/addons/0")
        self.assertEqual(addon["install_date_utc"], "1970-01-01T00:00:01Z")
        p = addon["permission_metadata"]["userPermissions"]
        self.assertTrue(p["broad_host_pattern_present"])
        self.assertEqual(p["recognized_permission_names"], ["storage", "tabs"])
        self.assertNotIn("/synthetic/private", json.dumps(report))
        self.assertEqual(before, self.extensions.read_bytes())

    def test_permissions_not_grants(self):
        report = a.extension_report(self.extensions)
        p = report["addons"][0]["permission_metadata"]
        self.assertEqual(p["optionalPermissions"]["recognized_permission_names"], ["history"])
        self.assertIsNone(p["requestedPermissions"])

    def test_extension_bad_schema(self):
        for raw in ('{}', '{"addons":[1]}', '{"addons":[],"addons":[]}'):
            self.extensions.write_text(raw)
            with self.assertRaises(ValueError):
                a.extension_report(self.extensions)

    def test_invalid_permission(self):
        with self.assertRaises(ValueError):
            a.permission_summary({"permissions": "tabs"})

    def test_permission_redaction(self):
        p = a.permission_summary({"permissions": ["tabs", "private"], "origins": ["https://private.test/*"]})
        self.assertEqual(p["recognized_permission_names"], ["tabs"])
        self.assertEqual(p["origins_count"], 1)
        self.assertFalse(p["broad_host_pattern_present"])
        self.assertNotIn("private", json.dumps(p))

    def test_report_reproduction_and_tamper(self):
        value = a.extension_report(self.extensions)
        path = self.root / "report.json"
        a.output_report(value, path)
        self.assertTrue(a.output_report(value, path, True)["verified"])
        path.write_text("{}")
        with self.assertRaises(ValueError):
            a.output_report(value, path, True)

    def test_report_no_overwrite(self):
        path = self.root / "report.json"
        path.write_text("keep")
        with self.assertRaises(FileExistsError):
            a.output_report(a.extension_report(self.extensions), path)
        self.assertEqual(path.read_text(), "keep")

    def test_fixture_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            a.fixture(self.fixture)
