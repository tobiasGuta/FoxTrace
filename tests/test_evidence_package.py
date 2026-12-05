import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import collector
import evidence_package as e
import foxtrace


class TestPackage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root/"source"
        self.source.mkdir()
        self.db = self.source/"places.sqlite"
        self.db.write_bytes(b"synthetic opaque bytes")
        self.package = self.root/"package"

    def collect(self):
        return e.collect(self.source,self.package,operator="LAB",source_id="S1",
                         acquisition_ref="A1",collector_version=collector.VERSION)

    def test_platform_stat_comparison(self):
        from types import SimpleNamespace
        a = SimpleNamespace(st_dev=1,st_ino=2,st_size=5,st_mtime_ns=10,st_ctime_ns=20)
        b = SimpleNamespace(st_dev=0,st_ino=0,st_size=5,st_mtime_ns=9,st_ctime_ns=20)
        self.assertTrue(e.same_open(a,b,windows=True))
        self.assertFalse(e.same_open(a,b,windows=False))
        b.st_size=6
        self.assertFalse(e.same_open(a,b,windows=True))

    def test_roundtrip(self):
        result = self.collect()
        self.assertTrue(result["verified"])
        self.assertEqual(result["artifact_count"],1)
        self.assertTrue(e.verify(self.package,result["manifest_sha256"])["external_manifest_digest_matched"])
        self.assertEqual((self.package/"artifacts"/self.db.name).read_bytes(),self.db.read_bytes())
        self.assertFalse((self.package/"INCOMPLETE").exists())
        self.assertEqual(collector.VERSION,foxtrace.VERSION)

    def test_sidecars(self):
        for name in e.NAMES[1:]:
            (self.source/name).write_bytes(b"synthetic")
        self.assertEqual(self.collect()["artifact_count"],3)

    def test_rollback_journal(self):
        (self.source/"places.sqlite-journal").touch()
        with self.assertRaises(ValueError):
            self.collect()
        self.assertFalse(self.package.exists())

    def test_shm_without_wal(self):
        (self.source/"places.sqlite-shm").touch()
        with self.assertRaises(ValueError):
            self.collect()

    def test_excluded_files(self):
        (self.source/"unrelated.txt").write_bytes(b"not selected")
        self.collect()
        self.assertEqual({x.name for x in (self.package/"artifacts").iterdir()},{"places.sqlite"})

    def test_tampered_artifact(self):
        self.collect()
        (self.package/"artifacts"/self.db.name).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            e.verify(self.package)

    def test_tampered_manifest(self):
        result = self.collect()
        path = self.package/"acquisition.json"
        manifest = json.loads(path.read_text())
        manifest["operator_provenance"]["operator"]="changed"
        raw = e.encode(manifest)
        path.write_bytes(raw)
        (self.package/"SHA256SUMS").write_bytes(e.checksums(manifest["files"],hashlib.sha256(raw).hexdigest()))
        self.assertTrue(e.verify(self.package)["verified"])
        with self.assertRaises(ValueError):
            e.verify(self.package,result["manifest_sha256"])

    def test_tampered_checksum_inventory(self):
        self.collect()
        (self.package/"SHA256SUMS").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            e.verify(self.package)

    def test_unexpected_file(self):
        self.collect()
        (self.package/"artifacts"/"extra").touch()
        with self.assertRaises(ValueError):
            e.verify(self.package)

    def test_no_overwrite(self):
        self.collect()
        with self.assertRaises(ValueError):
            self.collect()

    def test_nested_output(self):
        self.package = self.source/"nested"
        with self.assertRaises(ValueError):
            self.collect()

    def test_incomplete(self):
        self.collect()
        (self.package/"INCOMPLETE").touch()
        with self.assertRaises(ValueError):
            e.verify(self.package)

    def test_bad_path_inventory(self):
        self.collect()
        path = self.package/"acquisition.json"
        manifest = json.loads(path.read_text())
        manifest["files"]["../outside"] = manifest["files"]["places.sqlite"]
        path.write_bytes(e.encode(manifest))
        with self.assertRaises(ValueError):
            e.verify(self.package)

    def test_limit(self):
        with mock.patch.object(e,"MAX_FILE",1):
            with self.assertRaises(ValueError):
                self.collect()

    def test_source_changes(self):
        initial = e.inventory(self.source)
        changed = {"places.sqlite":{**initial["places.sqlite"],"mtime_ns":0}}
        with mock.patch.object(e,"inventory",side_effect=[initial,changed]):
            with self.assertRaises(ValueError):
                self.collect()
        self.assertTrue((self.package/"INCOMPLETE").exists())
        with self.assertRaises(ValueError):
            e.verify(self.package)

    def test_collector_no_analysis_import(self):
        result = subprocess.run([sys.executable,"-c","import collector,sys; assert not any(x in sys.modules for x in ('foxtrace','sqlite3','casework','walwork','cachework','sessionwork','addonwork','pagework'))"],cwd=Path(collector.__file__).parent)
        self.assertEqual(result.returncode,0)

    def test_authorization_required(self):
        result = subprocess.run([sys.executable,str(Path(collector.__file__).resolve()),"pack",
              "--profile",str(self.source),"--output",str(self.package),"--operator","LAB",
              "--source-id","S1","--acquisition-ref","A1"],capture_output=True)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(self.package.exists())
