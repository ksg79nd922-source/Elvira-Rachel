import json
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path, PureWindowsPath
from unittest.mock import patch
from urllib.parse import urlencode

import pe_backup_tool
import pe_backup_web
from pe_backup_web import BackupWebApp, Handler, safe_copy_file
from pe_prepare_config import normalize_path, prepare


class WebWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.backup = self.root / "backup"
        self.source.mkdir()
        self.backup.mkdir()
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({"source_root": "source", "backup_root": "backup",
                                           "report_dir": "reports"}))
        self.app = BackupWebApp(self.config)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.app = self.app
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, path, payload=None):
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            if payload is None:
                connection.request("GET", path)
            else:
                connection.request("POST", path, json.dumps(payload),
                                   {"X-Backup-Token": self.app.csrf})
            response = connection.getresponse()
            data = response.read()
            if response.getheader("Content-Type") == "application/json":
                data = json.loads(data)
            return response.status, data
        finally:
            connection.close()

    def finish(self, operation):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status, state = self.request(f"/job?id={operation}")
            self.assertEqual(status, 200)
            if not state["running"]:
                self.assertNotIn("error", state)
                return state
            time.sleep(.01)
        self.fail("Job did not finish")

    def test_lazy_browse_scan_and_copy_verified_selection(self):
        self.assertEqual(self.request("/copy", {"snapshot": "invalid"})[0], 400)
        (self.source / "Job" / "Nested" / "Empty").mkdir(parents=True)
        (self.backup / "Job" / "Nested").mkdir(parents=True)
        (self.source / "Other").mkdir()
        (self.source / "Other" / "untouched.txt").write_text("never scan")
        source = self.source / "Job" / "Nested"
        backup = self.backup / "Job" / "Nested"
        (source / "missing.txt").write_text("copy")
        (source / "same.txt").write_text("match")
        (backup / "same.txt").write_text("match")
        (source / "conflict.txt").write_text("aaaa")
        (backup / "conflict.txt").write_text("bbbb")
        (self.source / "root.txt").write_text("root")
        with patch.object(pe_backup_web, "inventory", wraps=pe_backup_web.inventory) as inventory:
            self.assertEqual(self.request("/")[0], 200)
            status, root = self.request("/folder")
            self.assertEqual(status, 200)
            self.assertEqual([entry["name"] for entry in root["items"]], ["Job", "Other", "root.txt"])
            self.assertEqual(self.request("/folder?" + urlencode({"path": "Job"}))[1],
                             {"items": [{"name": "Nested", "folder": True}]})
            self.assertEqual(inventory.call_count, 0)
            status, job = self.request("/scan", {"paths": ["Job/Nested", "Job/Nested/missing.txt", "root.txt"]})
            self.assertEqual(status, 202)
            scanned = self.finish(job["id"])
            self.assertEqual([row["status"] for row in scanned["rows"]], ["DIFFERENT", "NOT_BACKED_UP"])
            self.assertEqual(scanned["rows"][0]["source"], 13)
            self.assertEqual(inventory.call_count, 2)
            with patch.object(pe_backup_tool, "sha256", side_effect=AssertionError("Repeated comparison")):
                self.assertEqual(self.request("/copy", {"snapshot": "stale"})[0], 400)
                status, job = self.request("/copy", {"snapshot": scanned["snapshot"]})
                self.assertEqual(status, 202)
                copied = self.finish(job["id"])
            self.assertEqual(inventory.call_count, 2)
        self.assertIsNone(copied["snapshot"])
        self.assertEqual([row["status"] for row in copied["rows"]], ["DIFFERENT", "MATCH"])
        self.assertEqual((backup / "missing.txt").read_text(), "copy")
        self.assertEqual((backup / "conflict.txt").read_text(), "bbbb")
        self.assertTrue((backup / "Empty").is_dir())
        self.assertFalse((self.backup / "Other").exists())
        self.assertEqual(self.request("/file_report.csv")[0], 200)

    def test_copy_preserves_existing_files(self):
        source = self.source / "result.txt"
        target = self.backup / "result.txt"
        source.write_text("first")
        self.assertEqual(safe_copy_file(source, target, self.source, self.backup),
                         "copied and SHA-256 verified")
        self.assertEqual(safe_copy_file(source, target, self.source, self.backup), "already matched")
        source.write_text("changed")
        self.assertIn("conflict", safe_copy_file(source, target, self.source, self.backup))
        self.assertEqual(target.read_text(), "first")


class ConfigurationTests(unittest.TestCase):
    def test_windows_syntax_and_config_preparation(self):
        for incoming, expected in [(r"P:\PE Results", "P:/PE Results"),
                                   (r'"\\server\share\PE Results"', "//server/share/PE Results")]:
            self.assertEqual(normalize_path(incoming), expected)
            self.assertTrue(PureWindowsPath(expected).is_absolute())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("Source Data", "Backup Data", "01-Inputs"):
                (root / name).mkdir()
            inputs = root / "01-Inputs"
            config = inputs / "config.json"
            old = r'{"source_root": "P:\PE Results"}'
            config.write_text(old)
            (inputs / "step_00-input-paths.txt").write_text(
                'source_root=..\\Source Data\nbackup_root="..\\Backup Data"\nreport_dir=\n')
            self.assertEqual(prepare(root), config)
            self.assertEqual(json.loads(config.read_text())["report_dir"], (root / "02-Reports").as_posix())
            self.assertEqual((inputs / "config.json.bak").read_text(), old)
            self.assertEqual(prepare(root), config)
