import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from skillguard.rules import validate_safe_pattern
from skillguard.scanner import ScanError,scan_zip_bytes
from skillguard.web import create_app

class DeepSecurityTests(unittest.TestCase):
    def test_ambiguous_repeated_regex_rejected_without_execution(self):
        for r in ("(a|aa)+$","a+a+a+$","(a?)+$"):
            with self.assertRaises(ValueError,msg=r):
                validate_safe_pattern(r,"regex")
        validate_safe_pattern(r"\btoken_[a-z0-9]{4,16}\b","regex")
    def test_ambiguous_duplicate_zip_paths_rejected(self):
        data=io.BytesIO()
        with zipfile.ZipFile(data,"w") as archive:
            archive.writestr("docs/file.txt","safe")
            archive.writestr("docs//file.txt","different")
        with self.assertRaises(ScanError):
            scan_zip_bytes(data.getvalue())
    def test_invalid_origin_and_unicode_csrf_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(db_path=Path(folder)/"db",port=5068,testing=True)
            client=app.test_client()
            client.get("/api/meta")
            self.assertEqual(client.post("/api/scan/text",headers={"Origin":"http://[","X-CSRF-Token":"wrong"},json={}).status_code,403)
            self.assertEqual(client.post("/api/scan/text",headers={"X-CSRF-Token":"é"},json={}).status_code,403)

    def test_bounded_zip_stress(self):
        data=io.BytesIO()
        with zipfile.ZipFile(data,"w") as archive:
            for i in range(128):
                archive.writestr(f"fixture_{i}.txt","ordinary inert content")
        result=scan_zip_bytes(data.getvalue())
        self.assertEqual(result["text_files_scanned"],128)
