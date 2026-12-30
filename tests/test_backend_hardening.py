import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from skillguard.scanner import scan_folder

class BackendTests(unittest.TestCase):
    def test_aggregate_folder_read_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)
            for i in range(4):
                (path/f"{i}.txt").write_text("sample "*10)
            with patch("skillguard.scanner.MAX_TOTAL_TEXT_BYTES", 150):
                result=scan_folder(path)
            self.assertTrue(any("aggregate scan byte limit" in item for item in result["warnings"]))
            self.assertLessEqual(len(result["file_manifest"]), 2)
    
    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO")
    def test_folder_never_blocks_on_named_pipe(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)
            os.mkfifo(path/"pipe.md")
            (path/"normal.txt").write_text("safe sample")
            result=scan_folder(path)
            self.assertTrue(any("Not a regular file" in item for item in result["warnings"]))
