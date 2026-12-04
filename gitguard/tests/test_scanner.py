import tempfile
import unittest
from pathlib import Path
from gitguard.scanner import scan_repository

class ScannerTests(unittest.TestCase):
    def test_duplicate_detection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.txt").write_text("same content", encoding="utf-8")
            (root / "b.txt").write_text("same content", encoding="utf-8")
            result = scan_repository(root)
            self.assertEqual(result["summary"]["duplicate_file_groups"], 1)

    def test_potential_secret_detection_does_not_store_value(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "config.py").write_text('api_key = "THIS_IS_A_FAKE_EXAMPLE_KEY_12345"', encoding="utf-8")
            result = scan_repository(root)
            self.assertGreaterEqual(result["summary"]["potential_secret_matches"], 1)
            self.assertNotIn("THIS_IS_A_FAKE_EXAMPLE_KEY_12345", str(result))

if __name__ == "__main__":
    unittest.main()
