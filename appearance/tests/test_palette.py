import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "engine"))

from palette import load, normalize, edit_color, MAX_REVISION


class PaletteTests(unittest.TestCase):

    def setUp(self):
        self.original = load(
            ROOT / "themes/original-post-apollo.json"
        )

    def test_original(self):
        self.assertEqual(len(self.original["palette"]), 12)
        self.assertEqual(self.original["revision"], 0)

    def test_edit_is_immutable(self):
        before = copy.deepcopy(self.original)
        draft = edit_color(self.original, 0, "red", "#ff0000")
        self.assertEqual(draft["palette"]["red"], "#FF0000")
        self.assertEqual(draft["revision"], 1)
        self.assertEqual(self.original, before)

    def test_identical_edit(self):
        draft = edit_color(self.original, 0, "red", "#d16041")
        self.assertEqual(draft["revision"], 0)

    def test_stale_revision(self):
        with self.assertRaises(ValueError):
            edit_color(self.original, 2, "red", "#FFFFFF")

    def test_invalid_color(self):
        self.original["palette"]["red"] = "invalid"
        with self.assertRaises(ValueError):
            normalize(self.original)

    def test_unknown_field(self):
        self.original["command"] = "unsupported"
        with self.assertRaises(ValueError):
            normalize(self.original)

    def test_invalid_identity(self):
        self.original["id"] = "../outside"
        with self.assertRaises(ValueError):
            normalize(self.original)

    def test_future_version(self):
        self.original["version"] = 2
        with self.assertRaises(ValueError):
            normalize(self.original)

    def test_missing_color(self):
        del self.original["palette"]["red"]
        with self.assertRaises(ValueError):
            normalize(self.original)

    def test_revision_overflow(self):
        self.original["revision"] = MAX_REVISION
        with self.assertRaises(ValueError):
            edit_color(
                self.original, MAX_REVISION, "red", "#FFFFFF"
            )

    def test_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "theme.json"
            path.write_text('{"version":1,"version":2}')
            with self.assertRaises(ValueError):
                load(path)

    def test_oversized_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "theme.json"
            path.write_bytes(b" " * 65537)
            with self.assertRaises(ValueError):
                load(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
