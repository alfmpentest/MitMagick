"""Phase-1: history annotation helpers (feature #5)."""
import unittest

from _bootstrap import mitmagick

blank = mitmagick.blank_annotation
ann_of = mitmagick.annotation_of
FLAGS = mitmagick.HISTORY_FLAGS


class Annotation(unittest.TestCase):
    def test_blank(self):
        self.assertEqual(blank(), {"tags": [], "note": "", "flag": ""})

    def test_blank_tags_is_fresh_list(self):
        a, b = blank(), blank()
        a["tags"].append("x")
        self.assertEqual(b["tags"], [])  # not a shared mutable default

    def test_flags_vocabulary(self):
        self.assertEqual(FLAGS[0], "")  # '' == unflagged
        for c in ("red", "orange", "yellow", "green", "blue", "purple"):
            self.assertIn(c, FLAGS)

    def test_annotation_of_fills_defaults(self):
        self.assertEqual(ann_of({"id": 1, "method": "GET"}),
                         {"tags": [], "note": "", "flag": ""})

    def test_annotation_of_reads_existing(self):
        rec = {"id": 1, "tags": ["auth", "xss"], "note": "check", "flag": "red"}
        self.assertEqual(ann_of(rec),
                         {"tags": ["auth", "xss"], "note": "check", "flag": "red"})

    def test_annotation_of_copies_tags(self):
        rec = {"tags": ["a"]}
        out = ann_of(rec)
        out["tags"].append("b")
        self.assertEqual(rec["tags"], ["a"])  # source not mutated


if __name__ == "__main__":
    unittest.main()
