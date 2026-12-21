"""Phase-1: ReplacerRule shape/serialization (feature #3 data model).

The apply-engine isn't landed yet; this pins the rule shape, target validation,
defaults and round-trip so the engine tests can build on a stable model.
"""
import unittest

from _bootstrap import mitmagick

RR = mitmagick.ReplacerRule
TARGETS = mitmagick.REPLACER_TARGETS


class ReplacerShape(unittest.TestCase):
    def test_targets_vocabulary(self):
        self.assertEqual(
            set(TARGETS),
            {"req_header", "resp_header", "req_body", "resp_body",
             "req_firstline", "resp_firstline"})

    def test_defaults(self):
        r = RR()
        self.assertEqual(r.target, "req_header")
        self.assertTrue(r.enabled)
        self.assertFalse(r.is_regex)
        self.assertTrue(r.id)

    def test_invalid_target_falls_back(self):
        self.assertEqual(RR(target="bogus").target, "req_header")

    def test_round_trip(self):
        r = RR(target="resp_body", match="foo", replacement="bar",
               is_regex=True, url_regex=r"ex\.com", description="d",
               enabled=False)
        m = RR.from_dict(r.to_dict())
        for a in ("id", "target", "match", "replacement", "is_regex",
                  "url_regex", "description", "enabled"):
            self.assertEqual(getattr(m, a), getattr(r, a))

    def test_from_dict_tolerates_missing_keys(self):
        m = RR.from_dict({})
        self.assertEqual(m.target, "req_header")
        self.assertEqual(m.match, "")


if __name__ == "__main__":
    unittest.main()
