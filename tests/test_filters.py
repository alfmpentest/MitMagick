"""Foundation for History rich-filter (#6): the int-spec matcher and the
ffuf-style match/filter predicate that already exist in helper.

_make_int_matcher(spec) -> predicate | None
_passes_filters(status, size, mc, ms, fc, fs) -> bool
"""
import unittest

from _bootstrap import mitmagick

h = mitmagick.helper


class IntMatcher(unittest.TestCase):
    def test_empty_spec_is_none(self):
        self.assertIsNone(h._make_int_matcher(""))
        self.assertIsNone(h._make_int_matcher(None))
        self.assertIsNone(h._make_int_matcher("  ,  "))

    def test_exact_values(self):
        m = h._make_int_matcher("200,301")
        self.assertTrue(m(200))
        self.assertTrue(m(301))
        self.assertFalse(m(302))

    def test_range(self):
        m = h._make_int_matcher("400-499")
        self.assertTrue(m(400))
        self.assertTrue(m(450))
        self.assertTrue(m(499))
        self.assertFalse(m(399))
        self.assertFalse(m(500))

    def test_mixed_and_whitespace(self):
        m = h._make_int_matcher(" 200 , 301 , 400-499 ")
        self.assertTrue(m(200))
        self.assertTrue(m(404))
        self.assertFalse(m(302))

    def test_none_value_never_matches(self):
        m = h._make_int_matcher("200")
        self.assertFalse(m(None))

    def test_garbage_tokens_ignored(self):
        self.assertIsNone(h._make_int_matcher("abc,,xyz"))


class PassesFilters(unittest.TestCase):
    def test_no_constraints_passes(self):
        self.assertTrue(h._passes_filters(200, 123, None, None, None, None))

    def test_filter_code_excludes(self):
        fc = h._make_int_matcher("404")
        self.assertFalse(h._passes_filters(404, 10, None, None, fc, None))
        self.assertTrue(h._passes_filters(200, 10, None, None, fc, None))

    def test_match_code_is_required_whitelist(self):
        mc = h._make_int_matcher("200")
        self.assertTrue(h._passes_filters(200, 10, mc, None, None, None))
        self.assertFalse(h._passes_filters(301, 10, mc, None, None, None))

    def test_filter_size_excludes(self):
        fs = h._make_int_matcher("0")
        self.assertFalse(h._passes_filters(200, 0, None, None, None, fs))
        self.assertTrue(h._passes_filters(200, 5, None, None, None, fs))

    def test_filter_beats_match_when_both_hit(self):
        mc = h._make_int_matcher("200")
        fc = h._make_int_matcher("200")
        # fc is evaluated first and excludes.
        self.assertFalse(h._passes_filters(200, 10, mc, None, fc, None))


if __name__ == "__main__":
    unittest.main()
