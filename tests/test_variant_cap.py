"""Per-template query-variant cap (scan.py).

The browser crawler treats each distinct URL as a page, so an SPA whose tab /
pagination / row-id lives in the query string (`?tab=…`, `?nav=<id>`) explodes
into hundreds of same-view navigations. Stealth/Normal cap how many distinct
query variants of ONE path are crawled (enough to surface its endpoints/POSTs
without re-walking the view); Aggressive keeps no restraint.

These assert the pure decision helpers `_path_key`, `_variant_allowed` and
`_record_variant` — no browser needed (the scan constructs with driver=None).
"""
import unittest

from _bootstrap import mitmagick

scan = mitmagick.scan


class PathKeyTest(unittest.TestCase):
    def test_strips_query_keeps_path(self):
        s = scan(mode="Normal")
        a = s._path_key("https://h/dashboard/x?tab=A&nav=1")
        b = s._path_key("https://h/dashboard/x?tab=B&nav=2")
        self.assertEqual(a, b)
        self.assertEqual(a, "https://h/dashboard/x")

    def test_trailing_slash_normalised(self):
        s = scan(mode="Normal")
        self.assertEqual(s._path_key("https://h/p/?q=1"),
                         s._path_key("https://h/p?q=2"))

    def test_different_paths_distinct(self):
        s = scan(mode="Normal")
        self.assertNotEqual(s._path_key("https://h/a?x=1"),
                            s._path_key("https://h/b?x=1"))

    def test_spa_hash_route_kept(self):
        s = scan(mode="Normal")
        self.assertNotEqual(s._path_key("https://h/#/a?x=1"),
                            s._path_key("https://h/#/b?x=1"))


class VariantCapTest(unittest.TestCase):
    def test_mode_caps_wired(self):
        self.assertEqual(mitmagick.SCAN_MODES["Stealth"]["query_variant_cap"], 5)
        self.assertEqual(mitmagick.SCAN_MODES["Normal"]["query_variant_cap"], 20)
        self.assertIsNone(mitmagick.SCAN_MODES["Aggressive"]["query_variant_cap"])
        # The scan reads its own cap from the mode profile.
        self.assertEqual(scan(mode="Stealth")._query_variant_cap, 5)
        self.assertIsNone(scan(mode="Aggressive")._query_variant_cap)

    def test_queryless_always_allowed(self):
        s = scan(mode="Stealth")
        for _ in range(100):
            self.assertTrue(s._variant_allowed("https://h/page"))
            s._record_variant("https://h/page")      # no-op for no query

    def test_cap_admits_then_blocks(self):
        s = scan(mode="Stealth")               # cap = 5
        url = "https://h/dash?tab={}"
        admitted = 0
        for i in range(12):
            u = url.format(i)
            if s._variant_allowed(u):
                s._record_variant(u)
                admitted += 1
        self.assertEqual(admitted, 5)
        # A brand-new variant is now blocked …
        self.assertFalse(s._variant_allowed(url.format(99)))
        # … but an ALREADY-admitted one still passes (re-discovery is fine).
        self.assertTrue(s._variant_allowed(url.format(0)))

    def test_cap_is_per_path(self):
        s = scan(mode="Stealth")
        for i in range(5):
            s._record_variant(f"https://h/a?x={i}")
        # /a is full, /b is untouched.
        self.assertFalse(s._variant_allowed("https://h/a?x=9"))
        self.assertTrue(s._variant_allowed("https://h/b?x=9"))

    def test_aggressive_unlimited(self):
        s = scan(mode="Aggressive")            # cap = None
        for i in range(500):
            u = f"https://h/dash?tab={i}"
            self.assertTrue(s._variant_allowed(u))
            s._record_variant(u)
        self.assertEqual(s._path_variants, {})   # nothing tracked when uncapped


if __name__ == "__main__":
    unittest.main()
