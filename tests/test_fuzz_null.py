"""Fuzzer Null-payloads generator (Generators ▾ → Null payloads…).

Burp's "Null payloads": N empty payloads that substitute NOTHING at a position,
so the request is sent N times unchanged — e.g. to repeat each username 5 times
in a Cluster-bomb run and trip an account lock. mitmagick carries each null as
the FUZZ_NULL_TOKEN sentinel through the payload box (blank lines are skipped
there like wordlist noise) and turns it back into '' when the combo is built
(FuzzerDialog._position_words).
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class NullGenerator(unittest.TestCase):
    def test_generates_n_sentinels(self):
        out = R.fuzz_gen_null(5)
        self.assertEqual(out, [R.FUZZ_NULL_TOKEN] * 5)

    def test_count_is_coerced_and_bounded(self):
        self.assertEqual(R.fuzz_gen_null('3'), [R.FUZZ_NULL_TOKEN] * 3)
        self.assertEqual(len(R.fuzz_gen_null(R.FUZZ_GEN_LIMIT + 10)),
                         R.FUZZ_GEN_LIMIT)

    def test_non_positive_count_rejected(self):
        for bad in (0, -1):
            with self.assertRaises(ValueError):
                R.fuzz_gen_null(bad)

    def test_sentinel_is_not_a_blank_line(self):
        # The sentinel must be truthy after strip(), or the payload box would
        # drop it as blank noise before it ever reaches a run.
        self.assertTrue(R.FUZZ_NULL_TOKEN.strip())


@unittest.skipIf(_root is None, 'no display for Tk')
class NullGeneratorDialog(unittest.TestCase):
    def test_menu_offers_null_payloads(self):
        d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        try:
            labels = [lbl for lbl, _cmd in d._gen_items()]
            self.assertIn('Null payloads', labels)
        finally:
            d.destroy()
            settle()

    def test_dialog_count_five_emits_five_sentinels(self):
        got = []
        dlg = R._FuzzGenDialog(_root, 'null', got.extend)
        try:
            dlg.vars['count'].set('5')
            dlg._apply()
            self.assertEqual(got, [R.FUZZ_NULL_TOKEN] * 5)
            self.assertFalse(dlg.winfo_exists())   # clean generate closes
        finally:
            if dlg.winfo_exists():
                dlg.destroy()
            settle()

    def test_dialog_blank_count_warns_and_stays_open(self):
        got = []
        dlg = R._FuzzGenDialog(_root, 'null', got.extend)
        try:
            dlg._apply()
            self.assertEqual(got, [])
            self.assertTrue(dlg.winfo_exists())
            self.assertTrue(dlg.msg_lbl.cget('text'))
        finally:
            dlg.destroy()
            settle()


@unittest.skipIf(_root is None, 'no display for Tk')
class NullInCombo(unittest.TestCase):
    """_position_words — the pure seam both the sequential and parallel runs use
    to turn a position's stored payload text into its payload list."""
    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))

    def tearDown(self):
        self.d.destroy()
        settle()

    def test_sentinels_become_empty_payloads(self):
        self.d.pos_payloads[2] = '\n'.join([R.FUZZ_NULL_TOKEN] * 3)
        self.assertEqual(self.d._position_words(2), ['', '', ''])

    def test_blank_lines_still_skipped(self):
        # A real wordlist with comment gaps keeps dropping blank lines.
        self.d.pos_payloads[1] = 'admin\n\n   \nroot\n'
        self.assertEqual(self.d._position_words(1), ['admin', 'root'])

    def test_nulls_and_words_coexist(self):
        self.d.pos_payloads[1] = 'a\n%s\nb' % R.FUZZ_NULL_TOKEN
        self.assertEqual(self.d._position_words(1), ['a', '', 'b'])

    def test_empty_position_is_empty(self):
        self.assertEqual(self.d._position_words(9), [])


if __name__ == '__main__':
    unittest.main()
