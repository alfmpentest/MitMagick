"""_FuzzGenDialog dropdown sizing: every scroll-menu button in a popup is sized
to the LONGEST label it can show, and all dropdowns in the same popup share that
width (so none truncates and they line up). Regression for 'Base64 ×2 (double)'
and 'No IV (first block is C0)' being clipped at the old fixed width 14.
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class GenDialogWidths(unittest.TestCase):
    def _widths(self, kind):
        d = R._FuzzGenDialog(_root, kind, lambda _x: None)
        names = ('base_btn', 'charset_btn', 'fmt_btn', 'iv_btn', 'sweep_btn')
        btns = [getattr(d, n) for n in names if hasattr(d, n)]
        ws = [int(b.cget('width')) for b in btns]
        d.destroy()
        settle()
        return ws

    def _maxlabel(self, *dicts):
        return max(len(v) for d in dicts for v in d.values())

    def test_uniform_within_each_popup(self):
        for kind in ('number', 'charset', 'cbc', 'cbcsweep'):
            ws = self._widths(kind)
            self.assertTrue(ws, kind)
            self.assertEqual(len(set(ws)), 1,
                             f'{kind}: dropdowns not uniform: {ws}')

    def test_cbc_fits_longest_label(self):
        # Both the Seed-format and IV-handling dropdowns must fit the longest of
        # EITHER set — the IV label 'No IV (first block is C0)'.
        longest = self._maxlabel(R._FuzzGenDialog._FMT_LABELS,
                                  R._FuzzGenDialog._IV_LABELS)
        for w in self._widths('cbc'):
            self.assertGreaterEqual(w, longest)

    def test_cbcsweep_fits_longest_label(self):
        longest = self._maxlabel(R._FuzzGenDialog._FMT_LABELS,
                                 R._FuzzGenDialog._SWEEP_LABELS)
        for w in self._widths('cbcsweep'):
            self.assertGreaterEqual(w, longest)

    def test_cbc_wider_than_old_fixed(self):
        # The bug was width 14 clipping long labels; cbc must now be wider.
        self.assertGreater(self._widths('cbc')[0], 14)


@unittest.skipIf(_root is None, 'no display for Tk')
class GenDialogBlankDefaults(unittest.TestCase):
    """All text inputs start blank — their old defaults now live in the tooltips
    as examples, so the user types the value instead of clearing a prefill."""
    _FIELDS = {
        'number':   ['start', 'stop', 'step', 'pad'],
        'charset':  ['min', 'max'],
        'null':     ['count'],
        'regex':    ['limit'],
        'cbc':      ['seed', 'known', 'find', 'replace', 'bs'],
        'cbcsweep': ['seed', 'start', 'stop'],
    }

    def test_text_fields_start_empty(self):
        for kind, keys in self._FIELDS.items():
            d = R._FuzzGenDialog(_root, kind, lambda _x: None)
            try:
                for k in keys:
                    self.assertEqual(d.vars[k].get(), '',
                                     f'{kind}.{k} should start blank')
                if kind == 'regex':
                    self.assertEqual(d.pattern_var.get(), '')
                if kind == 'charset':
                    self.assertEqual(d.custom_var.get(), '')
            finally:
                d.destroy()
                settle()

    def test_blank_required_field_shows_friendly_message(self):
        # Generate with everything blank → inline guidance, not a raw int() error.
        for kind in ('number', 'null', 'regex', 'cbc', 'cbcsweep'):
            d = R._FuzzGenDialog(_root, kind, lambda _x: None)
            try:
                d._apply()
                msg = d.msg_lbl.cget('text')
                self.assertTrue(msg, f'{kind}: expected an inline message')
                self.assertNotIn('int()', msg, kind)
                self.assertNotIn('invalid literal', msg, kind)
                self.assertTrue(d.winfo_exists(),
                                f'{kind}: dialog should stay open on bad input')
            finally:
                d.destroy()
                settle()


if __name__ == '__main__':
    unittest.main()
