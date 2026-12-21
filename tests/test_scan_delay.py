"""Per-request Delay spinbox (seconds, decimals) in Manage fuzzer/browser/tech, and
the removal of the Intensity picker from the Scan Settings menu."""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class ValueTest(unittest.TestCase):
    def test_delay_value_accepts_floats_and_clamps(self):
        self.assertEqual(R.delay_value('0.5'), 0.5)
        self.assertEqual(R.delay_value('2'), 2.0)
        self.assertEqual(R.delay_value(''), 0.0)
        self.assertEqual(R.delay_value('x', 1.0), 1.0)
        self.assertEqual(R.delay_value(-3), 0.0)
        self.assertEqual(R.delay_value(9999), 600.0)

    def test_fmt_delay_is_compact(self):
        self.assertEqual(R._fmt_delay(0.0), '0')
        self.assertEqual(R._fmt_delay(0.5), '0.5')
        self.assertEqual(R._fmt_delay(2.0), '2')

    def test_settings_defaults(self):
        for k in ('tech_delay', 'fuzz_delay', 'browser_delay'):
            self.assertEqual(R.DEFAULT_SETTINGS[k], 0.0)


class ScanPacingTest(unittest.TestCase):
    def test_delay_overrides_the_mode_page_delay(self):
        sc = R.scan(mode='Aggressive', delay=0.5)
        self.assertEqual(sc._page_delay, (0.5, 0.5))

    def test_no_delay_keeps_the_mode_pacing(self):
        base = R.scan(mode='Normal')._page_delay
        self.assertEqual(R.scan(mode='Normal', delay=None)._page_delay, base)
        self.assertEqual(R.scan(mode='Normal', delay=0)._page_delay, base)


@unittest.skipIf(_root is None, 'no display')
class SpinboxTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root); self.top.withdraw(); self.d = None

    def tearDown(self):
        if self.d is not None:
            self.d.destroy()
        self.top.destroy(); self.d = self.top = None; settle()

    def test_delay_spinbox_is_a_float_spinner(self):
        var = tk.StringVar(value='0')
        sb = R.delay_spinbox(self.top, var)
        self.assertEqual(sb.winfo_class(), 'Spinbox')
        self.assertEqual(float(sb.cget('increment')), 0.5)
        self.assertEqual(float(sb.cget('to')), 600.0)

    def test_fuzzer_has_delay_right_of_subfolders_and_gathers_float(self):
        self.d = R.FuzzerScanDialog(self.top, {}, lambda s: None)
        self.d.update()
        self.d._fz_delay_var.set('0.5')
        self.assertEqual(self.d._gather()['fuzz_delay'], 0.5)

    def test_browser_has_delay_and_gathers_float(self):
        self.d = R.BrowserScanDialog(self.top, {}, lambda s: None)
        self.d.update()
        self.d._browser_delay_var.set('1.5')
        self.assertEqual(self.d._gather()['browser_delay'], 1.5)



if __name__ == '__main__':
    unittest.main()
