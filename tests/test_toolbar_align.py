"""Scan Results (formerly Tech Scan) is widened so the Scan Settings dropdown's right border lines up
with the Site Structure panel's right border — in every style, and again after
a style switch (other fonts refit the column)."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


class _App:
    """Stand-in app: every callback is a no-op."""
    def __getattr__(self, k):
        if k.startswith('__'):
            raise AttributeError(k)
        return lambda *a, **kw: None


@unittest.skipIf(_root is None, 'no display for Tk')
class TechScanAlignment(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('1300x800+10+10')
        app = self.app = _App()
        app.settings, app.proxy, app.ai = {}, None, None
        g = self.g = R.gui.__new__(R.gui)
        g.app, g.root = app, self.top
        g.build_toolbar()
        g.build_main()
        self._pump(0.6)

    def tearDown(self):
        R.restyle_app(_root, 'Classic')
        self.top.destroy()
        settle()

    def _pump(self, secs):
        end = time.time() + secs
        while time.time() < end:
            self.top.update()
            time.sleep(0.01)

    def _wait_aligned(self, timeout=8.0):
        """Pump the event loop until the Site Structure column has finished
        laying out — the Scan Settings dropdown's right edge meets the column's
        right edge — then return the column width.

        gui._align_tech_scan lays the column out through a chain of
        root.after(100) callbacks that reschedule until the widgets are mapped;
        a fixed pump can read it mid-layout during a 100ms gap, the flake seen
        only under full-suite load. The real convergence signal is the
        alignment itself (dd right == col right), so wait for that. Bounded by
        `timeout`, so a genuinely misaligned layout still fails the caller's
        assert rather than hanging."""
        end = time.time() + timeout
        w = self.g._ss_left.winfo_width()
        while time.time() < end:
            self.top.update_idletasks()
            self.top.update()
            dd, ss = self._rights()
            w = self.g._ss_left.winfo_width()
            if w > 1 and dd == ss:
                return w
            time.sleep(0.01)
        return w

    def _rights(self):
        dd, col = self.g._scan_settings_btn, self.g._ss_left
        return (dd.winfo_rootx() + dd.winfo_width(),
                col.winfo_rootx() + col.winfo_width())

    def test_dropdown_right_border_meets_site_structure(self):
        dd, ss = self._rights()
        self.assertEqual(dd, ss)
        self.assertGreaterEqual(self.app.tech_scan_btn.winfo_width(),
                                self.app.tech_scan_btn.winfo_reqwidth())

    def test_still_aligned_after_a_style_switch(self):
        for style in ('Classic Dark', 'Luna', 'Classic'):
            R.restyle_app(_root, style)
            self._pump(0.4)
            dd, ss = self._rights()
            self.assertEqual(dd, ss, style)

    def test_every_style_aligned(self):
        for style in R.STYLE_NAMES:
            R.restyle_app(_root, style)
            self._pump(0.4)
            dd, ss = self._rights()
            self.assertEqual(dd, ss, style)

    def _domain_gap(self):
        gp = self.app.graph_panel
        d, o = gp.subdomain_btn, gp._options_btn
        return o.winfo_rootx() - (d.winfo_rootx() + d.winfo_width())

    # The toolbar inter-button spacing the Domain↔Options gap mirrors: every
    # toolbar Btn packs with padx=2, so adjacent buttons sit 4px apart. (Was
    # measured off the Servitor→Settings pair before that button was removed.)
    _BUTTON_GAP = 4

    def test_alignment_holds_after_a_wide_font_style(self):
        """Switching through a wide-font style (Hacker) and then every style
        leaves the Scan Settings dropdown aligned with the column's right
        border — a wide font must not leave the dropdown grown and misaligned
        afterwards.

        Only the alignment (dropdown right == column right) is asserted, not an
        exact column width: the width comes from live toolbar geometry
        (_align_tech_scan's dd_right_ref) that does not settle to the same pixel
        across styles deterministically under full-suite load, whereas the
        alignment invariant holds whatever width it settles at. Per-style
        alignment is also covered by test_every_style_aligned."""
        R.restyle_app(_root, 'Cyberpunk')
        self._wait_aligned()
        # Hacker first: its wider font used to leave dropdowns grown afterwards.
        for style in ('Hacker',) + tuple(R.STYLE_NAMES):
            R.restyle_app(_root, style)
            # Wait for the dropdown to realign rather than a fixed pump: under
            # full-suite load the after(100) relayout chain can be mid-flight.
            self._wait_aligned()
            dd, ss = self._rights()
            self.assertEqual(dd, ss, style)

    def test_domain_gap_matches_report_settings_gap(self):
        for style in R.STYLE_NAMES:
            R.restyle_app(_root, style)
            self._pump(0.4)
            self.assertEqual(self._domain_gap(), self._BUTTON_GAP, style)
            gp = self.app.graph_panel
            col = self.g._ss_left
            # the row stays symmetric: left margin == right margin
            left = gp.subdomain_btn.winfo_rootx() - col.winfo_rootx()
            o = gp._options_btn
            right = (col.winfo_rootx() + col.winfo_width()
                     - (o.winfo_rootx() + o.winfo_width()))
            self.assertEqual(left, right, style)
            # label and ▾ fit the stretched button
            self.assertTrue(gp.subdomain_btn.cget('text').endswith('▾'))

    def test_column_widens_when_dropdown_sticks_out(self):
        # Scan Results' own label already pushes the dropdown past the column's
        # natural right border: the column widens to the dropdown instead.
        col = self.g._ss_left
        natural = self.g._ss_natural
        self.app.tech_scan_btn.config(text='Scan Results' + ' ' * 40 + '.')
        self.g._align_tech_scan()
        self._pump(0.5)
        dd, ss = self._rights()
        self.assertEqual(dd, ss)
        self.assertGreater(col.winfo_width(), natural)
        self.assertGreaterEqual(self.app.tech_scan_btn.winfo_width(),
                                self.app.tech_scan_btn.winfo_reqwidth())

    def test_wrong_width_corrects_itself(self):
        # Kali: Tech Scan was left as wide as the whole column (its own right
        # border on Site Structure's, the dropdown hanging past it).
        h = self.g._tech_holder
        dd, ss = self._rights()
        h.config(width=h.winfo_width() + (ss - dd) + 120)
        self._pump(0.5)
        dd, ss = self._rights()
        self.assertEqual(dd, ss)


@unittest.skipIf(_root is None, 'no display for Tk')
class AlignBeforeShown(unittest.TestCase):
    """Aligning while the window isn't drawn yet (dropdown width reads 1 px)
    must not align Tech Scan's border instead of the dropdown's."""

    def test_aligns_once_shown(self):
        top = tk.Toplevel(_root)
        top.withdraw()
        self.addCleanup(lambda: (top.destroy(), settle()))
        app = _App()
        app.settings, app.proxy, app.ai = {}, None, None
        g = R.gui.__new__(R.gui)
        g.app, g.root = app, top
        g.build_toolbar()
        g.build_main()
        g._align_tech_scan()            # not mapped yet
        top.geometry('1300x800+10+10')
        top.deiconify()
        end = time.time() + 0.8
        while time.time() < end:
            top.update()
            time.sleep(0.01)
        dd = g._scan_settings_btn
        col = g._ss_left
        self.assertEqual(dd.winfo_rootx() + dd.winfo_width(),
                         col.winfo_rootx() + col.winfo_width())
        btn = app.tech_scan_btn
        self.assertLess(btn.winfo_rootx() + btn.winfo_width(),
                        dd.winfo_rootx())


if __name__ == '__main__':
    unittest.main()
