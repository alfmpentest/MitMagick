"""A textbox scrolled to the end of a long line must not snap back to column 1
when you type or backspace.

Regression: the stable-hscroll pans with a negative `_PAN` margin, and Tk's
count -xpixels measures a line AS PANNED (`true - pan`). Taken raw, a box panned
to the end of a 2500 px line measured as one screen wide, so the delayed
re-measure after every keystroke clamped the pan to 0, and `reveal()` (run on
every <KeyRelease>) computed the caret's x off by the pan too."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display')
class HScrollEditTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        f = tk.Frame(self.top)
        f.pack(fill='both', expand=True)
        self.t = R.dual_scrollbars(R.EditText95(f, width=25, height=3))
        self.top.geometry('320x100+80+80')
        self.top.deiconify()
        self._pump(0.1)

    def tearDown(self):
        self.top.destroy()
        settle()

    def _pump(self, secs):
        end = time.time() + secs
        while time.time() < end:
            self.top.update()
            time.sleep(0.01)

    def _hs(self):
        return self.t._stable_hscroll

    def _panned_to_end(self, text):
        self.t.insert('1.0', text)
        self._pump(0.1)
        self.t.focus_force()
        self.t.mark_set('insert', '1.end')
        self.t.see('insert')
        self._pump(0.15)
        return self._hs()._left

    def _key(self, keysym):
        self.t.event_generate('<KeyPress>', keysym=keysym, when='tail')
        self.t.event_generate('<KeyRelease>', keysym=keysym, when='tail')
        self._pump(0.1)            # past the 40 ms delayed measure

    def test_measure_while_panned_keeps_the_true_width(self):
        hs = self._hs()
        left = self._panned_to_end('X' * 300)
        self.assertGreater(left, hs._view_width())       # really panned
        full = hs._doc
        hs._measure()
        self.assertEqual(hs._doc, full)                  # not `full - pan`
        self.assertEqual(hs._left, left)

    def test_typing_and_backspace_at_line_end_keep_the_pan(self):
        hs = self._hs()
        left = self._panned_to_end('X' * 300)
        cw = hs._char_width()
        for ks in ('a', 'b', 'BackSpace', 'c'):
            self._key(ks)
            # the pan follows the caret a char at a time; never snaps to 0
            self.assertGreater(hs._left, left - 2 * cw, ks)
        self.assertEqual(self.t.index('insert'), '1.302')

    def test_typing_in_the_middle_of_a_panned_line_keeps_the_pan(self):
        hs = self._hs()
        self._panned_to_end('X' * 300)
        self.t.mark_set('insert', '1.290')
        self._pump(0.05)
        left = hs._left
        self._key('a')
        self.assertEqual(hs._left, left)

    def test_reveal_uses_unpanned_positions(self):
        hs = self._hs()
        self._panned_to_end('X' * 300)
        cw = hs._char_width()
        hs.reveal('1.10')                    # far left of the pan: go there
        self.assertLessEqual(hs._left, 10 * cw)
        hs.reveal('1.end')                   # and back to the end
        self.assertGreater(hs._left, 250 * cw)

    def test_background_box_is_not_yanked_to_its_caret_on_measure(self):
        # A box that does NOT have focus must keep its scroll position when a
        # measure fires (e.g. a streamed response), not jump to its insert mark.
        self.t.insert('1.0', 'X' * 300 + '\n' + 'Y' * 300)
        self.t.mark_set('insert', '1.0')
        self.top.focus_force()
        self._pump(0.1)
        self.t.xview_moveto(0)
        self._hs()._left = 500
        self._hs()._apply()
        self._hs()._measure()
        self._pump(0.05)
        self.assertEqual(self._hs()._left, 500)


if __name__ == '__main__':
    unittest.main()
