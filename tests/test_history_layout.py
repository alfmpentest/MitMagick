"""Proxy History popup: its minimum size is a quarter of the screen, and at that
size every control stays fully on screen — above all the annotation row (Flag /
Tags / Note / Apply), which used to be squeezed out, in any style or font size."""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _walk(w):
    for child in w.winfo_children():
        yield child
        yield from _walk(child)


@unittest.skipIf(_root is None, 'no display')
class HistoryLayoutTest(unittest.TestCase):
    def setUp(self):
        self.win = None
        self.addCleanup(R.apply_font_size, R.C['font'][1])
        self.addCleanup(R.restyle_app, _root, 'Classic')

    def tearDown(self):
        if self.win is not None:
            self.win.destroy()
        self.win = None
        settle()

    def _open(self, size=None):
        panel = types.SimpleNamespace(history=[], _history_win=None)
        self.win = R.ProxyHistoryDialog(_root, panel)
        w, h = size or self.win._min_size()
        self.win.geometry('%dx%d+0+0' % (w, h))
        self.win.update()
        return self.win

    def _assert_inside(self, win, widget, label):
        self.assertTrue(widget.winfo_ismapped(), label)
        left = widget.winfo_rootx() - win.winfo_rootx()
        top = widget.winfo_rooty() - win.winfo_rooty()
        self.assertGreaterEqual(left, 0, label)
        self.assertGreaterEqual(top, 0, label)
        self.assertLessEqual(left + widget.winfo_width(), win.winfo_width(), label)
        self.assertLessEqual(top + widget.winfo_height(), win.winfo_height(), label)
        self.assertGreaterEqual(widget.winfo_width(), widget.winfo_reqwidth()
                                if widget.winfo_class() != 'Entry' else 40, label)

    def _assert_controls_visible(self, win, label):
        for w in _walk(win._ann_bar):
            self._assert_inside(win, w, f'{label}: annotation {w.winfo_class()}')
        self._assert_inside(win, win._opt_btn, f'{label}: Options')

    def test_minimum_is_a_quarter_of_the_screen(self):
        win = self._open()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        self.assertEqual(win.minsize(), win._min_size())
        w, h = win.minsize()
        # Half of each side, less only the window's own frame and the desktop panel
        self.assertLessEqual(w, sw // 2)
        self.assertLessEqual(h, sh // 2)
        self.assertGreaterEqual(w, sw // 2 - 20)
        self.assertGreaterEqual(h, sh // 2 - 70)

    def test_overhead_lets_kali_snap_it_to_a_quarter(self):
        # Content area of a quarter-tiled window on the owner's Kali Xfce: 950×486.
        ow, oh = R.ProxyHistoryDialog._QUARTER_OVERHEAD
        self.assertLessEqual(1920 // 2 - ow, 950)
        self.assertLessEqual(1080 // 2 - oh, 486)

    def test_annotation_row_spans_the_popup_foot(self):
        win = self._open()
        self.assertIs(win._ann_bar.master, win)
        self.assertEqual(win._ann_bar.winfo_width(), win.winfo_width() - 12)
        self.assertGreater(win._ann_bar.winfo_rooty(), win.tree.winfo_rooty())

    def test_controls_stay_visible_at_the_minimum_in_every_style_and_font_size(self):
        for style in R.STYLE_NAMES:
            R.restyle_app(_root, style)
            for font_size in (8, 14):
                R.apply_font_size(font_size)
                win = self._open()
                self._assert_controls_visible(win, f'{style} {font_size}pt')
                win.destroy()
                self.win = None

    def test_controls_stay_visible_on_a_small_laptop_quarter(self):
        win = self._open((683 - 16, 384 - 64))
        self._assert_controls_visible(win, '1366×768 quarter')

    def test_note_grows_with_the_window(self):
        win = self._open()
        note = [w for w in _walk(win._ann_bar)
                if w.winfo_class() == 'Entry'][-1]
        before = note.winfo_width()
        win.geometry('%dx%d+0+0' % (win.winfo_width() + 100, win.winfo_height()))
        win.update()
        self.assertEqual(note.winfo_width(), before + 100)


if __name__ == '__main__':
    unittest.main()
