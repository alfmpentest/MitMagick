"""Every text box's horizontal scrollbar reflects the LONGEST line of the whole
text: the thumb keeps its size while scrolling vertically, and the sideways
position holds over short lines (they show blank) — done with a margin, never
by padding the text. Boxes open at line 1 / column 1; logs at the last line."""
import gc
import glob
import os
import re
import time
import unittest
import weakref

from _bootstrap import mitmagick as R
from _tk import root, settle, tk

_root = root()
_PKG = os.path.dirname(R.__file__)

SHORT, LONG = 10, 400
# Long line at the top and at the bottom, short lines in between.
DOC = '\n'.join(['y' * LONG] + ['s' * SHORT] * 60 + ['z' * LONG])


@unittest.skipIf(_root is None, "no display")
class Base(unittest.TestCase):
    cls = 'EditText95'

    def setUp(self):
        self.win = tk.Toplevel(_root)
        self.win.geometry('400x200+0+0')
        frame = tk.Frame(self.win)
        frame.pack(fill='both', expand=True)
        self.txt = R.dual_scrollbars(getattr(R, self.cls)(frame, height=5))
        self.hsb = self.txt._stable_hscroll.hsb
        self.win.update()

    def tearDown(self):
        self.win.destroy()
        settle()

    def pump(self):
        """Run the debounced measure, then any resulting redraw."""
        end = time.time() + 0.12
        while time.time() < end:
            self.win.update()
            time.sleep(0.005)

    def load(self, text=DOC):
        self.txt.set_content(text)
        self.pump()

    def thumb(self):
        return tuple(float(v) for v in self.hsb.get())

    def size(self):
        a, b = self.thumb()
        return round(b - a, 3)

    def vscroll(self, fraction):
        self.txt.yview_moveto(fraction)
        self.win.update()
        self.win.update()


class ThumbSize(Base):
    def test_size_constant_while_scrolling_vertically(self):
        self.load()
        sizes = set()
        for f in (0, .1, .3, .5, .7, .9, 1, .5, 0):
            self.vscroll(f)
            sizes.add(self.size())
        self.assertEqual(len(sizes), 1, sizes)
        self.assertLess(sizes.pop(), 0.5)

    def test_size_matches_longest_line_when_only_short_lines_show(self):
        self.load()
        at_top = self.size()
        self.vscroll(.5)
        self.assertEqual(self.size(), at_top)

    def test_longest_line_is_offscreen_from_the_start(self):
        text = '\n'.join(['s' * SHORT] * 60 + ['z' * LONG])
        self.load(text)
        self.assertLess(self.size(), 0.5)

    def test_edit_offscreen_updates_the_thumb(self):
        self.load('\n'.join(['s' * SHORT] * 60))
        self.assertEqual(self.size(), 1.0)
        self.txt.insert('end', '\n' + 'z' * LONG)    # below the fold
        self.pump()
        self.assertLess(self.size(), 0.5)
        self.txt.delete('61.0', 'end')               # and removing it shrinks back
        self.pump()
        self.assertEqual(self.size(), 1.0)

    def test_fits_means_full_thumb(self):
        self.load('short\nlines')
        self.assertEqual(self.thumb(), (0.0, 1.0))

    def test_tabs_and_undo(self):
        self.load('\n'.join(['s' * SHORT] * 60 + ['\t' * 40]))
        with_tabs = self.size()
        self.assertLess(with_tabs, 0.5)
        self.txt.edit_undo()                         # back to the empty box
        self.pump()
        self.assertEqual(self.size(), 1.0)


class ReadOnlyBox(ThumbSize):
    """Text95 has undo off, its edit flag must still drive the measure."""
    cls = 'Text95'

    def test_tabs_and_undo(self):
        self.skipTest('no undo stack on the read-only box')


class Position(Base):
    """The pan is a negative left margin, so it is NOT limited by the lines on
    screen: at column 100, a 10-char line just shows blank — and the text itself
    is never padded."""

    def hs(self):
        return self.txt._stable_hscroll

    def test_dragging_to_the_end_reaches_the_end_of_the_longest_line(self):
        self.load()
        self.hs().scroll('moveto', '1.0')
        self.win.update()
        self.assertAlmostEqual(self.thumb()[1], 1.0, places=2)
        self.assertIsNotNone(self.txt.bbox('1.end -1c'), 'last char not shown')

    def test_pan_holds_over_short_lines_which_show_blank(self):
        """[0][100] then scroll down: stay at column 100 (blank), not jump to
        the short line's end."""
        self.load()
        cw = self.hs()._char_width()
        self.hs().scroll('moveto', '0.5')
        self.win.update()
        left, thumb = self.hs()._left, self.thumb()
        self.vscroll(.5)                       # only 10-char lines on screen
        self.assertEqual(self.hs()._left, left)
        self.assertEqual(self.thumb(), thumb)
        self.assertEqual(self.txt.xview()[0], 0.0)    # Tk's own view untouched
        top = self.txt.index('@0,0')
        self.assertIsNone(self.txt.bbox(top), 'short line not blank')
        self.assertGreater(left, SHORT * cw)
        self.vscroll(0)                        # long line back, same column
        self.assertEqual(self.hs()._left, left)
        col = int(self.txt.index('@%d,5' % (cw * 2)).split('.')[1])
        self.assertAlmostEqual(col, left // cw, delta=3)

    def test_text_is_never_padded(self):
        self.load()
        self.hs().scroll('moveto', '0.9')
        self.vscroll(.5)
        self.assertEqual(self.txt.get('1.0', 'end-1c'), DOC)

    def test_scrollbar_arrows_and_trough(self):
        self.load()
        cw = self.hs()._char_width()
        self.hs().scroll('scroll', '3', 'units')
        self.win.update()
        self.assertEqual(self.hs()._left, 3 * cw)
        self.hs().scroll('scroll', '1', 'pages')
        self.win.update()
        self.assertGreater(self.hs()._left, 3 * cw + 100)
        self.hs().scroll('scroll', '-99', 'pages')
        self.win.update()
        self.assertEqual(self.thumb()[0], 0.0)

    def test_external_pan_is_folded_into_the_margin(self):
        """Shift+wheel, caret keys and selection drags pan Tk natively; that
        becomes our pan and Tk's view goes back to 0."""
        self.load()
        self.txt.xview_scroll(800, 'pixels')
        self.win.update()
        self.win.update()
        self.assertEqual(self.txt.xview()[0], 0.0)
        self.assertAlmostEqual(self.hs()._left, 800, delta=10)
        self.assertGreater(self.thumb()[0], 0.1)

    def test_see_reveals_left_of_the_pan(self):
        """Search's see() on a match left of the panned edge brings it back."""
        self.load()
        self.hs().scroll('moveto', '0.8')
        self.win.update()
        self.txt.see('30.2')
        self.win.update()
        self.assertIsNotNone(self.txt.bbox('30.2'))
        self.txt.see('1.390')                  # and far right again
        self.win.update()
        self.assertIsNotNone(self.txt.bbox('1.390'))

    def test_caret_home_comes_into_view(self):
        self.load()
        self.hs().scroll('moveto', '0.8')
        self.win.update()
        self.txt.focus_force()
        self.win.update()
        self.txt.mark_set('insert', '1.0')
        self.txt.event_generate('<KeyRelease>', keysym='Home')
        self.win.update()
        self.assertIsNotNone(self.txt.bbox('1.0'))

    def test_replacing_content_opens_at_first_line_and_column(self):
        self.load()
        self.hs().scroll('moveto', '0.8')
        self.vscroll(.7)
        self.load('short')
        self.assertEqual(self.thumb(), (0.0, 1.0))
        self.load()
        self.assertEqual(self.hs()._left, 0)
        self.assertEqual(self.txt.index('@0,0'), '1.0')
        self.assertEqual(self.txt.index('insert'), '1.0')

    def test_log_view_opens_at_last_line_first_column(self):
        self.load()
        self.hs().scroll('moveto', '0.8')
        R.text_log_end(self.txt)
        self.win.update()
        self.assertEqual(self.hs()._left, 0)
        self.assertIsNotNone(self.txt.bbox('end -1c linestart'))

    def test_wrapped_box_never_pans(self):
        self.txt.config(wrap='word')
        self.load()
        self.hs().scroll('moveto', '0.8')
        self.win.update()
        self.assertEqual(self.hs()._left, 0)
        self.assertEqual(self.thumb(), (0.0, 1.0))

    def test_resize_refits_the_thumb(self):
        self.load()
        small = self.size()
        self.win.geometry('800x200+0+0')
        self.pump()
        self.assertGreater(self.size(), small)


class Robustness(Base):
    def test_huge_single_line_measures_fast(self):
        self.txt.insert('1.0', 'x' * 500000)
        started = time.time()
        self.txt._stable_hscroll._measure()
        self.assertLess(time.time() - started, 0.5)
        self.assertEqual(self.txt._stable_hscroll._doc,
                         500000 * self.txt._stable_hscroll._char_width())

    def test_destroy_with_a_measure_pending_is_quiet(self):
        errors = []
        old = _root.report_callback_exception
        _root.report_callback_exception = lambda *a: errors.append(a)
        try:
            self.txt.insert('1.0', 'text')
            self.txt.destroy()
            self.pump()
        finally:
            _root.report_callback_exception = old
        self.assertEqual(errors, [])


    def test_destroyed_box_is_freed_without_a_gc_pass(self):
        """No box <-> helper cycle: GC passes can land on worker threads, where
        finalizing Tk objects is unsafe (see _tk.py)."""
        hs = weakref.ref(self.txt._stable_hscroll)
        box = weakref.ref(self.txt)
        gc.disable()
        try:
            self.win.destroy()
            self.txt = self.hsb = None
            self.assertIsNone(hs())
            self.assertIsNone(box())
        finally:
            gc.enable()
            self.win = tk.Toplevel(_root)    # for tearDown


@unittest.skipIf(_root is None, "no display")
class UnifiedWheel(Base):
    """Every text box's mouse wheel is handled in ONE place (a 'Text' class
    binding): wheel = vertical, Shift+wheel = sideways THROUGH the margin pan, so
    Tk never pans natively (xview stays 0) and the view can't tear."""

    def _ev(self, num):
        e = tk.Event()
        e.widget, e.num, e.delta, e.state = self.txt, num, 0, 0
        return e

    def test_text_class_binds_the_whole_wheel_set(self):
        for seq in ('<MouseWheel>', '<Button-4>', '<Button-5>',
                    '<Shift-MouseWheel>', '<Shift-Button-4>', '<Shift-Button-5>'):
            self.assertTrue(_root.bind_class('Text', seq), seq)

    def test_shift_wheel_pans_through_the_margin_not_native_xview(self):
        self.load()
        hs = self.txt._stable_hscroll
        self.assertEqual(hs._left, 0)
        R.on_text_wheel_horizontal(self._ev(5))        # Shift+wheel right
        R.on_text_wheel_horizontal(self._ev(5))
        self.pump()
        self.assertGreater(hs._left, 0)                # margin moved …
        self.assertEqual(self.txt.xview()[0], 0.0)     # … native pan did not
        R.on_text_wheel_horizontal(self._ev(4))        # Shift+wheel left
        self.pump()
        self.assertEqual(self.txt.xview()[0], 0.0)

    def test_vertical_wheel_scrolls_the_view(self):
        self.load()
        top0 = self.txt.yview()[0]
        for _ in range(3):
            R.on_text_wheel_vertical(self._ev(5))
        self.pump()
        self.assertGreater(self.txt.yview()[0], top0)

    def test_handlers_survive_an_empty_event(self):
        self.assertEqual(R.on_text_wheel_vertical(None), 'break')
        self.assertEqual(R.on_text_wheel_horizontal(None), 'break')


class EveryBoxIsWired(unittest.TestCase):
    def test_no_text_box_uses_a_bare_scrollbar_link(self):
        """Only Treeviews may still connect xscrollcommand directly."""
        bad = []
        for path in glob.glob(os.path.join(_PKG, '*.py')):
            with open(path, encoding='utf-8') as fh:
                for n, line in enumerate(fh, 1):
                    m = re.search(r'command=([\w.]+)\.xview\b', line)
                    if m and not re.search(r'tree|_tv\b', m.group(1)):
                        bad.append('%s:%d' % (os.path.basename(path), n))
        self.assertEqual(bad, [])


if __name__ == '__main__':
    unittest.main()
