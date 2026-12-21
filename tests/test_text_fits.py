"""Text never clips inside dropdown buttons or lists, whatever the font: `width`
counts '0' digits, and a proportional font (Comic Neue), a glyph from a fallback
font or a high DPI can make a label wider than that."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle
from tkinter import font as tkfont

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display')
class FitTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)

    def tearDown(self):
        pop = R.__dict__.get('_pick_pop')
        if pop is not None:
            pop.destroy()
            R.__dict__['_pick_pop'] = None
        self.top.destroy()
        settle()

    def test_a_dropdown_grows_to_fit_a_label_wider_than_its_width(self):
        b = R.scroll_menu(self.top, 'WWWWWWWWWW', [('a', None)], width=6)
        b.pack()
        self.top.update()
        f = tkfont.Font(font=b.cget('font'))
        self.assertGreaterEqual(b.winfo_width(), f.measure(b.cget('text')))
        self.assertTrue(b.cget('text').endswith('▾'))

    def test_a_dropdown_that_fits_keeps_its_width(self):
        b = R.scroll_menu(self.top, 'ab', [('a', None)], width=12)
        self.assertEqual(int(b.cget('width')), 12)

    def test_list_rows_of_wide_glyphs_fit(self):
        b = R.scroll_menu(self.top, 'x', [(R.divider(), None), ('a', lambda: None)])
        b.pack()
        self.top.update()
        b.open_menu()
        self.top.update()
        lb = [w for w in R._pick_pop.winfo_children()[0].winfo_children()
              if w.winfo_class() == 'Listbox'][0]
        f = tkfont.Font(font=lb.cget('font'))
        self.assertGreaterEqual(lb.winfo_width(), f.measure(R.divider()))


if __name__ == '__main__':
    unittest.main()
