"""Hover help tooltips: a short, menu-styled text (the raised-gray right-click
menu look, NOT the old white note box) shown when the pointer rests on a widget.
Disabled via Interface ▸ Show help tooltips. The old white-box body tooltip
(_BodyTip) is gone; the body note now flows through the shared tooltip."""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle


class Settings(unittest.TestCase):
    def test_default_on(self):
        self.assertTrue(R.DEFAULT_SETTINGS['show_tooltips'])

    def test_helper_reads_live_then_file(self):
        self.assertTrue(R.get_show_tooltips({'show_tooltips': True}))
        self.assertFalse(R.get_show_tooltips({'show_tooltips': False}))

    def test_old_white_box_tooltip_removed(self):
        self.assertFalse(hasattr(R, '_BodyTip'))


_root = root()


@unittest.skipIf(_root is None, 'no display')
class Tip(unittest.TestCase):
    def setUp(self):
        self.on = True
        p = mock.patch.object(R, 'get_show_tooltips',
                              side_effect=lambda *a, **k: self.on)
        p.start()
        self.addCleanup(p.stop)
        self.top = R.tk.Toplevel(_root)

    def tearDown(self):
        self.top.destroy()
        settle()

    def _label(self, tip):
        return tip.win.winfo_children()[0].winfo_children()[0]

    def test_menu_styled_window(self):
        e = R.Entry95(self.top)
        tip = R.attach_tooltip(e, 'Help me')
        tip._show()
        self.assertIsNotNone(tip.win)
        lbl = self._label(tip)
        self.assertEqual(lbl.cget('text'), 'Help me')
        self.assertEqual(str(lbl.cget('bg')), R.C['btn'])     # menu gray, not white
        tip._hide()
        self.assertIsNone(tip.win)
        self.assertIsNone(R._tooltip_win)

    def test_disabled_shows_nothing(self):
        self.on = False
        tip = R.attach_tooltip(R.Entry95(self.top), 'nope')
        tip._show()
        self.assertIsNone(tip.win)

    def test_callable_text_and_empty(self):
        tip = R.attach_tooltip(R.Entry95(self.top), lambda: '')
        tip._show()
        self.assertIsNone(tip.win)                            # empty → no tip
        note = ['later']
        tip2 = R.attach_tooltip(R.Entry95(self.top), lambda: note[0])
        tip2._show()
        self.assertEqual(self._label(tip2).cget('text'), 'later')
        tip2._hide()

    def test_only_one_tip_at_a_time(self):
        a = R.attach_tooltip(R.Entry95(self.top), 'A')
        b = R.attach_tooltip(R.Entry95(self.top), 'B')
        a._show()
        first = a.win
        b._show()
        self.assertFalse(first.winfo_exists())                # the first was closed
        self.assertIs(R._tooltip_win, b.win)
        b._hide()

    def test_missing_widget(self):
        self.assertIsNone(R.attach_tooltip(None, 'x'))


if __name__ == '__main__':
    unittest.main()
