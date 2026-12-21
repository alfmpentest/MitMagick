"""Every popup opens on the monitor the user is working on (the one under the
pointer), with two monitors side by side: 1920x1080 at the left, 1366x768 at
the right (the test display is one 3286x1080 screen holding both)."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
LEFT = (0, 0, 1920, 1080)
RIGHT = (1920, 0, 1366, 768)


@unittest.skipIf(_root is None, 'no display')
class PlacementTest(unittest.TestCase):
    def setUp(self):
        self._rects = R._monitor_rects
        R.__dict__['_monitor_rects'] = lambda _w: [LEFT, RIGHT]
        self.pointer = (2500, 300)
        self._ptr = tk.Misc.winfo_pointerxy
        tk.Misc.winfo_pointerxy = lambda _w: self.pointer
        self.parent = tk.Toplevel(_root)          # the "main window", on LEFT
        self.parent.geometry('900x700+100+100')
        self.parent.update()
        R.install_active_monitor_placement()
        self.wins = [self.parent]

    def tearDown(self):
        R.install_active_monitor_placement(False)
        tk.Misc.winfo_pointerxy = self._ptr
        R.__dict__['_monitor_rects'] = self._rects
        for w in self.wins:
            try:
                w.destroy()
            except tk.TclError:
                pass
        settle()

    def _open(self, cls, *a, **kw):
        w = cls(*a, **kw)
        self.wins.append(w)
        w.update()
        return w

    def _on(self, w, mon):
        x, y, mw, mh = mon
        w.update()
        return (x <= w.winfo_rootx() and w.winfo_rootx() + w.winfo_width() <= x + mw
                and y <= w.winfo_rooty() and w.winfo_rooty() + w.winfo_height() <= y + mh)

    def test_parent_centred_dialog_moves_to_the_pointers_monitor(self):
        d = self._open(R.FuzzerScanDialog, self.parent, {}, lambda s: None)
        self.assertTrue(self._on(d, RIGHT))
        self.assertEqual((d.winfo_width(), d.winfo_height()), R.FuzzerScanDialog._SIZE)

    def test_stays_over_its_parent_when_that_is_the_active_monitor(self):
        self.pointer = (500, 500)
        d = self._open(R.FuzzerScanDialog, self.parent, {}, lambda s: None)
        self.assertTrue(self._on(d, LEFT))
        w, h = R.FuzzerScanDialog._SIZE
        self.assertEqual(d.winfo_rootx(), 100 + 450 - w // 2)

    def test_a_plain_toplevel_with_no_geometry_is_centred_there(self):
        t = tk.Toplevel(self.parent)
        tk.Label(t, text='hello ' * 20).pack()
        self.wins.append(t)
        t.update()
        self.assertTrue(self._on(t, RIGHT))

    def test_a_remembered_position_on_the_other_monitor_is_brought_over(self):
        R._popup_geom_store()['_AmpTest'] = '500x300+200+200'      # on LEFT
        t = tk.Toplevel(self.parent)
        R.remember_popup_geometry(t, '_AmpTest')
        self.wins.append(t)
        t.update()
        self.assertTrue(self._on(t, RIGHT))
        self.assertEqual((t.winfo_width(), t.winfo_height()), (500, 300))

    def test_too_big_for_the_small_monitor_is_shrunk_to_fit(self):
        t = tk.Toplevel(self.parent)
        t.geometry('1080x860+0+0')
        self.wins.append(t)
        t.update()
        self.assertTrue(self._on(t, RIGHT))
        self.assertLessEqual(t.winfo_height(), 768)

    def test_a_window_hidden_by_its_own_code_stays_hidden_until_shown(self):
        t = tk.Toplevel(self.parent)
        t.withdraw()
        self.wins.append(t)
        t.update()
        self.assertFalse(t.winfo_ismapped())
        t.deiconify()
        t.update()
        self.assertTrue(self._on(t, RIGHT))

    def test_borderless_windows_keep_their_own_position(self):
        t = tk.Toplevel(self.parent)
        t.withdraw()
        t.overrideredirect(True)
        tk.Label(t, text='tip').pack()
        t.geometry('+150+150')
        t.deiconify()
        self.wins.append(t)
        t.update()
        self.assertEqual((t.winfo_rootx(), t.winfo_rooty()), (150, 150))

    def test_message_boxes_open_there_too(self):
        seen = []
        self.parent.after(300, lambda: seen.append(
            [w for w in self.parent.winfo_children()
             if isinstance(w, R._MsgDialog)][0]))
        self.parent.after(400, lambda: (seen.append(self._on(seen[0], RIGHT)),
                                        seen[0]._choose('OK')))
        R._styled_message('ok', 'T', 'message', parent=self.parent)
        self.assertTrue(seen[1])


class FitTest(unittest.TestCase):
    def test_fit(self):
        self.assertEqual(R.fit_on_monitor(RIGHT, 400, 200, 100, 100),
                         (400, 200, 1920 + 483, 284))
        self.assertEqual(R.fit_on_monitor(RIGHT, 400, 200, 2000, 50),
                         (400, 200, 2000, 50))
        self.assertEqual(R.fit_on_monitor(RIGHT, 400, 200, 3000, 50),
                         (400, 200, 1920 + 1366 - 400, 50))
        self.assertEqual(R.fit_on_monitor(RIGHT, 2000, 900)[:2], (1366, 768))

    def test_parse(self):
        self.assertEqual(R._parse_geometry('480x300+-10+20'), (480, 300, -10, 20))
        self.assertEqual(R._parse_geometry('+5+6'), (None, None, 5, 6))
        self.assertEqual(R._parse_geometry('480x300'), (480, 300, None, None))


if __name__ == '__main__':
    unittest.main()
