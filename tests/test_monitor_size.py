"""Popup sizes come from the monitor the popup is on, not the whole desktop (on X11
winfo_screenwidth adds every monitor together). Run with two made-up monitors: a
1920×1080 one and, to its right, a 1280×720 one.
"""
import time
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
BIG = (0, 0, 1920, 1080)
SMALL = (1920, 0, 1280, 720)


def two_monitors():
    return mock.patch.object(R, '_monitor_rects', lambda _w: [BIG, SMALL])


class ParseXrandr(unittest.TestCase):
    def test_two_monitors(self):
        out = ('Monitors: 2\n'
               ' 0: +*eDP-1 1920/344x1080/194+0+0  eDP-1\n'
               ' 1: +HDMI-1 1280/600x720/340+1920+0  HDMI-1\n')
        self.assertEqual(R._parse_xrandr_monitors(out), [BIG, SMALL])

    def test_negative_offset(self):
        out = ' 0: +Virtual1 1024/0x768/0+-1024+-10  Virtual1\n'
        self.assertEqual(R._parse_xrandr_monitors(out), [(-1024, -10, 1024, 768)])

    def test_nothing_usable(self):
        self.assertEqual(R._parse_xrandr_monitors(''), [])
        self.assertEqual(R._parse_xrandr_monitors("Can't open display"), [])


@unittest.skipIf(_root is None, 'no display')
class MonitorAt(unittest.TestCase):
    def test_area_belongs_to_the_monitor_holding_its_centre(self):
        with two_monitors():
            self.assertEqual(R.monitor_at(_root, 100, 100), BIG)
            self.assertEqual(R.monitor_at(_root, 2000, 100), SMALL)
            # Straddling the border, mostly on the left monitor.
            self.assertEqual(R.monitor_at(_root, 1600, 0, 400, 300), BIG)
            self.assertEqual(R.monitor_at(_root, 1780, 0, 400, 300), SMALL)

    def test_centre_in_a_gap_picks_the_nearest(self):
        with two_monitors():      # below the small monitor, which ends at y=720
            self.assertEqual(R.monitor_at(_root, 2500, 900), SMALL)

    def test_a_whole_desktop_entry_never_wins(self):
        with mock.patch.object(R, '_monitor_rects',
                               lambda _w: [(0, 0, 3200, 1080), BIG, SMALL]):
            self.assertEqual(R.monitor_at(_root, 100, 100), BIG)

    def test_no_monitor_info_means_the_whole_screen(self):
        with mock.patch.object(R, '_query_monitors', lambda _w: []), \
                mock.patch.dict(R._monitor_cache, {'at': None, 'rects': []}):
            self.assertEqual(
                R.monitor_at(_root, 0, 0),
                (0, 0, _root.winfo_screenwidth(), _root.winfo_screenheight()))


@unittest.skipIf(_root is None, 'no display')
class TrackMinsize(unittest.TestCase):
    def _settle(self, win):
        """Let the move's <Configure> arrive and its debounce run."""
        deadline = time.monotonic() + 0.4
        while time.monotonic() < deadline:
            win.update()
            time.sleep(0.01)

    def _track(self):
        win = tk.Toplevel(_root)
        self.addCleanup(win.destroy)
        R.track_monitor_minsize(win, lambda m: (m[2] // 2, m[3] // 2))
        return win

    def test_minimum_follows_the_monitor(self):
        with two_monitors():
            win = self._track()
            win.geometry('1000x600+100+100')
            self._settle(win)
            self.assertEqual(win.minsize(), (960, 540))
            win.geometry('+2000+50')
            self._settle(win)
            self.assertEqual(win.minsize(), (640, 360))
            win.geometry('+100+100')
            self._settle(win)
            self.assertEqual(win.minsize(), (960, 540))

    def test_moving_to_a_bigger_monitor_grows_a_too_small_window(self):
        with two_monitors():
            win = self._track()
            win.geometry('700x400+2000+50')
            self._settle(win)
            self.assertEqual(win.minsize(), (640, 360))
            win.geometry('+100+100')
            self._settle(win)
            win.update()
            self.assertEqual(win.minsize(), (960, 540))
            self.assertEqual((win.winfo_width(), win.winfo_height()), (960, 540))

    def test_closing_during_the_debounce_leaves_no_timer(self):
        with two_monitors():
            win = tk.Toplevel(_root)
            R.track_monitor_minsize(win, lambda m: (10, 10))
            win.geometry('300x200+50+50')
            win.update()
            win.event_generate('<Configure>')
            self.assertTrue(self._debounce_timers())
            win.destroy()
            self.assertEqual(self._debounce_timers(), [])

    @staticmethod
    def _debounce_timers():
        call = _root.tk.call
        scripts = [call('after', 'info', i)
                   for i in _root.tk.splitlist(call('after', 'info'))]
        return [s for s in scripts if 'apply' in str(s)]


@unittest.skipIf(_root is None, 'no display')
class HistoryPopup(unittest.TestCase):
    def test_minimum_is_a_quarter_of_its_monitor_not_of_the_desktop(self):
        panel = types.SimpleNamespace(history=[], _history_win=None)
        with two_monitors():
            win = R.ProxyHistoryDialog(_root, panel)
            self.addCleanup(settle)
            self.addCleanup(win.destroy)
            ow, oh = R.ProxyHistoryDialog._QUARTER_OVERHEAD
            self.assertEqual(win.minsize(), (960 - ow, 540 - oh))
            self.assertEqual(win._min_size(SMALL), (640 - ow, 360 - oh))


@unittest.skipIf(_root is None, 'no display')
class ScrollPickPlacement(unittest.TestCase):
    def _open(self, at):
        anchor = tk.Frame(_root)
        self.addCleanup(anchor.destroy)
        with two_monitors():
            top = R.scroll_pick(anchor, ['row %d' % i for i in range(100)],
                                lambda _v: None, height=100, at=at)
        self.addCleanup(top.destroy)
        top.update()
        return top

    def test_menu_is_clipped_to_the_monitor_it_opens_on(self):
        top = self._open((1900, 700))
        self.assertLessEqual(top.winfo_rootx() + top.winfo_width(), 1920)
        top.destroy()
        top = self._open((1930, 10))           # the 720-high monitor
        self.assertGreaterEqual(top.winfo_rootx(), 1920)
        self.assertLessEqual(top.winfo_rooty() + top.winfo_height(), 720)


if __name__ == '__main__':
    unittest.main()
