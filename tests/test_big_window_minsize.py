"""The Fuzzer can't be made smaller than half the monitor's width by its full
height (less the window decorations), per monitor — so its control rows, search
bars and buttons never get squeezed out. The main window, by contrast, takes
only a small fixed floor so the user can resize it however they want."""
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle
from test_repeater_sash import _node

_root = _tk_root()
BIG = (0, 0, 1920, 1080)
SMALL = (1920, 0, 1280, 720)


def _pump(w, secs=0.4):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.01)


class MinSizeRule(unittest.TestCase):
    def test_half_width_full_height_less_decorations(self):
        ow, oh = R.WINDOW_OVERHEAD
        k = R.MINSIZE_SLACK
        self.assertEqual(R.half_width_full_height(BIG),
                         (960 - ow - k, 1080 - oh - k))
        self.assertEqual(R.half_width_full_height(SMALL),
                         (640 - ow - k, 720 - oh - k))

    def test_parse_workarea(self):
        out = '_NET_WORKAREA = 0, 28, 1920, 1052, 0, 28, 1920, 1052\n'
        self.assertEqual(R._parse_workarea(out), (0, 28, 1920, 1052))
        self.assertIsNone(R._parse_workarea('_NET_WORKAREA:  not found.\n'))
        self.assertIsNone(R._parse_workarea(''))

    def test_workarea_clipped_to_monitor(self):
        # One desktop-wide work area over two monitors, panel on top.
        with mock.patch.object(R, '_desktop_workarea',
                               lambda _w: (0, 28, 3200, 1052)):
            self.assertEqual(R.monitor_workarea(None, BIG), (0, 28, 1920, 1052))
            self.assertEqual(R.monitor_workarea(None, SMALL),
                             (1920, 28, 1280, 692))
        with mock.patch.object(R, '_desktop_workarea', lambda _w: None):
            self.assertEqual(R.monitor_workarea(None, BIG), BIG)

    def test_measured_minimum_fits_maximize_and_half_tile(self):
        # The owner's ask: the Fuzzer can be maximized and tiled to a screen
        # half. xfwm4 refuses both when the target is below the minimum
        # (clientNewTileSize / clientNewMaxSize), so the minimum must be at most
        # the tile size it computes: half the work area less this window's own
        # frame on all four sides — an uneven bottom border included.
        win = object()
        wa = (0, 28, 1920, 1052)
        frame = (3, 5, 30, 9)                 # left, right, top, bottom
        with mock.patch.object(R, '_desktop_workarea', lambda _w: wa), \
                mock.patch.object(R, 'window_frame_extents', lambda _w: frame):
            w, h = R.half_width_full_height(BIG, win)
        left, right, top, bottom = frame
        tile_w = wa[2] // 2 - left - right                 # TILE_LEFT width
        tile_w_r = wa[2] - wa[2] // 2 - left - right       # TILE_RIGHT width
        max_h = wa[3] - top - bottom                       # tile / maximize height
        self.assertLessEqual(w, min(tile_w, tile_w_r))
        self.assertLessEqual(h, max_h)
        # …and still essentially half width by full height.
        self.assertGreaterEqual(w, tile_w - 16)
        self.assertGreaterEqual(h, max_h - 16)

    def test_unmeasured_minimum_still_fits_the_work_area(self):
        # Not measurable yet (unmapped / no window manager): the estimate is
        # taken off the work area, not the whole monitor.
        with mock.patch.object(R, '_desktop_workarea',
                               lambda _w: (0, 28, 1920, 1052)), \
                mock.patch.object(R, 'window_frame_extents', lambda _w: None):
            w, h = R.half_width_full_height(BIG, object())
        self.assertLessEqual(h, 1052 - R.WINDOW_OVERHEAD[1])
        self.assertLessEqual(w, 960 - R.WINDOW_OVERHEAD[0])

    def test_parse_frame_geometry(self):
        out = ('xwininfo: Window id: 0x1e00007\n\n'
               '  Absolute upper-left X:  957\n  Absolute upper-left Y:  28\n'
               '  Relative upper-left X:  957\n  Relative upper-left Y:  28\n'
               '  Width: 966\n  Height: 1052\n')
        self.assertEqual(R._parse_frame_geometry(out), (957, 28, 966, 1052))
        self.assertIsNone(R._parse_frame_geometry(''))
        self.assertIsNone(R._parse_frame_geometry('X Error of failed request'))

    def test_main_window_is_freely_resizable(self):
        import inspect
        src = inspect.getsource(R.app.__init__)
        # Only a small fixed floor; no half-monitor minimum on the main window.
        self.assertIn('self.root.minsize(480, 360)', src)
        self.assertNotIn('track_monitor_minsize(self.root', src)


@unittest.skipIf(_root is None, 'no display for Tk')
class FuzzerMinSize(unittest.TestCase):
    def tearDown(self):
        settle()

    def test_minimum_follows_the_monitor(self):
        with mock.patch.object(R, '_monitor_rects', lambda _w: [BIG, SMALL]):
            d = R.FuzzerDialog(_root, _node())
            self.addCleanup(d.destroy)
            d.geometry('+100+50')
            _pump(d)
            self.assertEqual(d.minsize(), R.half_width_full_height(BIG))
            d.geometry('+2000+10')
            _pump(d)
            self.assertEqual(d.minsize(), R.half_width_full_height(SMALL))

    def test_nothing_hidden_at_the_minimum(self):
        with mock.patch.object(R, '_monitor_rects', lambda _w: [BIG, SMALL]):
            d = R.FuzzerDialog(_root, _node())
            self.addCleanup(d.destroy)
            w, h = R.half_width_full_height(BIG)
            d.geometry('%dx%d+0+0' % (w, h))
            _pump(d)
            bottom = d.winfo_rooty() + d.winfo_height()
            stack, hidden = [d], []
            while stack:
                x = stack.pop()
                stack.extend(x.winfo_children())
                if isinstance(x, (R.Btn, R.SearchBar)) and x.winfo_ismapped():
                    if (x.winfo_height() < x.winfo_reqheight()
                            or x.winfo_rooty() + x.winfo_height() > bottom):
                        hidden.append(str(x.cget('text')) if isinstance(x, R.Btn)
                                      else 'search bar')
            self.assertEqual(hidden, [])


if __name__ == '__main__':
    unittest.main()
