"""Every block loading bar (Chicago95Progress — main toolbar, Fuzzer,
Deobfuscator, Disassembler) is trimmed to whole blocks: the first block's gap
to the left border equals the last block's gap to the right border (and the
top/bottom gaps), and no block is ever clipped. Same fit as the startup splash."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
P = R.Chicago95Progress


class FitMath(unittest.TestCase):
    def test_fit_holds_whole_blocks(self):
        step = P.BLOCK + P.GAP
        for want in (60, 100, 149, 150, 151, 200, 333):
            slots, w = P.fit(want)
            self.assertLessEqual(w, want)
            self.assertEqual(w, 2 * P.MARGIN + slots * step - P.GAP)
            self.assertGreater(want - w, -1)
            self.assertLess(want - w, step, want)     # never trims a whole slot


@unittest.skipIf(_root is None, 'no display for Tk')
class PixelMargins(unittest.TestCase):
    def setUp(self):
        try:
            from PIL import ImageGrab
            ImageGrab.grab((0, 0, 1, 1))
        except Exception as e:
            self.skipTest(f'screen grab unavailable: {e}')
        self.win = tk.Toplevel(_root)
        self.win.geometry('+40+40')
        self.bar = P(self.win, width=150, height=16)
        self.bar.pack(padx=10, pady=10)
        self._pump()

    def tearDown(self):
        self.bar.stop()
        self.win.destroy()
        settle()

    def _pump(self, secs=0.15):
        end = time.time() + secs
        while time.time() < end:
            self.win.update()
            time.sleep(0.005)

    def _frame(self, offset):
        """Draw the frame whose cluster head is at `offset`; return the lit
        pixel columns/rows inside the border."""
        from PIL import ImageGrab
        b = self.bar
        b.stop()
        b._offset = offset
        b._tick()
        b.stop()
        self._pump(0.05)
        cv = b.cv
        x, y = cv.winfo_rootx() + P.BD, cv.winfo_rooty() + P.BD
        w, h = cv.winfo_width() - 2 * P.BD, cv.winfo_height() - 2 * P.BD
        im = ImageGrab.grab((x, y, x + w, y + h)).convert('RGB')
        ok = R.C['ok'].lstrip('#')
        rgb = tuple(int(ok[i:i + 2], 16) for i in (0, 2, 4))
        cols = [i for i in range(w) if any(im.getpixel((i, j)) == rgb
                                           for j in range(h))]
        rows = [j for j in range(h) if any(im.getpixel((i, j)) == rgb
                                           for i in range(w))]
        return cols, rows, w, h

    def test_equal_margins_first_and_last_slot(self):
        cols, rows, w, h = self._frame(0)              # only slot 0 lit
        left = cols[0]
        cols2, _r, _w, _h = self._frame(self.bar.slots - 1 + P.CLUSTER - 1)
        right = w - 1 - cols2[-1]                      # only the last slot lit
        self.assertEqual(left, P.MARGIN)
        self.assertEqual(right, P.MARGIN)
        self.assertEqual(rows[0], P.MARGIN)
        self.assertEqual(h - 1 - rows[-1], P.MARGIN)

    def test_blocks_never_clipped(self):
        step = P.BLOCK + P.GAP
        for off in range(self.bar.slots + P.CLUSTER):
            cols, _rows, _w, _h = self._frame(off)
            runs, start = [], None
            for i, c in enumerate(cols):
                if start is None:
                    start = c
                if i + 1 == len(cols) or cols[i + 1] != c + 1:
                    runs.append((start, c))
                    start = None
            for a, b in runs:
                self.assertEqual(b - a + 1, P.BLOCK, (off, runs))
                self.assertEqual((a - P.MARGIN) % step, 0, (off, runs))


@unittest.skipIf(_root is None, 'no display for Tk')
class PopupSize(unittest.TestCase):
    """The ProgressPopup (Save scan / HAR / import) is ~20% smaller than the
    original 70x12 log box — the owner's ask. One measured assertion of the size
    that actually ships, so a future edit can't silently drift it back."""
    def test_log_box_is_20pct_smaller(self):
        pp = R.ProgressPopup(_root, title='Save scan data', expected_steps=5)
        try:
            w, h = int(pp.text.cget('width')), int(pp.text.cget('height'))
        finally:
            pp.close()
        settle()
        self.assertEqual((w, h), (56, 10))          # 56/70 = 0.80, 10/12 = 0.83
        self.assertLessEqual(w, round(70 * 0.8))
        self.assertLessEqual(h, round(12 * 0.85))


if __name__ == '__main__':
    unittest.main()
