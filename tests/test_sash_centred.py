"""Resize bars start EXACTLY in the middle — also when the window is hidden while
it is built (the main window sits withdrawn behind the startup splash, a notebook
tab may be hidden) — and Reset view puts them back there. Positions are not
persisted, so every first render is centred. Needs a display."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _pump(w, secs=0.5):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.005)


def _paneds(cont):
    vs = next(w for w in cont.winfo_children() if isinstance(w, tk.PanedWindow))
    cols = [w for w in vs.winfo_children() if isinstance(w, tk.PanedWindow)]
    return vs, cols


@unittest.skipIf(_root is None, 'no display for Tk')
class SashCentred(unittest.TestCase):
    def tearDown(self):
        settle()

    def _hidden_then_shown(self, build):
        win = tk.Toplevel(_root)
        win.withdraw()                       # like the main window behind the splash
        win.geometry('800x600')
        cont = build(win)
        cont.pack(fill='both', expand=True)
        _pump(win, 0.5)                      # longer than the old after(200)
        win.deiconify()
        _pump(win, 0.6)
        self.addCleanup(win.destroy)
        return win, cont

    def _assert_mid(self, got, size, tol=4):
        self.assertLessEqual(abs(got + 3 - size / 2), tol, (got, size))

    def test_req_resp_cross_and_grip_centred_after_hidden_build(self):
        win, cont = self._hidden_then_shown(
            lambda w: R._build_req_resp_fixed(w, req_editable=False)[0])
        vs, cols = _paneds(cont)
        self._assert_mid(vs.sash_coord(0)[0], vs.winfo_width())
        for col in cols:
            self._assert_mid(col.sash_coord(0)[1], col.winfo_height())
        grip = next(w for w in cont.winfo_children()
                    if isinstance(w, tk.Frame) and w.cget('cursor') == 'fleur')
        gx = grip.winfo_rootx() + grip.winfo_width() / 2
        gy = grip.winfo_rooty() + grip.winfo_height() / 2
        self.assertLessEqual(abs(gx - (vs.winfo_rootx() + vs.sash_coord(0)[0] + 3)), 3)
        self.assertLessEqual(
            abs(gy - (cols[0].winfo_rooty() + cols[0].sash_coord(0)[1] + 3)), 3)

        # drag off-centre, then Reset view → back to the middle
        vs.sash_place(0, int(vs.winfo_width() * 0.25), 1)
        for col in cols:
            col.sash_place(0, 1, int(col.winfo_height() * 0.25))
        _pump(win, 0.2)
        cont._reset_view()
        _pump(win, 0.3)
        self._assert_mid(vs.sash_coord(0)[0], vs.winfo_width())
        for col in cols:
            self._assert_mid(col.sash_coord(0)[1], col.winfo_height())

    def test_hdr_body_split_centred_after_hidden_build(self):
        for orient in ('horizontal', 'vertical'):
            win, cont = self._hidden_then_shown(
                lambda w: R._build_hdr_body_split(w, orient=orient)[0])
            sp = next(w for w in cont.winfo_children()
                      if isinstance(w, tk.PanedWindow))
            if orient == 'horizontal':
                self._assert_mid(sp.sash_coord(0)[0], sp.winfo_width())
            else:
                self._assert_mid(sp.sash_coord(0)[1], sp.winfo_height())


    def test_label_row_limits_the_bar_symmetrically(self):
        """Repeater-style corner widget (Options ▾) on the Response label row: the
        bar stops where the label touches it — never squashing the button — and
        stops at the same distance from the left edge."""
        made = {}

        def corner(row):
            made['btn'] = tk.Button(row, text='Options ▾', width=10)
            return made['btn']

        win, cont = self._hidden_then_shown(
            lambda w: R._build_req_resp_fixed(w, req_label='Request Headers',
                                              resp_label='Response Headers',
                                              req_editable=False,
                                              resp_corner=corner)[0])
        vs, cols = _paneds(cont)
        btn = made['btn']
        rlab = btn.master
        w = vs.winfo_width()
        grip = next(c for c in cont.winfo_children()
                    if isinstance(c, tk.Frame) and c.cget('cursor') == 'fleur')
        drag = grip.bind('<B1-Motion>')
        self.assertTrue(drag)

        def far(side, how):
            if how == 'sash':
                vs.sash_place(0, (w - 1) if side == 'right' else 1, 1)
            else:   # the cross grip, dragged past the window edge
                x = vs.winfo_rootx() + (w + 50 if side == 'right' else -50)
                grip.event_generate('<B1-Motion>', x=0, y=0, rootx=x,
                                    rooty=cols[0].winfo_rooty() + 50, warp=False)
            _pump(win, 0.2)
            return vs.sash_coord(0)[0]

        for how in ('sash', 'grip'):
            right_x = far('right', how)
            self.assertGreaterEqual(btn.winfo_width(), btn.winfo_reqwidth(), how)
            self.assertGreaterEqual(rlab.winfo_width(), rlab.winfo_reqwidth(), how)
            left_x = far('left', how)
            right_gap = w - (right_x + 6)
            self.assertLessEqual(abs(left_x - right_gap), 2,
                                 (how, left_x, right_gap))
            self.assertGreaterEqual(left_x, rlab.winfo_reqwidth() - 1, how)


    def test_response_label_follows_bar_after_resize(self):
        """The Response label strip is synced AFTER the PanedWindow re-lays out:
        reading the sash during <Configure> got the old position."""
        win, cont = self._hidden_then_shown(
            lambda w: R._build_req_resp_fixed(
                w, req_label='Request Headers', resp_label='Response Headers',
                req_editable=False)[0])
        vs, _cols = _paneds(cont)
        rl = next(l for l in _all(cont) if isinstance(l, tk.Label)
                  and l.cget('text') == 'Response Headers')
        for geo in ('1100x700', '700x500', '1300x650'):
            win.geometry(geo)
            _pump(win, 0.5)
            self.assertEqual(rl.winfo_rootx() - vs.winfo_rootx(),
                             vs.sash_coord(0)[0] + 6, geo)


def _all(w):
    out = []
    for c in w.winfo_children():
        out.append(c)
        out += _all(c)
    return out


if __name__ == '__main__':
    unittest.main()
