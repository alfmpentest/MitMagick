"""Resizing a window re-centres its sash layouts (Options ▾ ▸ Reset view)
once the resize has stopped, so the centre connector never sits at a stale
spot. A move without a resize changes nothing."""
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _node():
    n = R.SiteNode('https://h.test/login [POST]', 'endpoint')
    n.req_method = 'POST'
    n.req_url = 'https://h.test/login'
    n.req_headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    n.req_body = 'u=a&p=b'
    n.resp_status = 200
    n.resp_reason = 'OK'
    n.resp_headers = {'Content-Type': 'text/html'}
    n.resp_body = '<html>ok</html>'
    return n


def _grip(w):
    stack = [w]
    while stack:
        x = stack.pop()
        if isinstance(x, tk.Frame):
            try:
                if str(x.cget('cursor')) == 'fleur':
                    return x
            except tk.TclError:
                pass
        stack.extend(x.winfo_children())
    return None


def _vsplit(txt):
    """The outermost horizontal PanedWindow above `txt` (the vertical bar)."""
    out = None
    w = txt
    while w is not None:
        w = w.master
        if isinstance(w, tk.PanedWindow) and str(w.cget('orient')) == 'horizontal':
            out = w
    return out


@unittest.skipIf(_root is None, 'no display for Tk')
class RepeaterResize(unittest.TestCase):
    def setUp(self):
        self.top = R.RequestEditorDialog(_root, _node())
        self.top.geometry('1000x700+20+20')
        self._pump(0.6)

    def tearDown(self):
        self.top.destroy()
        settle()

    def _pump(self, secs):
        end = time.time() + secs
        while time.time() < end:
            self.top.update()
            time.sleep(0.005)

    def _bar_x(self):
        return _vsplit(self.top.req_txt).sash_coord(0)[0]

    def _grip_cx(self):
        g, vs = _grip(self.top), _vsplit(self.top.req_txt)
        return g.winfo_rootx() + g.winfo_width() // 2 - vs.winfo_rootx()

    def test_resize_recentres_bar_and_grip(self):
        vs = _vsplit(self.top.req_txt)
        vs.sash_place(0, 250, 1)                     # user dragged it off-centre
        self._pump(0.1)
        self.top.geometry('1300x800')
        self._pump(0.15)
        # still resizing: not re-centred yet (the panes only stretch)
        self.assertGreater(abs(self._bar_x() - (vs.winfo_width() - 6) // 2), 50)
        self._pump(0.5)
        w = vs.winfo_width()
        self.assertAlmostEqual(self._bar_x(), (w - 6) // 2, delta=2)
        self.assertAlmostEqual(self._grip_cx(), (w - 6) // 2 + 3, delta=3)

    def test_move_without_resize_keeps_the_layout(self):
        vs = _vsplit(self.top.req_txt)
        vs.sash_place(0, 250, 1)
        self._pump(0.1)
        self.top.geometry('+60+60')
        self._pump(0.6)
        self.assertEqual(self._bar_x(), 250)


if __name__ == '__main__':
    unittest.main()
