"""The 4-box request/response panel (Repeater / Proxy / History) is joined by a
CROSS of sashes, built by `_build_req_resp_fixed`:

- the vertical bar is ONE continuous full-height sash (the outer horizontal
  PanedWindow, 2 panes) splitting the Request column from the Response column;
- inside EACH column a HORIZONTAL sash (a vertical PanedWindow) splits headers
  from body; the two columns' horizontal sashes move in lockstep, reading as one
  horizontal bar;
- a centre grip where the bars cross drags BOTH axes at once;
- the two HEADER captions sit in a strip above the bar (never crossed); the body
  captions sit inside the lower panes (the one spot the bar crosses a label).

The Fuzzer no longer uses this 4-box panel: its result viewer is now a
Request / Response Notebook (the same Headers|Body split the Node Inspector
uses). Needs a display; skipped otherwise.
"""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _paned_chain(w):
    """Every PanedWindow ancestor of `w`, nearest first."""
    out = []
    while w is not None:
        w = w.master
        if isinstance(w, tk.PanedWindow):
            out.append(w)
    return out


def _grip(root_w):
    """The cross grip (a fleur-cursor Frame) somewhere under `root_w`."""
    stack = [root_w]
    while stack:
        w = stack.pop()
        if isinstance(w, tk.Frame):
            try:
                if str(w.cget('cursor')) == 'fleur':
                    return w
            except tk.TclError:
                pass
        stack.extend(w.winfo_children())
    return None


def _pump(win, secs=0.35):
    """Run the event loop long enough for the after(200ms) initial sash placement
    (and the connector positioning) to settle."""
    import time
    end = time.time() + secs
    while time.time() < end:
        win.update()
        time.sleep(0.005)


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


@unittest.skipIf(_root is None, 'no display for Tk')
class CrossLayout:
    """Mixin: subclasses set self.top and self.boxes = (req, body, resp, rbody)."""

    def _vbar(self):
        """The single, continuous vertical bar: the outer horizontal PanedWindow,
        shared by all four boxes, with exactly ONE sash."""
        outers = {_paned_chain(b)[-1] for b in self.boxes}
        self.assertEqual(len(outers), 1, 'boxes must share one outer split')
        o = outers.pop()
        self.assertEqual(str(o.cget('orient')), 'horizontal')   # a vertical sash
        self.assertEqual(len(o.panes()), 2)
        o.sash_coord(0)                      # sash 0 exists…
        with self.assertRaises(tk.TclError):
            o.sash_coord(1)                  # …and there is only one (continuous)
        return o

    def _cols(self):
        """The two columns (vertical PanedWindows = horizontal sashes): req+body
        share the left one, resp+rbody the right one."""
        req, body, resp, rbody = self.boxes
        self.assertIs(_paned_chain(req)[0], _paned_chain(body)[0])
        self.assertIs(_paned_chain(resp)[0], _paned_chain(rbody)[0])
        left, right = _paned_chain(req)[0], _paned_chain(resp)[0]
        self.assertIsNot(left, right)
        for col in (left, right):
            self.assertEqual(str(col.cget('orient')), 'vertical')  # horizontal sash
            self.assertEqual(len(col.panes()), 2)
        return left, right

    def test_structure_is_a_cross_of_three_paned_windows(self):
        self._vbar()
        self._cols()

    def test_request_left_response_right_headers_above_bodies(self):
        req, body, resp, rbody = self.boxes
        self.top.update()
        self.assertLess(req.winfo_rootx(), resp.winfo_rootx())
        self.assertLess(body.winfo_rootx(), rbody.winfo_rootx())
        self.assertLess(req.winfo_rooty(), body.winfo_rooty())
        self.assertLess(resp.winfo_rooty(), rbody.winfo_rooty())

    def test_vertical_bar_is_one_continuous_full_height_sash(self):
        """Not two segments joined by a filler: one sash spanning both the header
        and the body rows."""
        bar = self._vbar()
        req, body, _resp, _rbody = self.boxes
        self.top.update()
        top = bar.winfo_rooty()
        bottom = top + bar.winfo_height()
        # The single bar runs past the headers (req top) and down past the bodies.
        self.assertLessEqual(top, req.winfo_rooty())
        self.assertGreaterEqual(bottom, body.winfo_rooty() + body.winfo_height())

    def test_header_labels_sit_above_the_bar(self):
        """The two HEADER captions are in a strip above the bar, so it never
        crosses them (the body captions, inside the panes, may be crossed)."""
        bar = self._vbar()
        self.top.update()
        strip_labels = [c for c in _descendants(bar.master)
                        if isinstance(c, tk.Label) and not _under(c, bar)]
        self.assertTrue(strip_labels)
        self.assertLessEqual(max(l.winfo_rooty() + l.winfo_height()
                                 for l in strip_labels), bar.winfo_rooty() + 2)

    def test_horizontal_sash_resizes_both_columns_together(self):
        left, right = self._cols()
        self.top.update()
        h = left.winfo_height()
        self.assertGreater(h, 150, 'dialog too small to drag meaningfully')
        req, body, resp, rbody = self.boxes
        left.sash_place(0, 1, int(h * 0.3))
        left.event_generate('<B1-Motion>', x=20, y=int(h * 0.3))
        self.top.update()
        narrow = req.winfo_height()
        # Lockstep: both columns' headers share height, both bodies too.
        self.assertAlmostEqual(req.winfo_height(), resp.winfo_height(), delta=8)
        self.assertAlmostEqual(body.winfo_height(), rbody.winfo_height(), delta=8)
        left.sash_place(0, 1, int(h * 0.7))
        left.event_generate('<B1-Motion>', x=20, y=int(h * 0.7))
        self.top.update()
        self.assertGreater(req.winfo_height(), narrow)

    def test_centre_grip_moves_both_axes(self):
        grip = _grip(self.top)
        self.assertIsNotNone(grip, 'no cross grip')
        bar = self._vbar()
        left, _right = self._cols()
        self.top.update()
        x0 = bar.sash_coord(0)[0]
        y0 = left.sash_coord(0)[1]
        gx, gy = grip.winfo_rootx(), grip.winfo_rooty()
        grip.event_generate('<B1-Motion>', rootx=gx - 120, rooty=gy - 90,
                            x=6, y=6)
        self.top.update()
        self.assertLess(bar.sash_coord(0)[0], x0 - 20)       # column narrowed
        self.assertLess(left.sash_coord(0)[1], y0 - 20)      # headers shrank

    def test_minsize_stops_collapse(self):
        bar = self._vbar()
        left, _ = self._cols()
        self.top.update()
        bar.sash_place(0, 0, 1); self.top.update()
        self.assertGreater(bar.sash_coord(0)[0], 40)
        left.sash_place(0, 1, 0); self.top.update()
        self.assertGreater(left.sash_coord(0)[1], 40)


def _descendants(w):
    out = []
    stack = list(w.winfo_children())
    while stack:
        c = stack.pop()
        out.append(c)
        stack.extend(c.winfo_children())
    return out


def _under(w, ancestor):
    while w is not None:
        if w is ancestor:
            return True
        w = w.master
    return False


class HelperCross(CrossLayout, unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('1000x600')
        cont, req, body, resp, rbody = R._build_req_resp_fixed(
            self.top, media=True)
        cont.pack(fill='both', expand=True)
        self.boxes = (req, body, resp, rbody)
        _pump(self.top)

    def tearDown(self):
        self.top.destroy()
        settle()


class RepeaterCross(CrossLayout, unittest.TestCase):
    def setUp(self):
        self.top = R.RequestEditorDialog(_root, _node())
        self.top.geometry('1100x800')
        _pump(self.top)
        d = self.top
        self.boxes = (d.req_txt, d.body_txt, d.resp_txt, d.resp_body_txt)

    def tearDown(self):
        self.top.destroy()
        settle()


@unittest.skipIf(_root is None, 'no display for Tk')
class RepeaterUsesFixedLayout(unittest.TestCase):
    """The Repeater builds its four boxes with the shared `_build_req_resp_fixed`
    helper (same as the Proxy / History)."""

    def test_repeater_calls_fixed_helper(self):
        with mock.patch.object(R, '_build_req_resp_fixed',
                               wraps=R._build_req_resp_fixed) as fixed:
            dlg = R.RequestEditorDialog(_root, _node())
        try:
            self.assertTrue(fixed.called, 'Repeater no longer uses the helper')
        finally:
            dlg.destroy()
            settle()


@unittest.skipIf(_root is None, 'no display for Tk')
class FuzzerResultViewerTabs(unittest.TestCase):
    """The Fuzzer's result viewer is now a Request / Response Notebook (the same
    Headers|Body split the Node Inspector uses), not the 4-box cross panel."""

    def test_template_headers_and_body_are_side_by_side(self):
        import time
        dlg = R.FuzzerDialog(_root, _node())
        dlg.geometry('1080x860+0+0')
        try:
            end = time.time() + 0.5
            while time.time() < end:
                dlg.update()
                time.sleep(0.01)
            # Headers box is LEFT of the Body box, on the same row (side by side).
            self.assertLess(dlg.req_txt.winfo_rootx(), dlg.body_txt.winfo_rootx())
            self.assertLess(abs(dlg.req_txt.winfo_rooty()
                                - dlg.body_txt.winfo_rooty()), 6)
            # Template split is a horizontal PanedWindow (a vertical sash).
            self.assertEqual(
                str(_paned_chain(dlg.req_txt)[0].cget('orient')), 'horizontal')
            # Labels renamed.
            labels = []
            stack = [dlg._tpl_cont]
            while stack:
                w = stack.pop()
                if isinstance(w, tk.Label):
                    labels.append(str(w.cget('text')))
                stack.extend(w.winfo_children())
            self.assertIn('Headers input', labels)
            self.assertIn('Body input', labels)
            # The template is compact; the results table takes the freed space.
            self.assertLess(dlg._tpl_cont.winfo_height(), 220)
            self.assertGreater(dlg.results_tv.winfo_height(), 300)
        finally:
            dlg.destroy()
            settle()

    def test_result_viewer_is_tabbed_like_the_inspector(self):
        dlg = R.FuzzerDialog(_root, _node())
        try:
            dlg.update()
            # req/resp boxes split across TWO notebooks' tabs, each Headers over
            # Body (a vertical PanedWindow = horizontal sash).
            for box in (dlg.res_req_txt, dlg.res_req_body_txt,
                        dlg.resp_txt, dlg.resp_body_txt):
                vp = _paned_chain(box)[0]
                self.assertEqual(str(vp.cget('orient')), 'vertical')
            # Headers sit above their Body in each tab.
            self.assertLess(dlg.res_req_txt.winfo_rooty(),
                            dlg.res_req_body_txt.winfo_rooty())
            # The sent request + its response live under a ttk.Notebook with the
            # Request and Response tabs.
            nb = _enclosing_notebook(dlg.res_req_txt)
            self.assertIsNotNone(nb)
            tabs = [nb.tab(t, 'text') for t in nb.tabs()]
            self.assertEqual(tabs, ['Request', 'Response'])
            # It still shows a result's request + response.
            self.assertIn('POST /login', dlg.req_txt.get('1.0', 'end'))
            dlg.resp_txt.set_content('HTTP/1.1 200 OK')
            dlg.resp_body_txt.set_content('<html>ok</html>')
            self.assertIn('200 OK', dlg.resp_txt.get('1.0', 'end'))
            self.assertIn('ok', dlg.resp_body_txt.get('1.0', 'end'))
        finally:
            dlg.destroy()
            settle()


def _enclosing_notebook(w):
    from tkinter import ttk
    while w is not None:
        w = w.master
        if isinstance(w, ttk.Notebook):
            return w
    return None


# Keep the mixin itself out of discovery.
del CrossLayout


if __name__ == '__main__':
    unittest.main()
