"""Clickjacker — the clickjacking (UI-redress) PoC builder.

Covers:
  1. "Send to Clickjacker" appears in the Send section of every Options ▾ that
     has one (Site Structure graph, Node Inspector, Proxy History), and is NOT
     offered for a WebSocket history row (no HTML page to frame).
  2. The popup opens at the SAME dimensions as the Proxy History popup
     (owner's ask): default geometry 1080x600, clamped identically.
  3. The generated PoC HTML matches the template — target URL in the iframe,
     the selection's top/left on the decoy, the page size on the iframe, and
     live opacity / decoy edits.
  4. Coordinate translation is resize-independent: the selection is kept in page
     CSS pixels, so the drag↔page mapping round-trips at any display scale and
     the generated output does NOT change when the popup (display scale) changes.
"""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _labels(items):
    return [t for t, _c in items]


def _node(url='https://lab.example/my-account', body=''):
    # Default body is empty so opening the dialog skips the headless-browser
    # render (these tests drive coordinates/output directly). A body would spawn
    # a real browser on update() — slow and side-effecting in CI.
    n = R.SiteNode(url=url)
    n.req_url = url
    n.resp_body = body
    n.raw_html = body
    return n


@unittest.skipIf(_root is None, 'no display for Tk')
class SendRowPresence(unittest.TestCase):
    def test_graph_and_inspector_menus_offer_clickjacker(self):
        gp = R.GraphPanel(_root)
        ip = R.InfoPanel(_root, None)
        try:
            self.assertIn('Send to Clickjacker', _labels(gp._options_items()))
            self.assertIn('Send to Clickjacker', _labels(ip._opt_items()))
        finally:
            gp.destroy()
            ip.destroy()
            settle()

    def test_history_offers_clickjacker_for_http_but_not_ws(self):
        panel = types.SimpleNamespace(
            history=[{'id': 1, 'source': 'proxy', 'method': 'GET',
                      'url': 'https://a.test/one', 'status': 200, 'reason': 'OK',
                      'req_headers': {}, 'resp_headers': {}, 'req_body': '',
                      'resp_body': '', 'req_head': 'GET /one HTTP/1.1',
                      'resp_head': 'HTTP/1.1 200 OK',
                      'tags': [], 'note': '', 'flag': ''},
                     {'id': 2, 'source': 'proxy', 'method': 'WS→',
                      'url': 'wss://a.test/chat', 'status': 101, 'reason': '',
                      'req_headers': {}, 'resp_headers': {}, 'req_body': '{"m":1}',
                      'resp_body': '', 'req_head': 'GET /chat HTTP/1.1',
                      'resp_head': 'HTTP/1.1 101 Switching Protocols',
                      'tags': [], 'note': '', 'flag': ''}],
            _history_win=None, controller=None,
            _import_har=lambda: None, _export_har=lambda: None,
            on_repeat_node=None)
        win = R.ProxyHistoryDialog(_root, panel)
        win.update()
        try:
            win.tree.selection_set(['1'])       # the HTTP row
            win.tree.focus('1')
            win.update()
            self.assertIn('Send to Clickjacker', _labels(win._history_options()))
            win.tree.selection_set(['2'])       # the WebSocket row
            win.tree.focus('2')
            win.update()
            self.assertNotIn('Send to Clickjacker',
                             _labels(win._history_options()))
        finally:
            win.destroy()
            settle()


@unittest.skipIf(_root is None, 'no display for Tk')
class DialogGeometryAndOutput(unittest.TestCase):
    def setUp(self):
        self.dlg = R.ClickjackerDialog(_root, _node())
        self.dlg.update()

    def tearDown(self):
        self.dlg.destroy()
        settle()

    def test_same_dimensions_as_history_popup(self):
        panel = types.SimpleNamespace(
            history=[], _history_win=None, controller=None,
            _import_har=lambda: None, _export_har=lambda: None,
            on_repeat_node=None)
        hist = R.ProxyHistoryDialog(_root, panel)
        hist.update()
        try:
            # Same monitor → the quarter-screen minsize clamps both identically,
            # so the realized size of the Clickjacker popup equals the History
            # popup's, and the height is the requested 600.
            self.assertEqual(self.dlg.geometry().split('+')[0],
                             hist.geometry().split('+')[0])
            self.assertEqual(self.dlg.winfo_height(), hist.winfo_height())
        finally:
            hist.destroy()
            settle()

    def test_output_matches_template(self):
        self.dlg._css = (1280, 2000)            # page size in CSS px
        self.dlg._sel = (40, 70, 120, 30)       # a picked control, CSS px
        self.dlg._decoy.set('Click me')
        self.dlg._opacity.set(0.0)
        out = self.dlg._result_html()
        self.assertIn('width:1280px', out)
        self.assertIn('height:2000px', out)
        self.assertIn('opacity:0', out)
        self.assertIn('top:70px', out)
        self.assertIn('left:40px', out)
        self.assertIn('<div>Click me</div>', out)
        self.assertIn('<iframe src="https://lab.example/my-account"></iframe>', out)

    def test_multistep_decoys(self):
        # One step → the simple single-decoy template (no classes).
        self.dlg._css = (500, 700)
        self.dlg._steps[0]['rect'] = (80, 610, 100, 30)
        self.dlg._decoy.set('Test me first')
        self.assertNotIn('class=', self.dlg._result_html())
        self.assertIn('<div>Test me first</div>', self.dlg._result_html())
        # Add a second decoy → per-class multistep template.
        self.dlg._add_step()
        self.assertEqual(self.dlg._cur, 1)
        self.assertEqual(len(self.dlg._steps), 2)
        self.dlg._steps[1]['rect'] = (80, 450, 100, 30)
        self.dlg._decoy.set('Test me next')          # edits the current (2nd) step
        out = self.dlg._result_html()
        self.assertIn('.firstClick, .secondClick {', out)
        self.assertIn('.firstClick {\n        top:610px;\n        left:80px;', out)
        self.assertIn('.secondClick {\n        top:450px;\n        left:80px;', out)
        self.assertIn('<div class="firstClick">Test me first</div>', out)
        self.assertIn('<div class="secondClick">Test me next</div>', out)

    def test_step_nav_switches_current_and_decoy_text(self):
        self.dlg._steps[0]['text'] = 'one'
        self.dlg._decoy.set('one')
        self.dlg._add_step()
        self.dlg._decoy.set('two')                   # 2nd step text
        self.dlg._step_nav(-1)                        # back to step 1
        self.assertEqual(self.dlg._cur, 0)
        self.assertEqual(self.dlg._decoy.get(), 'one')

    def test_reset_selection_clears_to_one_step(self):
        self.dlg._add_step()
        self.dlg._add_step()
        self.assertEqual(len(self.dlg._steps), 3)
        self.dlg._reset_selection()
        self.assertEqual(len(self.dlg._steps), 1)
        self.assertEqual(self.dlg._cur, 0)
        self.assertIsNone(self.dlg._steps[0]['rect'])

    def test_title_label_is_rendered_page(self):
        self.assertEqual(self.dlg._title_lbl.cget('text'), 'Rendered page')

    def test_rendered_canvas_opens_options_on_rightclick(self):
        # bind_rightclick_menu installs a <Button-3> handler on the canvas.
        self.assertTrue(self.dlg._cv.bind('<Button-3>'))

    def test_rendered_canvas_has_scroll_wheel_bindings(self):
        cv = self.dlg._cv
        # Vertical wheel (X11 + Windows/macOS) and Shift+wheel for horizontal.
        for seq in ('<MouseWheel>', '<Button-4>', '<Button-5>',
                    '<Shift-MouseWheel>', '<Shift-Button-4>', '<Shift-Button-5>'):
            self.assertTrue(cv.bind(seq), seq)

    def test_fixed_half_split_no_sash(self):
        # No PanedWindow anywhere (the resize bar is gone)...
        def walk(w):
            yield w
            for c in w.winfo_children():
                yield from walk(c)
        self.assertFalse(any(isinstance(w, tk.PanedWindow)
                             for w in walk(self.dlg)))
        # ...and the two panes share one uniform group with equal weight, so each
        # is always half the popup.
        mid = self.dlg._lwell.master
        c0 = mid.grid_columnconfigure(0)
        c1 = mid.grid_columnconfigure(1)
        self.assertEqual(str(c0['weight']), str(c1['weight']))
        self.assertTrue(str(c0['uniform']))
        self.assertEqual(str(c0['uniform']), str(c1['uniform']))

    def test_view_section_has_pretty_and_zoom(self):
        labels = [t.lstrip('☑☐ ') for t, _c in self.dlg._options_items()]
        self.assertIn('Pretty-print output', labels)
        self.assertIn('Zoom in', labels)
        self.assertIn('Zoom out', labels)

    def test_pretty_vs_minified_output(self):
        self.dlg._css = (800, 600)
        self.dlg._sel = (10, 20, 40, 15)
        self.dlg._pretty.set(True)
        pretty = self.dlg._result_html()
        self.assertIn('\n    iframe {', pretty)       # indented, multi-line
        self.dlg._pretty.set(False)
        mini = self.dlg._result_html()
        self.assertNotIn('\n', mini)                  # one line, no newlines
        self.assertIn('iframe{position:relative;width:800px', mini)
        self.assertIn('top:20px;left:10px', mini)

    def test_sandbox_tokens_in_options_and_emitted(self):
        labels = [t.lstrip('☑☐ ') for t, _c in self.dlg._options_items()]
        for tok in ('allow-forms', 'allow-scripts', 'allow-same-origin',
                    'allow-popups', 'allow-modals', 'allow-top-navigation'):
            self.assertIn(tok, labels)
        # None selected → no sandbox attribute (matches the base template).
        self.assertNotIn('sandbox=', self.dlg._result_html())
        # allow-forms → the Web Security Academy frame-buster-bypass form.
        self.dlg._sandbox['allow-forms'].set(True)
        self.assertIn('sandbox="allow-forms"', self.dlg._result_html())
        # Several tokens are emitted space-separated in canonical order.
        self.dlg._sandbox['allow-scripts'].set(True)
        self.assertIn('sandbox="allow-forms allow-scripts"',
                      self.dlg._result_html())

    def test_editable_src_drives_iframe(self):
        self.dlg._src.set('https://victim.example/account?x=1')
        out = self.dlg._result_html()
        self.assertIn('<iframe src="https://victim.example/account?x=1">', out)

    def test_escape_deselects_focused_field_then_closes(self):
        # Find a text field; a headless Xvfb has no WM focus, so drive the
        # focused-widget check directly.
        def walk(w):
            yield w
            for c in w.winfo_children():
                yield from walk(c)
        entry = next(w for w in walk(self.dlg) if isinstance(w, tk.Entry))
        self.dlg.focus_get = lambda: entry            # pretend the field has focus
        self.assertEqual(self.dlg._on_escape(), 'break')   # deselects, not close
        self.assertTrue(self.dlg.winfo_exists())
        self.dlg.focus_get = lambda: None             # nothing focused
        self.dlg._on_escape()                          # now Esc closes
        self.assertFalse(self.dlg.winfo_exists())
        self.dlg = R.ClickjackerDialog(_root, _node())  # fresh one for tearDown

    def test_zoom_keeps_selection_in_page_pixels(self):
        self.dlg._img_px = (2560, 4000)
        self.dlg._dpr = 2.0
        self.dlg._css = (1280, 2000)
        self.dlg._sel = (40, 70, 120, 30)
        before = self.dlg._result_html()
        self.dlg._zoom_by(1.25)                       # zoom in
        self.dlg._zoom_by(1.25)
        self.assertEqual(self.dlg._sel, (40, 70, 120, 30))
        self.assertEqual(self.dlg._result_html(), before)


@unittest.skipIf(_root is None, 'no display for Tk')
class ResizeIndependentCoordinates(unittest.TestCase):
    """The crux: a resize changes the on-screen display scale but must NOT change
    the page-pixel selection or the generated PoC."""

    def setUp(self):
        self.dlg = R.ClickjackerDialog(_root, _node())
        self.dlg._img_px = (2560, 4000)         # native screenshot px
        self.dlg._dpr = 2.0                     # → CSS page is 1280 x 2000
        self.dlg._css = (1280, 2000)

    def tearDown(self):
        self.dlg.destroy()
        settle()

    def _place(self, disp, ox, oy):
        """Simulate _fit at a given display scale + centring offset."""
        self.dlg._ox, self.dlg._oy = ox, oy
        self.dlg._k = disp * self.dlg._dpr      # CSS px → canvas px

    def test_canvas_css_roundtrip_at_any_scale(self):
        for disp, ox, oy in ((0.1, 172, 0), (0.25, 30, 90), (0.5, 0, 0)):
            self._place(disp, ox, oy)
            for css_x, css_y in ((0, 0), (640, 1000), (1280, 2000), (40, 70)):
                cx = self.dlg._ox + css_x * self.dlg._k
                cy = self.dlg._oy + css_y * self.dlg._k
                gx, gy = self.dlg._canvas_to_css(cx, cy)
                self.assertAlmostEqual(gx, css_x, places=3)
                self.assertAlmostEqual(gy, css_y, places=3)

    def test_selection_and_output_unchanged_by_resize(self):
        # Drag over the same visual control at a SMALL display scale.
        self._place(0.1, 172, 0)
        x0 = self.dlg._ox + 40 * self.dlg._k
        y0 = self.dlg._oy + 70 * self.dlg._k
        x1 = self.dlg._ox + 160 * self.dlg._k
        y1 = self.dlg._oy + 100 * self.dlg._k
        self.dlg._set_sel_from_canvas(x0, y0, x1, y1)
        sel_small = self.dlg._sel
        out_small = self.dlg._result_html()
        self.assertEqual(sel_small, (40, 70, 120, 30))

        # Now the popup is enlarged (bigger display scale, new offsets). The
        # stored selection and the generated PoC must be identical — the output
        # is in page CSS px, not screen px.
        self._place(0.5, 0, 0)
        self.assertEqual(self.dlg._sel, sel_small)
        self.assertEqual(self.dlg._result_html(), out_small)

        # And a fresh drag over the SAME page control at the new scale reproduces
        # the same page-pixel selection.
        x0 = self.dlg._ox + 40 * self.dlg._k
        y0 = self.dlg._oy + 70 * self.dlg._k
        x1 = self.dlg._ox + 160 * self.dlg._k
        y1 = self.dlg._oy + 100 * self.dlg._k
        self.dlg._set_sel_from_canvas(x0, y0, x1, y1)
        self.assertEqual(self.dlg._sel, sel_small)


@unittest.skipIf(_root is None, 'no display for Tk')
class MultiPage(unittest.TestCase):
    """Several selected nodes/rows become several render pages — a multistep
    attack frames one self-navigating iframe, so later decoys align against a
    DIFFERENT page (e.g. account page → confirmation page)."""

    def test_single_node_one_page_no_selector(self):
        dlg = R.ClickjackerDialog(_root, _node())
        try:
            self.assertEqual(len(dlg._pages), 1)
            self.assertFalse(dlg._page_next.winfo_ismapped())
        finally:
            dlg.destroy()
            settle()

    def test_multiple_nodes_pages_nav_and_iframe_dims(self):
        n1 = _node('https://lab.net/my-account')
        n2 = _node('https://lab.net/my-account')
        dlg = R.ClickjackerDialog(_root, n1, nodes=[n1, n2])
        dlg.update()
        try:
            self.assertEqual(len(dlg._pages), 2)
            self.assertEqual(dlg.target_url, 'https://lab.net/my-account')
            self.assertEqual(dlg._page_lbl.cget('text'), '1 / 2')
            self.assertTrue(dlg._page_next.winfo_ismapped())
            # Pretend both pages rendered at different sizes.
            dlg._pages[0]['css'] = (500, 700)
            dlg._pages[1]['css'] = (500, 640)
            # iframe must fit the largest page it navigates to.
            self.assertEqual(dlg._iframe_dims(), (500, 700))
            # Navigation switches the current page + its display css.
            dlg._pages[0]['rendered'] = dlg._pages[1]['rendered'] = True
            dlg._page_nav(1)
            self.assertEqual(dlg._page_cur, 1)
            self.assertEqual(dlg._page_lbl.cget('text'), '2 / 2')
            self.assertEqual(dlg._css, (500, 640))
        finally:
            dlg.destroy()
            settle()

    def test_decoys_draw_only_on_their_own_page(self):
        n1 = _node('https://lab.net/my-account')
        n2 = _node('https://lab.net/my-account')
        dlg = R.ClickjackerDialog(_root, n1, nodes=[n1, n2])
        dlg.update()
        try:
            dlg._pages[0].update(css=(500, 700), rendered=True)
            dlg._pages[1].update(css=(500, 640), rendered=True)
            dlg._ox = dlg._oy = 0
            dlg._k = 1.0
            dlg._steps[0]['rect'] = (50, 330, 100, 30)
            dlg._steps[0]['page'] = 0
            dlg._add_step()
            dlg._steps[1]['rect'] = (225, 285, 80, 30)
            dlg._steps[1]['page'] = 1

            def rect_lefts():
                cv = dlg._cv
                return {round(cv.coords(i)[0]) for i in cv.find_withtag('sel')
                        if cv.type(i) == 'rectangle'}

            dlg._page_cur = 0
            dlg._draw_selection()
            on_p0 = rect_lefts()
            dlg._page_cur = 1
            dlg._draw_selection()
            on_p1 = rect_lefts()
            self.assertIn(50, on_p0)            # page-0 decoy only on page 0
            self.assertNotIn(225, on_p0)
            self.assertIn(225, on_p1)           # page-1 decoy only on page 1
            self.assertNotIn(50, on_p1)
        finally:
            dlg.destroy()
            settle()

    def test_decoys_align_against_their_own_page(self):
        n1 = _node('https://lab.net/my-account')
        n2 = _node('https://lab.net/my-account')
        dlg = R.ClickjackerDialog(_root, n1, nodes=[n1, n2])
        dlg.update()
        try:
            dlg._pages[0].update(css=(500, 700), rendered=True)
            dlg._pages[1].update(css=(500, 640), rendered=True)
            dlg._css = (500, 700)
            dlg._steps[0]['rect'] = (50, 330, 100, 30)   # Delete account (page 1)
            dlg._decoy.set('Click me first')
            dlg._add_step()
            dlg._steps[1]['rect'] = (225, 285, 80, 30)   # Yes (page 2)
            dlg._decoy.set('Click me next')
            out = dlg._result_html()
            self.assertIn('width:500px', out)
            self.assertIn('height:700px', out)
            self.assertIn('.firstClick {\n        top:330px;\n        left:50px;', out)
            self.assertIn('.secondClick {\n        top:285px;\n        left:225px;',
                          out)
            self.assertIn('<div class="firstClick">Click me first</div>', out)
            self.assertIn('<div class="secondClick">Click me next</div>', out)
        finally:
            dlg.destroy()
            settle()


if __name__ == '__main__':
    unittest.main()
