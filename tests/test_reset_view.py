"""Options ▾ ▸ Reset view re-centres a panel's resize bars. Present in the
Repeater, Fuzzer, History popup and the Proxy panel; in the Fuzzer it covers the
fuzzed-request split (top) AND both result tabs (bottom). Needs a display."""
import time
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _pump(w, secs=0.4):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.005)


def _node():
    n = R.SiteNode('https://h.test/login [POST]', 'endpoint')
    n.req_method = 'POST'
    n.req_url = 'https://h.test/login'
    n.req_headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    n.req_body = 'u=a&p=b'
    n.resp_status, n.resp_reason = 200, 'OK'
    n.resp_headers = {'Content-Type': 'text/html'}
    n.resp_body = '<html>ok</html>'
    return n


def _menu_labels(items):
    return [t for t, _c in items]


def _first_paned(cont):
    for w in cont.winfo_children():
        if isinstance(w, tk.PanedWindow):
            return w
    raise AssertionError('no PanedWindow in container')


@unittest.skipIf(_root is None, 'no display for Tk')
class ResetViewMenu(unittest.TestCase):
    def tearDown(self):
        settle()

    def _assert_recentres(self, win, cont, vertical):
        """Knock a sash off-centre, Reset view, and check it returns to ~50%."""
        paned = _first_paned(cont)
        if vertical:        # horizontal PanedWindow → the vertical sash (x)
            size = paned.winfo_width()
            paned.sash_place(0, int(size * 0.2), 1)
            win.update()
            get = lambda: paned.sash_coord(0)[0]
        else:               # vertical PanedWindow → the horizontal sash (y)
            size = paned.winfo_height()
            paned.sash_place(0, 1, int(size * 0.2))
            win.update()
            get = lambda: paned.sash_coord(0)[1]
        self.assertLess(get(), size * 0.4)
        win._reset_view()
        _pump(win, 0.15)
        self.assertAlmostEqual(get(), size // 2, delta=8)

    def test_repeater(self):
        d = R.RequestEditorDialog(_root, _node())
        try:
            _pump(d)
            self.assertIn('Reset view', _menu_labels(d._codec_btn._sm_items()))
            self._assert_recentres(d, d._view_conts[0], vertical=True)
        finally:
            d.destroy()

    def test_history(self):
        panel = types.SimpleNamespace(history=[], _history_win=None,
                                      _import_har=lambda: None,
                                      _export_har=lambda: None)
        d = R.ProxyHistoryDialog(_root, panel)
        try:
            _pump(d)
            self.assertIn('Reset view',
                          _menu_labels(d._history_options(include_view=True)))
            # The table's right-click menu (no View section) has no Reset view.
            self.assertNotIn('Reset view',
                             _menu_labels(d._history_options(include_view=False)))
            self._assert_recentres(d, d._view_conts[0], vertical=True)
        finally:
            d.destroy()

    def test_proxy_panel(self):
        top = tk.Toplevel(_root)
        top.geometry('900x600+0+0')
        pp = R.ProxyPanel(top)
        pp.pack(fill='both', expand=True)
        try:
            _pump(pp)
            self.assertIn('Reset view', _menu_labels(pp._codec_btn._sm_items()))
            self._assert_recentres(pp, pp._view_conts[0], vertical=True)
        finally:
            top.destroy()

    def test_collaborator(self):
        d = R.CollaboratorDialog(_root)
        try:
            _pump(d)
            self.assertIn('Reset view', _menu_labels(d._config_items()))
            self._assert_recentres(d, d._view_conts[0], vertical=True)
        finally:
            d.destroy()

    def test_node_inspector_both_tabs(self):
        top = tk.Toplevel(_root)
        top.geometry('600x760+0+0')
        ip = R.InfoPanel(top, None)
        ip.pack(fill='both', expand=True)
        try:
            _pump(ip)
            self.assertIn('Reset view', _menu_labels(ip._opt_items()))
            self.assertEqual(len(ip._view_conts), 2)      # Request + Response tabs
            for cont in ip._view_conts:
                tab = cont.master
                nb = tab.master
                nb.select(tab)
                _pump(ip, 0.1)
                paned = _first_paned(cont)
                w = paned.winfo_width()
                paned.sash_place(0, int(w * 0.2), 1); ip.update()
                ip._reset_view(); _pump(ip, 0.15)
                self.assertAlmostEqual(paned.sash_coord(0)[0], w // 2, delta=8)
        finally:
            top.destroy()

    def test_fuzzer_covers_top_and_both_result_tabs(self):
        f = R.FuzzerDialog(_root, _node())
        try:
            _pump(f)
            self.assertIn('Reset view', _menu_labels(f._codec_btn._sm_items()))
            self.assertEqual(len(f._view_conts), 3)   # top template + 2 tabs
            # Top split is Headers | Body side by side (horizontal PanedWindow →
            # a vertical sash).
            self._assert_recentres(f, f._tpl_cont, vertical=True)
            # Each result tab split re-centres too — select the tab first so it has
            # a real size (a hidden notebook tab is unmapped).
            for cont in f._view_conts[1:]:
                tab = cont.master          # the notebook tab frame
                nb = tab.master            # the ttk.Notebook
                nb.select(tab)
                _pump(f, 0.1)
                paned = _first_paned(cont)  # Headers over Body: a horizontal sash
                h = paned.winfo_height()
                paned.sash_place(0, 1, int(h * 0.2)); f.update()
                f._reset_view(); _pump(f, 0.15)
                self.assertAlmostEqual(paned.sash_coord(0)[1], h // 2, delta=8)
        finally:
            f.destroy()


if __name__ == '__main__':
    unittest.main()
