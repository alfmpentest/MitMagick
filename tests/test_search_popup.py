"""Options ▾ ▸ Search: no window keeps an inline search bar; its Options menu
holds a Search section (Search · Search all) that opens a small popup with only
a text line and ◀ ▶. Both act on the window's ACTIVE widget (last clicked /
focused): a text box (Search: that box; Search all: its req/resp group), a text
line, or a table (Search: the selected rows; Search all: every row). Nothing
usable active → a warning. Site Structure: selected node(s) / all nodes, shown
in the Node Inspector. Needs the Xvfb display."""
import time
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle
from test_repeater_sash import _node

_root = _tk_root()


def _pump(w, secs=0.3):
    end = time.time() + secs
    while time.time() < end:
        w.update()
        time.sleep(0.005)


def _labels(items):
    return [t for t, _c in items]


def _search_section(items):
    out = _labels(R.standard_menu_order(items))
    i = out.index(R.divider('Search'))
    return out[i + 1:i + 3]


def _walk(w):
    yield w
    for c in w.winfo_children():
        yield from _walk(c)


def _bars_outside_popups(win):
    return [w for w in _walk(win) if isinstance(w, R.SearchBar)
            and not isinstance(w.winfo_toplevel(), R.SearchPopup)]


def _cur(box):
    return box.tag_ranges(R.TextSearchController._CUR)


def _hits(box):
    return box.tag_ranges(R.TextSearchController._HIT)


@unittest.skipIf(_root is None, 'no display for Tk')
class SearchInEveryWindow(unittest.TestCase):
    """Every window that had a search bar: none left, a Search section in its
    Options menu."""

    def tearDown(self):
        settle()

    def _check(self, win, items):
        _pump(win)
        self.assertEqual(_bars_outside_popups(win), [])
        self.assertEqual(_search_section(items), ['Search', 'Search all'])

    def test_fuzzer(self):
        f = R.FuzzerDialog(_root, _node())
        self.addCleanup(f.destroy)
        self._check(f, f._codec_btn._sm_items())

    def test_repeater(self):
        d = R.RequestEditorDialog(_root, _node())
        self.addCleanup(d.destroy)
        self._check(d, d._codec_btn._sm_items())

    def test_proxy_panel(self):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        pp = R.ProxyPanel(top)
        pp.pack(fill='both', expand=True)
        self._check(top, pp._codec_btn._sm_items())

    def test_history(self):
        panel = types.SimpleNamespace(history=[], _history_win=None,
                                      _import_har=lambda: None,
                                      _export_har=lambda: None)
        d = R.ProxyHistoryDialog(_root, panel)
        self.addCleanup(d.destroy)
        self._check(d, d._history_options())
        self.assertIn('Search all', _labels(d._history_options(False)))

    def test_collaborator(self):
        d = R.CollaboratorDialog(_root)
        self.addCleanup(d.destroy)
        self._check(d, d._opt_btn._sm_items())

    def test_node_inspector(self):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        ip = R.InfoPanel(top, None)
        ip.pack(fill='both', expand=True)
        self._check(top, ip._opt_items())

    def test_site_structure(self):
        top = tk.Toplevel(_root)
        self.addCleanup(top.destroy)
        gp = R.GraphPanel(top)
        gp.pack(fill='both', expand=True)
        self._check(top, gp._options_items())

    def test_deobfuscator_and_disassembler(self):
        for cls in (R.DeobfuscatorDialog, R.DisassemblerDialog):
            d = cls(_root)
            self.addCleanup(d.destroy)
            self._check(d, d._opt_btn._sm_items())

    def test_tips(self):
        d = R.TipsDialog(_root, data={'categories': []})
        self.addCleanup(d.destroy)
        self._check(d, d._opt_items())


@unittest.skipIf(_root is None, 'no display for Tk')
class ActiveWidget(unittest.TestCase):
    """The Proxy panel: the popup follows the clicked box."""

    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('900x600+0+0')
        self.pp = R.ProxyPanel(self.top)
        self.pp.pack(fill='both', expand=True)
        _pump(self.top)
        for box, text in ((self.pp.req_txt, 'GET /token HTTP/1.1'),
                          (self.pp.resp_txt, 'HTTP/1.1 200 OK\ntoken: x')):
            box.delete('1.0', 'end')
            box.insert('1.0', text)

    def tearDown(self):
        self.pp.search_bar.close()
        self.top.destroy()
        settle()

    def _click(self, w):
        w.focus_force()
        w.event_generate('<ButtonPress-1>', x=3, y=3)
        _pump(self.top, 0.1)

    def test_nothing_active_warns(self):
        with mock.patch.object(R.messagebox, 'showinfo') as warn:
            self.assertIsNone(self.pp.search_bar.open('one'))
        self.assertEqual(warn.call_count, 1)

    def test_popup_is_only_a_line_and_two_arrows(self):
        self._click(self.pp.req_txt)
        p = self.pp.search_bar.open('one')
        _pump(p)
        kinds = sorted(w.winfo_class() for w in _walk(p)
                       if w.winfo_class() in ('Entry', 'Button', 'Label',
                                              'Listbox', 'Text', 'Treeview'))
        self.assertEqual(kinds, ['Button', 'Button', 'Entry'])
        # line then arrows, on one row
        btns = [w for w in _walk(p) if w.winfo_class() == 'Button']
        self.assertTrue(all(b.winfo_rootx() > p.entry.winfo_rootx()
                            for b in btns))
        self.assertTrue(all(abs(b.winfo_rooty() - p.entry.winfo_rooty()) < 12
                            for b in btns))

    def test_search_is_only_the_clicked_box(self):
        self._click(self.pp.req_txt)
        p = self.pp.search_bar.open('one')
        p.bar._var.set('token')
        self.assertEqual(p.bar._apply(), 1)
        self.assertTrue(_hits(self.pp.req_txt))
        self.assertFalse(_hits(self.pp.resp_txt))

    def test_search_all_is_the_whole_req_resp_group(self):
        self._click(self.pp.req_txt)
        p = self.pp.search_bar.open('all')
        p.bar._var.set('token')
        self.assertEqual(p.bar._apply(), 2)
        self.assertTrue(_hits(self.pp.req_txt))
        self.assertTrue(_hits(self.pp.resp_txt))
        p.close()
        self.assertFalse(_hits(self.pp.resp_txt))     # closing clears


@unittest.skipIf(_root is None, 'no display for Tk')
class FuzzerTable(unittest.TestCase):
    """Fuzzer results: Search = the selected result(s), Search all = every
    result; hits shown in the result boxes."""

    def setUp(self):
        self.f = R.FuzzerDialog(_root, _node())
        _pump(self.f)
        req = 'GET /?q=%s HTTP/1.1\r\nHost: h\r\n\r\n'
        resp = 'HTTP/1.1 200 OK\r\n\r\n%s'
        for i, body in enumerate(('nothing', 'secret here', 'also secret')):
            self.f.results.append(('p%d' % i, 200, len(body),
                                   resp % body, req % i))
            self.f.results_tv.insert('', 'end', iid=str(i),
                                     values=('p%d' % i, 200, len(body)))
        _pump(self.f, 0.1)

    def tearDown(self):
        self.f.search_hub.close()
        self.f.destroy()
        settle()

    def _activate_table(self, *rows):
        self.f.results_tv.selection_set(*rows)
        self.f.results_tv.focus_force()
        _pump(self.f, 0.1)

    def test_search_needs_a_selected_row(self):
        self._activate_table()
        self.f.results_tv.selection_remove(*self.f.results_tv.selection())
        with mock.patch.object(R.messagebox, 'showinfo') as warn:
            self.assertIsNone(self.f.search_hub.open('one'))
        self.assertEqual(warn.call_count, 1)

    def test_search_only_in_selected_rows(self):
        self._activate_table('0', '2')
        p = self.f.search_hub.open('one')
        p.bar._var.set('secret')
        self.assertEqual(p.bar._apply(), 1)            # row 2 only, not row 1
        _pump(self.f, 0.1)
        self.assertEqual(self.f.results_tv.selection(), ('2',))
        self.assertTrue(_hits(self.f.resp_body_txt))

    def test_search_all_walks_every_row(self):
        self._activate_table('0')
        p = self.f.search_hub.open('all')
        p.bar._var.set('secret')
        self.assertEqual(p.bar._apply(), 2)
        _pump(self.f, 0.1)
        self.assertEqual(self.f.results_tv.selection(), ('1',))
        self.assertTrue(_cur(self.f.resp_body_txt))    # survives the reload
        p.bar._next()
        _pump(self.f, 0.1)
        self.assertEqual(self.f.results_tv.selection(), ('2',))


@unittest.skipIf(_root is None, 'no display for Tk')
class SiteStructure(unittest.TestCase):
    """Site Structure: Search = the selected node(s), Search all = every
    node; each hit is shown in the Node Inspector."""

    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.geometry('1000x800+0+0')
        self.ip = R.InfoPanel(self.top, None)
        self.gp = R.GraphPanel(self.top, on_select=self.ip.show)
        self.gp.info_panel, self.ip.graph_panel = self.ip, self.gp
        self.gp.pack(side='top', fill='both', expand=True)
        self.ip.pack(side='bottom', fill='x')
        for path, body in (('/', 'home'), ('/a', 'apikey=1'),
                           ('/b', 'apikey=2')):
            n = R.SiteNode('https://h.test' + path, 'page')
            n.resp_status, n.resp_body = 200, body
            n.resp_headers = {'Content-Type': 'text/plain'}
            self.gp.add_node(n)
        _pump(self.top, 0.3)

    def tearDown(self):
        self.gp.search_hub.close()
        self.top.destroy()
        settle()

    def test_all_nodes_and_inspector_highlight(self):
        p = self.gp.search_hub.open('all')   # the tree is the default widget
        p.bar._var.set('apikey')
        self.assertEqual(p.bar._apply(), 2)
        _pump(self.top, 0.2)
        self.assertTrue(_hits(self.ip.resp_body_txt))

    def test_selected_node_only(self):
        self.gp.tree.selection_set('https://h.test/b')
        self.gp.tree.focus_force()
        _pump(self.top, 0.1)
        p = self.gp.search_hub.open('one')
        p.bar._var.set('apikey')
        self.assertEqual(p.bar._apply(), 1)
        _pump(self.top, 0.1)
        self.assertEqual(self.gp.tree.selection(), ('https://h.test/b',))


if __name__ == '__main__':
    unittest.main()
