"""Site Structure keeps what answers 404, behind Options ▸ View ▸ Show 404 (off by
default, like ffuf). A 404 probe is shown, but it isn't a find: callers still see a
miss, and it stays out of the count, History, reports and the Wizard."""
import types
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
U = 'http://t.test'


class _Offline(R.scan):
    def __init__(self, status=404, body='gone', **kw):
        super().__init__(mode='Normal', scan_type='fuzzing', **kw)
        self.running = True
        self.status, self.body = status, body

    def _capture_http(self, node, url):
        node.resp_status = self.status
        node.resp_body = self.body

    def _throttle(self):
        pass


class ProbeTest(unittest.TestCase):
    def _probe(self, **kw):
        nodes = []
        sc = _Offline(on_node=nodes.append, **kw)
        return sc._probe_get(U + '/nope', U + '/', confirmed=False), nodes

    def test_a_404_is_emitted_but_still_a_miss_for_the_caller(self):
        got, nodes = self._probe()
        self.assertIsNone(got)
        self.assertEqual([n.url for n in nodes], [U + '/nope'])
        self.assertEqual(nodes[0].resp_status, 404)
        self.assertTrue(nodes[0].probe_miss)
        self.assertTrue(nodes[0].scanned)

    def test_only_the_start_of_the_body_is_kept(self):
        _got, nodes = self._probe(body='x' * 100000)
        self.assertEqual(len(nodes[0].resp_body), R.PROBE_MISS_BODY_MAX)

    def test_a_hit_is_untouched(self):
        got, nodes = self._probe(status=200, body='y' * 100000)
        self.assertIs(got, nodes[0])
        self.assertFalse(getattr(got, 'probe_miss', False))
        self.assertEqual(len(got.resp_body), 100000)

    def test_410_and_501_stay_dropped(self):
        for status in (410, 501):
            got, nodes = self._probe(status=status)
            self.assertIsNone(got)
            self.assertEqual(nodes, [], status)

    def test_a_sweep_emits_every_miss(self):
        nodes = []
        sc = _Offline(on_node=nodes.append, fuzz_words=('a', 'b'), fuzz_depth=2,
                      fuzz_exts=('.phps',))
        sc._base_is_live = lambda _u: False
        sc._probe_api_endpoints('t.test', U + '/')
        urls = {n.url for n in nodes}
        self.assertLessEqual({U + p for p in R.fuzz_paths(('a', 'b'), 2, ('.phps',))}, urls)

    def test_a_404_robots_file_is_not_mined(self):
        nodes = []
        sc = _Offline(on_node=nodes.append, body='Disallow: /secret\n',
                      fuzz_words=('a',))
        sc._base_is_live = lambda _u: False
        sc._probe_api_endpoints('t.test', U + '/')
        self.assertNotIn(U + '/secret', {n.url for n in nodes})


class ReportTest(unittest.TestCase):
    def test_report_leaves_out_404_probes(self):
        found, miss = R.SiteNode(U + '/a'), R.SiteNode(U + '/b')
        found.resp_status, miss.resp_status = 200, 404
        miss.probe_miss = True
        app = types.SimpleNamespace(
            graph_panel=types.SimpleNamespace(nodes={found.url: found, miss.url: miss}))
        report = R.report_collect_from_app(app)
        self.assertEqual([R._node_url(n) for n in report['nodes']], [U + '/a'])


@unittest.skipIf(_root is None, 'no display')
class PanelTest(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.top.withdraw()
        self.gp = R.GraphPanel(self.top)
        self.gp.pack()
        self.gp.update_idletasks()
        for path, status, miss in (('/', 200, False), ('/a', 200, False),
                                   ('/gone', 404, True), ('/page404', 404, False)):
            n = R.SiteNode(U + path, parent_url=None if path == '/' else U + '/')
            n.resp_status = status
            if miss:
                n.probe_miss = True
            self.gp.add_node(n)
        self.gp._redraw()

    def tearDown(self):
        self.top.destroy()
        self.top = self.gp = None
        settle()

    def _rows(self):
        return set(self.gp._iter_iids())

    def _row(self):
        return next(c for t, c in self.gp._options_items()
                    if t.endswith('404 Not Found'))

    def test_hidden_by_default(self):
        self.assertFalse(self.gp.show_404_var.get())
        self.assertEqual(self._rows(), {U + '/', U + '/a'})

    def test_checkbox_is_in_filter_by_status_code(self):
        texts = [t for t, _c in self.gp._options_items()]
        at = next(i for i, t in enumerate(texts) if t.endswith('404 Not Found'))
        heads = [t for t in texts[:at] if t.startswith('—')]
        subs = [t for t in texts[:at] if t.startswith('–')]
        self.assertEqual(heads[-1], R.divider('Filter'))
        self.assertEqual(subs[-1], R.subdivider('By status code'))
        self.assertTrue(texts[at].startswith('☐'))

    def test_toggling_shows_and_hides_every_kind_of_404(self):
        self.gp._options_btn.open_menu = lambda *a: None
        self._row()()
        self.assertEqual(self._rows(), {U + '/', U + '/a', U + '/gone', U + '/page404'})
        self.assertTrue(next(t for t, _c in self.gp._options_items()
                             if t.endswith('404 Not Found')).startswith('☑'))
        self._row()()
        self.assertEqual(self._rows(), {U + '/', U + '/a'})

    def test_a_child_of_a_hidden_404_stays_visible(self):
        child = R.SiteNode(U + '/gone/kid', parent_url=U + '/gone')
        child.resp_status = 200
        self.gp.add_node(child)
        self.gp._redraw()
        self.assertIn(child.url, self._rows())

    def test_search_skips_hidden_rows(self):
        ctl, _why = self.gp.search_hub.controller_for(self.gp.tree, 'all')
        self.assertEqual(ctl.search('gone'), 0)

    def test_the_setting_is_per_graph(self):
        self.gp.show_404_var.set(True)
        self.assertTrue(self.gp._read_config()['show_404'])
        self.gp._apply_config(self.gp._default_config())
        self.assertFalse(self.gp.show_404_var.get())

    def test_count_leaves_out_404_probes_only(self):
        self.assertEqual(self.gp.node_count(), 3)

    def test_a_slow_rebuild_spaces_out_the_next(self):
        self.gp._build_secs = 8.0
        delays = []
        self.gp.after = lambda ms, fn: delays.append(ms) or 'id'
        self.gp._build_id = None
        self.gp._schedule_build()
        self.gp.after = tk.Misc.after.__get__(self.gp)
        self.gp._build_id = None
        self.assertEqual(delays, [24000])


class WizardListTest(unittest.TestCase):
    def test_analyze_targets_leave_out_404_probes(self):
        found, miss = R.SiteNode(U + '/a'), R.SiteNode(U + '/b')
        miss.probe_miss = True
        app = types.SimpleNamespace(
            graph_panel=types.SimpleNamespace(nodes={found.url: found, miss.url: miss}),
            _wizard_node_brief=lambda n: n.url)
        app._wizard_node_entries = lambda: R.app._wizard_node_entries(app)
        got = R.app._wizard_node_items(app)
        self.assertEqual([b for _l, b in got], [U + '/a'])


if __name__ == '__main__':
    unittest.main()
