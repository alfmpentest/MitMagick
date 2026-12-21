"""Scan Results popup (toolbar button, formerly Tech Scan): one tab per scan
type — Browser / Fuzzing / Tech — for the host picked in the Domain ▾ dropdown,
which sits on the tab line at the top-right like the Node Inspector's
Options ▾. Browser and Fuzzing show a summary (their nodes are in the Site
Structure); Tech shows the fingerprint. Each scan type runs on its own: a
Browser or Fuzzing scan never starts a tech scan.
"""
import types
import unittest
from unittest import mock
from datetime import datetime, timedelta

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

H = 'https://t.example'
_root = _tk_root()


def node(path, kind, status=200, ntype='page', **kw):
    n = R.SiteNode(H + path, ntype, None)
    n.resp_status = status
    n.scan_kind = kind
    for k, v in kw.items():
        setattr(n, k, v)
    return n


class SummaryText(unittest.TestCase):
    def test_no_run_says_how_to_get_one(self):
        t = R.scan_summary_text('fuzzing', 't.example', [node('/', 'browser')])
        self.assertIn('No fuzzing scan yet', t)
        self.assertIn('Scan Settings ▸ Type ▸ Fuzzing', t)

    def test_counts_only_its_own_scan_kind(self):
        start = datetime(2026, 1, 1, 10, 0, 0)
        run = {'state': 'complete', 'started': start,
               'ended': start + timedelta(seconds=134)}
        nodes = [node('/', 'browser'),
                 node('/a.js', 'browser', ntype='script'),
                 node('/x', 'browser', status=500, probe_state='error'),
                 node('/gone', 'browser', status=404, probe_miss=True),
                 node('/f', 'fuzzing'),
                 node('/p', '')]
        nodes[0].forms = [{}, {}]
        nodes[0].get_params = {'q': '1'}
        t = R.scan_summary_text('browser', 't.example', nodes, run)
        self.assertIn('Status:     Complete', t)
        self.assertIn('Duration:   2m 14s', t)
        self.assertIn('Nodes found: 3', t)
        self.assertIn('page 2 · script 1', t)
        self.assertIn('2xx 2 · 5xx 1', t)
        self.assertIn('Errors:     1', t)
        self.assertIn('404 probes: 1', t)
        self.assertIn('Forms:      2', t)
        self.assertIn('Parameters: 1 (GET 1 · POST 0)', t)

    def test_running_run_shows_elapsed(self):
        start = datetime(2026, 1, 1, 10, 0, 0)
        t = R.scan_summary_text(
            'browser', 'h', [], {'state': 'running', 'started': start,
                                 'ended': None},
            now=start + timedelta(seconds=5))
        self.assertIn('Status:     Running', t)
        self.assertIn('5s (running)', t)

    def test_tech_text(self):
        self.assertIn('No tech scan yet', R.tech_result_text('h', ''))
        self.assertIn('nginx 1.25', R.tech_result_text('h', 'nginx 1.25'))


class AppWiring(unittest.TestCase):
    """The app's Scan Results plumbing, on a stub carrying the real methods."""

    def setUp(self):
        A = R.app
        gp = types.SimpleNamespace(graphs={}, active_host=None)
        self.a = a = types.SimpleNamespace(
            graph_panel=gp, fingerprint_cache={}, scan_runs={},
            _results_popup=None)
        for name in ('_results_hosts', '_tech_fp_for', '_scan_result_text',
                     '_scan_run_start', '_scan_run_end', '_refresh_results'):
            setattr(a, name, getattr(A, name).__get__(a))
        a._tech_key = A._tech_key

    def test_hosts_are_graphs_then_fingerprint_only_hosts(self):
        self.a.graph_panel.graphs = {'b.example': {}, 'a.example': {}}
        self.a.fingerprint_cache = {'https://z.example/': {'fp': 'x'},
                                    'https://a.example/': {'fp': 'y'}}
        self.assertEqual(self.a._results_hosts(),
                         ['b.example', 'a.example', 'z.example'])

    def test_no_target_no_results_still_has_text(self):
        for kind in ('browser', 'fuzzing', 'tech'):
            t = self.a._scan_result_text(kind, '')
            self.assertIn('No results yet', t)
            self.assertIn('Enter a Target URL', t)

    def test_opens_with_no_target_and_no_results(self):
        a = self.a
        a.target_var = types.SimpleNamespace(get=lambda: '')
        a.scan_type_var = types.SimpleNamespace(get=lambda: 'browser')
        a.root = _root
        a._open_scan_results = R.app._open_scan_results.__get__(a)
        if _root is None:
            self.skipTest('no display for Tk')
        with mock.patch.object(R.messagebox, 'showinfo') as info:
            a._open_scan_results()
        info.assert_not_called()
        dlg = a._results_popup
        try:
            dlg.update()
            self.assertIn('No results yet',
                          dlg.texts['browser'].get('1.0', 'end-1c'))
            self.assertEqual(str(dlg.host_btn.cget('state')), 'disabled')
        finally:
            dlg.destroy()
            settle()

    def test_tab_texts(self):
        self.a.graph_panel.graphs = {'t.example': {'nodes': {
            H + '/': node('/', 'fuzzing')}}}
        self.a.fingerprint_cache = {H + '/': {'fp': 'Apache 2.4'}}
        self.a._scan_run_start('fuzzing', 't.example')
        self.assertIn('Running', self.a._scan_result_text('fuzzing', 't.example'))
        self.a._scan_run_end('fuzzing', 't.example', 'stopped')
        self.a._scan_run_end('fuzzing', 't.example', 'complete')   # ignored
        t = self.a._scan_result_text('fuzzing', 't.example')
        self.assertIn('Stopped', t)
        self.assertIn('Nodes found: 1', t)
        self.assertIn('No browser scan yet',
                      self.a._scan_result_text('browser', 't.example'))
        self.assertIn('Apache 2.4', self.a._scan_result_text('tech', 't.example'))

    def test_a_discovered_subdomain_is_not_fingerprinted(self):
        """Browser / Fuzzing scans queue a found subdomain for the same scan
        type only — no tech scan (that is its own scan type)."""
        self.assertFalse(hasattr(R.app, '_run_tech_scan'))
        calls = []
        a = types.SimpleNamespace(
            root=types.SimpleNamespace(after=lambda _ms, fn: fn()),
            _sub_hosts=set(), _sub_pending=[], _active_scans=1,
            _scan_params={'scan_type': 'browser', 'mode': 'normal'},
            graph_panel=types.SimpleNamespace(ensure_graph=lambda h: None),
            _status=lambda m: None, _pump_sub_queue=lambda: None,
            _fp_pool=types.SimpleNamespace(
                submit=lambda *x: calls.append('fingerprint')))
        R.app._got_subdomain(a, 'sub.t.example')
        self.assertEqual(a._sub_pending, ['sub.t.example'])
        self.assertEqual(calls, [])

@unittest.skipIf(_root is None, 'no display for Tk')
class Dialog(unittest.TestCase):
    def setUp(self):
        self.hosts = ['a.example', 'b.example']
        self.dlg = R.ScanResultsDialog(
            _root, lambda: self.hosts, lambda k, h: '%s for %s' % (k, h),
            host='b.example', tab='fuzzing')
        self.dlg.update()

    def tearDown(self):
        self.dlg.destroy()
        settle()

    def text(self, kind):
        return self.dlg.texts[kind].get('1.0', 'end-1c')

    def test_three_tabs_in_scan_type_order(self):
        nb = self.dlg.nb
        self.assertEqual([nb.tab(t, 'text') for t in nb.tabs()],
                         ['Browser', 'Fuzzing', 'Tech'])
        self.assertEqual(self.dlg.current_tab(), 'fuzzing')
        self.assertEqual(self.text('tech'), 'tech for b.example')

    def test_domain_dropdown_on_the_tab_line_top_right(self):
        d, nb = self.dlg.host_btn, self.dlg.nb
        self.assertLess(d.winfo_rooty(), nb.winfo_rooty() + 30)
        self.assertGreater(d.winfo_rootx() + d.winfo_width(),
                           nb.winfo_rootx() + nb.winfo_width() - 20)
        self.assertIn('b.example', d.cget('text'))

    def test_picking_a_domain_updates_every_tab(self):
        rows = dict(self.dlg._host_items())
        self.assertTrue(next(t for t in rows if t.endswith('b.example'))
                        .startswith('●'))
        rows['○ a.example']()
        for kind in ('browser', 'fuzzing', 'tech'):
            self.assertEqual(self.text(kind), '%s for a.example' % kind)
        self.assertIn('a.example', self.dlg.host_btn.cget('text'))


if __name__ == '__main__':
    unittest.main()
