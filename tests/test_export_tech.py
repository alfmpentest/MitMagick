"""Site Structure ▸ Options ▸ Export / Import: Export current site (active
graph) and Export all sites both save the tech scan results — even for a host that
had only a Tech scan (no nodes) — plus each scan's last run (Scan Results
status); Import site(s) brings them back, a tech-only file included.
"""
import json
import os
import tempfile
import types
import unittest
from datetime import datetime
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
A, B, T = 'https://a.example', 'https://b.example', 'https://t.example'


@unittest.skipIf(_root is None, 'no display for Tk')
class ExportTech(unittest.TestCase):
    def setUp(self):
        self.frame = tk.Frame(_root)
        gp = R.GraphPanel(self.frame, on_select=lambda n: None)
        a = self.a = types.SimpleNamespace(
            graph_panel=gp, fingerprint_cache={}, scan_runs={},
            _results_popup=None, _active_scans=0,
            target_var=tk.StringVar(value=A + '/'),
            status_box=types.SimpleNamespace(success=lambda: None),
            _status=lambda m: None, _hide_dotfiles=lambda: None)
        for name in ('_save_json', '_save_json_all', '_load_json',
                     '_export_fingerprints', '_export_scan_runs',
                     '_restore_scan_runs', '_refresh_results'):
            setattr(a, name, getattr(R.app, name).__get__(a))
        a._tech_key, a._saved_what = R.app._tech_key, R.app._saved_what
        self.dir = tempfile.mkdtemp()
        self.fn = os.path.join(self.dir, 'scan.json')

    def tearDown(self):
        self.frame.destroy()
        settle()

    def save(self, which):
        with mock.patch.object(R.filedialog, 'asksaveasfilename',
                               return_value=self.fn), \
                mock.patch.object(R.messagebox, 'showinfo') as info:
            getattr(self.a, which)()
        with open(self.fn, encoding='utf-8') as f:
            return json.load(f), info

    def load(self):
        with mock.patch.object(R.filedialog, 'askopenfilename',
                               return_value=self.fn), \
                mock.patch.object(R.messagebox, 'showinfo') as info:
            self.a._load_json()
        return info

    def scanned(self):
        gp = self.a.graph_panel
        gp.add_node(R.SiteNode(A + '/', 'page', None))
        gp.add_node(R.SiteNode(B + '/', 'page', None))
        self.a.fingerprint_cache = {A + '/': {'fp': 'nginx', 'ai': None},
                                    B + '/': {'fp': 'IIS', 'ai': None}}
        t = datetime(2026, 1, 1, 9, 0, 0)
        self.a.scan_runs = {('tech', 'a.example'): {
            'state': 'complete', 'started': t, 'ended': t}}

    def test_export_json_saves_the_active_hosts_tech_result(self):
        self.scanned()
        data, _ = self.save('_save_json')
        self.assertEqual(data['fingerprints'],
                         {A + '/': {'fp': 'nginx', 'ai': None}})
        self.assertEqual(data['scan_runs'][0]['kind'], 'tech')

    def test_export_all_saves_every_tech_result(self):
        self.scanned()
        data, _ = self.save('_save_json_all')
        self.assertEqual(set(data['fingerprints']), {A + '/', B + '/'})

    def test_a_tech_only_host_can_be_saved_and_loaded(self):
        gp = self.a.graph_panel
        gp.ensure_graph(T + '/')
        gp._activate('t.example')
        self.a.fingerprint_cache = {T + '/': {'fp': 'Apache', 'ai': None}}
        for which in ('_save_json', '_save_json_all'):
            data, _ = self.save(which)
            self.assertEqual(data['fingerprints'][T + '/']['fp'], 'Apache')
            # (completion is reported via the progress popup, not a modal
            # showinfo — see test_progress_ops; the saved data is the contract)
        self.a.fingerprint_cache = {}
        self.load()
        self.assertEqual(self.a.fingerprint_cache[T + '/']['fp'], 'Apache')
        self.assertIn('t.example', gp.graphs)

    def test_round_trip_restores_tech_results_and_runs(self):
        self.scanned()
        self.save('_save_json_all')
        self.a.fingerprint_cache, self.a.scan_runs = {}, {}
        self.load()
        self.assertEqual(self.a.fingerprint_cache[B + '/']['fp'], 'IIS')
        run = self.a.scan_runs[('tech', 'a.example')]
        self.assertEqual(run['state'], 'complete')
        self.assertEqual(run['started'], datetime(2026, 1, 1, 9, 0, 0))
        # (completion is reported via the progress popup, not a modal showinfo —
        # see test_progress_ops; the restored data is the contract)

    def test_a_run_saved_while_running_loads_as_stopped(self):
        self.a._restore_scan_runs([{'kind': 'browser', 'host': 'h',
                                    'state': 'running',
                                    'started': '2026-01-01T09:00:00',
                                    'ended': None}])
        run = self.a.scan_runs[('browser', 'h')]
        self.assertEqual(run['state'], 'stopped')
        self.assertEqual(run['ended'], run['started'])


if __name__ == '__main__':
    unittest.main()
