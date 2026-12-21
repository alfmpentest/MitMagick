"""The four import/export ops on a worker thread + ProgressPopup:
export_har, import_har (bad file), _save_json / _save_json_all → _load_json.

Each op creates one ProgressPopup, does its work off the Tk thread, streams
log lines, and ends in p.finish(ok) (success) or p.fail (error, popup stays
open, nothing applied) — never a messagebox. Results are unchanged: the HAR
round-trips, saved graphs load back as the same nodes. _ui_sync bails with
_ProgressAborted (no deadlock) on a closed popup or app shutdown."""
import json
import os
import tempfile
import threading
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _progress_app import ROOT, wire, pump_until, capture_popups, done


class _Var:
    def __init__(self, v=''):
        self.v = v

    def get(self):
        return self.v

    def set(self, v):
        self.v = v


class _Graph:
    def __init__(self, nodes=()):
        self.nodes = {n.url: n for n in nodes}
        self.active_host = 'h.test'

    def clear(self):
        self.nodes = {}

    def add_node(self, n):
        self.nodes[n.url] = n

    def ensure_graph(self, url):
        pass

    def all_graphs(self):
        return {'h.test': list(self.nodes.values())}


def _app(**kw):
    a = types.SimpleNamespace(
        graph_panel=_Graph(), proxy_panel=types.SimpleNamespace(
            history=[], _history_win=None),
        proxy=R.InterceptProxy(port=0, ui_call=lambda fn: fn()),
        session=None, status=[], target_var=_Var('https://h.test/'),
        _active_scans=0, fingerprint_cache={}, scan_runs={},
        _hide_dotfiles=lambda: None, _export_fingerprints=lambda *a: {},
        _export_scan_runs=lambda *a: [], _restore_scan_runs=lambda r: None,
        _refresh_results=lambda: None,
        status_box=types.SimpleNamespace(success=lambda: None),
        _har_graph_add=lambda node: None)
    a._status = a.status.append
    a.__dict__.update(kw)
    return wire(a)


def _rec(i):
    return {'method': 'GET', 'url': 'https://h.test/p%d' % i, 'status': 200,
            'reason': 'OK', 'req_headers': {'Host': 'h.test'},
            'resp_headers': {'Content-Type': 'text/plain'},
            'req_head': 'GET /p%d HTTP/1.1' % i, 'resp_head': 'HTTP/1.1 200 OK',
            'req_body': '', 'resp_body': 'body%d' % i}


@unittest.skipIf(ROOT is None, 'no display for Tk')
class ProgressOps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mb = unittest.mock.MagicMock()
        p = unittest.mock.patch.object(R, 'messagebox', self.mb)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, True)

    def _path(self, name):
        return os.path.join(self.tmp, name)

    def _no_messagebox(self):
        for fn in ('showinfo', 'showerror', 'showwarning'):
            getattr(self.mb, fn).assert_not_called()

    def _run(self, app, call):
        with capture_popups() as pops:
            call()
            self.assertTrue(pump_until(app, lambda: done(pops)), 'never finished')
            self.assertEqual(len(pops), 1)
            p = pops[0]
            lines = list(p.lines)
            alive = bool(p.win.winfo_exists())
        return p, lines, alive

    @staticmethod
    def _steps(p, word):
        """Per-batch advances of the progress lines containing `word`."""
        return [a for m, a in p.advances if word in m and a]

    def test_export_har(self):
        app = _app()
        app.proxy_panel.history = [_rec(i) for i in range(120)]
        out = self._path('out.har')
        p, lines, alive = self._run(app, lambda: R.app.export_har(app, out))
        self.assertEqual(p.state, 'ok')
        self.assertFalse(alive)                       # box checked → auto-closed
        self.assertTrue(any('Exported' in s for s in app.status))
        with open(out, encoding='utf-8') as fh:
            back = R.parse_har(json.load(fh))
        self.assertEqual([r['url'] for r in back],
                         ['https://h.test/p%d' % i for i in range(120)])
        self.assertEqual(back[7]['resp_body'], 'body7')
        self._no_messagebox()

    def test_export_har_selected_records(self):
        app = _app()
        app.proxy_panel.history = [_rec(i) for i in range(10)]
        out = self._path('sel.har')
        recs = [app.proxy_panel.history[i] for i in (2, 5)]
        p, lines, alive = self._run(
            app, lambda: R.app.export_har(app, out, records=recs))
        self.assertEqual(p.state, 'ok')
        with open(out, encoding='utf-8') as fh:
            back = R.parse_har(json.load(fh))
        self.assertEqual([r['url'] for r in back],
                         ['https://h.test/p2', 'https://h.test/p5'])
        self._no_messagebox()

    def test_import_large_streams_batches(self):
        src = self._path('in.har')
        with open(src, 'w', encoding='utf-8') as fh:
            json.dump(R.build_har([_rec(i) for i in range(120)]), fh)
        app = _app()
        p, lines, _ = self._run(app, lambda: R.app.import_har(app, src))
        self.assertEqual(p.state, 'ok')
        self.assertEqual(len(app.proxy_panel.history), 120)
        prog = [s for s in lines if 'Imported' in s and '/120' in s]
        self.assertEqual(len(prog), 3)                # 50 + 50 + 20 batches
        self.assertEqual(self._steps(p, 'Imported'), [50, 50, 20])
        self.assertTrue(any('Imported 120 transactions' in s
                            for s in app.status))
        self._no_messagebox()

    def _nodes(self, n=130):
        out = []
        for i in range(n):
            node = R.SiteNode(url='https://h.test/n%d' % i)
            node.status_code = 200
            node.title = 'T%d' % i
            out.append(node)
        return out

    def _save_then_load(self, save_name):
        src = _app(graph_panel=_Graph(self._nodes()))
        fn = self._path(save_name + '.json')
        with unittest.mock.patch.object(R.filedialog, 'asksaveasfilename',
                                        return_value=fn):
            p, _, _ = self._run(src, lambda: getattr(R.app, save_name)(src))
        self.assertEqual(p.state, 'ok')
        saved = self._steps(p, 'Serialized')
        # Real batch sizes, not the last one repeated: _save_json batches by
        # 100; _save_json_all logs once per graph (one host here).
        self.assertEqual(saved, [100, 30] if save_name == '_save_json'
                         else [130])
        self.assertTrue(any('Saved' in s for s in src.status))
        dst = _app(graph_panel=_Graph([R.SiteNode(url='https://old.test/')]))
        with unittest.mock.patch.object(R.filedialog, 'askopenfilename',
                                        return_value=fn):
            p, lines, _ = self._run(dst, lambda: R.app._load_json(dst))
        self.assertEqual(p.state, 'ok', lines[-3:])
        self.assertEqual(self._steps(p, 'Loaded'), [50, 50, 30])
        self.assertEqual(sorted(dst.graph_panel.nodes),
                         sorted('https://h.test/n%d' % i for i in range(130)))
        self.assertEqual(dst.graph_panel.nodes['https://h.test/n5'].title, 'T5')
        self.assertEqual(dst.target_var.get(), 'https://h.test/')
        self._no_messagebox()

    def test_save_json_then_load(self):
        self._save_then_load('_save_json')

    def test_save_json_all_then_load(self):
        self._save_then_load('_save_json_all')

    # ── validation: every failure → popup closed + ONE showwarning ──
    def _write(self, name, text):
        fn = self._path(name)
        with open(fn, 'w', encoding='utf-8') as fh:
            fh.write(text)
        return fn

    def _warned(self, title):
        self.mb.showwarning.assert_called_once()
        self.assertEqual(self.mb.showwarning.call_args[0][0], title)
        for fn in ('showinfo', 'showerror'):
            getattr(self.mb, fn).assert_not_called()

    def test_import_wrong_extension_no_popup(self):
        fn = self._write('cap.txt', '{"log": {"entries": []}}')
        app = _app()
        with capture_popups() as pops:
            R.app.import_har(app, fn)
            ROOT.update()
        self.assertEqual(pops, [])
        self._warned('Wrong file type')
        self.assertEqual(app.proxy_panel.history, [])

    def test_import_invalid_content(self):
        cases = [('broken.har', '{ not json', 'Could not read file'),
                 ('other.json', '{"hello": [1, 2]}', 'Invalid HAR'),
                 ('list.har', '[1, 2, 3]', 'Invalid HAR')]
        for name, text, title in cases:
            self.mb.reset_mock()
            fn = self._write(name, text)
            app = _app()
            p, lines, alive = self._run(app, lambda: R.app.import_har(app, fn))
            self.assertFalse(alive, name)                 # popup closed
            self._warned(title)
            self.assertEqual(app.proxy_panel.history, [], name)

    def test_import_empty_valid_har_imports_zero(self):
        fn = self._write('empty.har', json.dumps(R.build_har([])))
        app = _app()
        p, lines, alive = self._run(app, lambda: R.app.import_har(app, fn))
        self.assertEqual(p.state, 'ok')
        self.assertFalse(alive)
        self.assertEqual(app.proxy_panel.history, [])
        self._no_messagebox()

    def _load(self, fn):
        old = R.SiteNode(url='https://old.test/')
        app = _app(graph_panel=_Graph([old]))
        with unittest.mock.patch.object(R.filedialog, 'askopenfilename',
                                        return_value=fn), \
                capture_popups() as pops:
            R.app._load_json(app)
            if pops:
                self.assertTrue(pump_until(app, lambda: done(pops)))
                alive = bool(pops[0].win.winfo_exists())
            else:
                ROOT.update()
                alive = None
        return app, pops, alive

    def test_load_validation(self):
        cases = [('scan.har', '{"nodes": []}', 'Wrong file type', False),
                 ('broken.json', '{ nope', 'Invalid file', True),
                 ('foreign.json', '{"log": {"entries": []}}', 'Invalid file', True),
                 ('empty.json', '{"nodes": []}', 'Nothing to load', True)]
        for name, text, title, popup in cases:
            self.mb.reset_mock()
            app, pops, alive = self._load(self._write(name, text))
            self.assertEqual(bool(pops), popup, name)
            if popup:
                self.assertFalse(alive, name)
            self._warned(title)
            self.assertEqual(list(app.graph_panel.nodes),
                             ['https://old.test/'], name)  # nothing applied

    def test_export_write_failure_warns(self):
        app = _app()
        app.proxy_panel.history = [_rec(1)]
        bad = os.path.join(self.tmp, 'no_such_dir', 'out.har')
        p, lines, alive = self._run(app, lambda: R.app.export_har(app, bad))
        self.assertFalse(alive)
        self.mb.showwarning.assert_called_once()
        self.assertFalse(os.path.exists(bad))

    def test_saves_blocked_while_scanning(self):
        for name in ('_save_json', '_save_json_all'):
            self.mb.reset_mock()
            app = _app(graph_panel=_Graph(self._nodes(5)), _active_scans=1)
            with unittest.mock.patch.object(R.filedialog,
                                            'asksaveasfilename') as ask, \
                    capture_popups() as pops:
                getattr(R.app, name)(app)
                ROOT.update()
            self.mb.showwarning.assert_called_once()
            self.assertEqual(self.mb.showwarning.call_args[0][0], 'Scan running')
            self.assertIn('wait until it finishes',
                          self.mb.showwarning.call_args[0][1])
            ask.assert_not_called()
            self.assertEqual(pops, [], name)
            self.assertEqual(app._ui_queue.qsize(), 0)       # nothing queued
            self.assertEqual(app.status, [])
            self.assertEqual(os.listdir(self.tmp), [])       # nothing written

    def _sync_in_thread(self, app, popup):
        res = {}

        def worker():
            try:
                app._ui_sync(lambda: 1, popup=popup, timeout=5)
                res['r'] = 'returned'
            except R._ProgressAborted:
                res['r'] = 'aborted'
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        t.join(3)
        return t.is_alive(), res.get('r')

    def test_ui_sync_bails_cleanly(self):
        app = _app()
        app._shutting_down = True                     # never pumped
        self.assertEqual(self._sync_in_thread(app, None), (False, 'aborted'))
        app = _app()
        closed = types.SimpleNamespace(_closed=True)
        self.assertEqual(self._sync_in_thread(app, closed), (False, 'aborted'))
        app = _app()                                  # pumped → returns value
        out = {}
        t = threading.Thread(target=lambda: out.setdefault(
            'v', app._ui_sync(lambda: 42, popup=None, timeout=5)), daemon=True)
        t.start()
        self.assertTrue(pump_until(app, lambda: 'v' in out, 3))
        self.assertEqual(out['v'], 42)


if __name__ == '__main__':
    unittest.main()
