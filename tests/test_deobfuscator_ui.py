"""Send to Deobfuscator in the Node Inspector, Site Structure and Proxy History, and
the popup it opens."""
import time
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

H = 'http://t.example'
ROW = 'Send to Deobfuscator'
OBF = "var _0xa=['x','y'];var _0xd=function(i){i=i-0;var v=_0xa[i];return v;};f(_0xd(1));"
_root = _tk_root()


def node(body=OBF, **attrs):
    n = R.SiteNode(H + '/a.js', 'script', None)
    n.resp_status, n.resp_body = 200, body
    n.resp_headers = {'Content-Type': 'application/javascript'}
    for k, v in attrs.items():
        setattr(n, k, v)
    return n


def row(items):
    return next(c for t, c in items if t == ROW)


class ResponseCode(unittest.TestCase):
    def test_plain_body(self):
        self.assertEqual(R.node_response_code(node()), OBF)

    def test_compressed_wire_bytes_are_decoded(self):
        import gzip
        n = node(body='', resp_raw=gzip.compress(OBF.encode()))
        n.resp_headers['Content-Encoding'] = 'gzip'
        self.assertEqual(R.node_response_code(n), OBF)

    def test_media_is_not_code(self):
        self.assertEqual(R.node_response_code(node(resp_bytes=b'\x89PNG')), '')

    def test_binary_wire_bytes_are_not_code(self):
        self.assertEqual(R.node_response_code(node(body='', resp_raw=b'a\0b')), '')

    def test_no_body(self):
        self.assertEqual(R.node_response_code(node(body='')), '')


@unittest.skipIf(_root is None, 'no display')
class MenuRows(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(R, 'DeobfuscatorDialog')
        self.dialog = p.start()
        self.addCleanup(p.stop)
        w = mock.patch.object(R.messagebox, 'showwarning')
        self.warn = w.start()
        self.addCleanup(w.stop)

    def _graph(self, paths=('/a', '/b')):
        gp = R.GraphPanel(_root)
        self.addCleanup(gp.destroy)
        gp.pack()
        for path in paths:
            n = node()
            n.url = H + path
            gp.add_node(n)
        gp._rebuild_tree()
        return gp

    def test_site_structure(self):
        gp = self._graph()
        cmd = row(gp._options_items())
        cmd()                                   # none selected
        self.assertEqual((self.warn.call_count, self.dialog.call_count), (1, 0))
        gp.tree.selection_set(H + '/a', H + '/b')
        cmd()                                   # two selected
        self.assertEqual((self.warn.call_count, self.dialog.call_count), (2, 0))
        gp.tree.selection_set(H + '/a')
        cmd()
        self.assertEqual((self.warn.call_count, self.dialog.call_count), (2, 1))
        self.assertEqual(self.dialog.call_args[0][1], OBF)

    def test_site_structure_saves_through_the_inspector_callback(self):
        gp = self._graph()
        gp.info_panel = types.SimpleNamespace(on_new_node='SAVE')
        gp.tree.selection_set(H + '/a')
        row(gp._options_items())()
        self.assertEqual(self.dialog.call_args[0][3], 'SAVE')

    def test_node_inspector(self):
        ip = R.InfoPanel(_root, None, on_new_node='SAVE')
        self.addCleanup(ip.destroy)
        with mock.patch.object(R.messagebox, 'showinfo') as info:
            row(ip._opt_items())()              # no node yet
        self.assertEqual(info.call_count, 1)
        self.assertEqual(self.dialog.call_count, 0)
        ip.node = node()
        row(ip._opt_items())()
        self.assertEqual(self.dialog.call_count, 1)
        self.assertEqual(self.dialog.call_args[0][1], OBF)
        self.assertEqual(self.dialog.call_args[0][3], 'SAVE')

    def test_empty_response_warns(self):
        ip = R.InfoPanel(_root, None)
        self.addCleanup(ip.destroy)
        ip.node = node(body='')
        row(ip._opt_items())()
        self.assertEqual((self.warn.call_count, self.dialog.call_count), (1, 0))

    def test_proxy_history(self):
        rec = lambda i: {
            'id': i, 'method': 'GET', 'url': H + '/a.js', 'req_headers': {}, 'req_body': '',
            'status': 200, 'reason': 'OK', 'resp_headers': {}, 'resp_body': OBF,
            'source': 'proxy'}
        panel = types.SimpleNamespace(history=[rec(1), rec(2)], _history_win=None,
                                      _import_har=lambda: None,
                                      _export_har=lambda: None,
                                      on_save_node='SAVE')
        win = R.ProxyHistoryDialog(_root, panel)
        self.addCleanup(win.destroy)
        cmd = row(win._history_options())
        cmd()                                   # none selected
        self.assertEqual((self.warn.call_count, self.dialog.call_count), (1, 0))
        win.tree.selection_set('1', '2')
        cmd()
        self.assertEqual((self.warn.call_count, self.dialog.call_count), (2, 0))
        win.tree.selection_set('1')
        cmd()
        self.assertEqual((self.warn.call_count, self.dialog.call_count), (2, 1))
        self.assertEqual(self.dialog.call_args[0][1], OBF)
        self.assertEqual(self.dialog.call_args[0][3], 'SAVE')


class DeobfuscatedNode(unittest.TestCase):
    def test_copy_of_the_request_with_the_new_body(self):
        src = node(body='', resp_raw=b'x', title='Login', req_method='POST',
                   req_url=H + '/a.js?x=1', req_body='a=1', parent_url=H + '/')
        src.resp_headers.update({'Content-Encoding': 'gzip', 'Content-Length': '9',
                                 'X-Keep': 'y'})
        new = R.deobfuscated_node(src, 'code()')
        self.assertIsNot(new, src)
        self.assertEqual((new.url, new.parent_url), (src.url, H + '/'))
        self.assertEqual((new.req_method, new.req_url, new.req_body),
                         ('POST', H + '/a.js?x=1', 'a=1'))
        self.assertEqual(new.resp_status, 200)
        self.assertEqual((new.resp_body, new.raw_html, new.text_content),
                         ('code()', 'code()', 'code()'))
        self.assertIsNone(new.resp_raw)        # or the old bytes would be shown
        self.assertEqual(R.node_response_code(new), 'code()')
        self.assertEqual(new.resp_headers.get('X-Keep'), 'y')
        self.assertNotIn('Content-Encoding', new.resp_headers)
        self.assertNotIn('Content-Length', new.resp_headers)
        self.assertTrue(new.edited)
        self.assertEqual(new.title, src.title)   # body only; the (N) tag marks it
        self.assertEqual(src.resp_body, '')    # the original is untouched


@unittest.skipIf(_root is None, 'no display')
class Popup(unittest.TestCase):
    def setUp(self):
        self.saved = []
        self.win = R.DeobfuscatorDialog(_root, OBF, node(), self.saved.append)
        self.addCleanup(settle)
        self.addCleanup(lambda: self.win.winfo_exists() and self.win.destroy())

    def _wait(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            self.win.update()
            if self.win.notes_txt.get('1.0', 'end-1c') != 'Working…':
                return
            time.sleep(0.01)
        self.fail('no result')

    def _deobfuscate(self, label=None):
        if label:
            self.win.kind_var.set(label)
        self.win.run_btn.invoke()
        self._wait()

    def test_does_not_run_on_open(self):
        with mock.patch.object(R, 'deobfuscate') as engine:
            win = R.DeobfuscatorDialog(_root, OBF, node())
            self.addCleanup(win.destroy)
            time.sleep(0.05)
            win.update()
        engine.assert_not_called()
        self.assertEqual(win.output_txt.get('1.0', 'end-1c'), '')
        self.assertIn(OBF, win.input_txt.get('1.0', 'end'))
        self.assertEqual(win.status.state, '')

    def test_options_menu_has_a_view_section(self):
        # The default settings, not the ones saved on this machine.
        with mock.patch.object(R, 'load_settings',
                               lambda: dict(R.DEFAULT_SETTINGS)):
            rows = [t for t, _c in self.win._opt_btn._sm_items()]
        for want in ('Reset view', '☑ Show media', '☑ Decompress bodies',
                     '☑ Pretty-print bodies'):
            self.assertIn(want, rows)
        self.assertFalse(any('CRLF' in r for r in rows))

    def test_vertical_sash_does_not_cross_the_labels(self):
        import time as _t
        end = _t.time() + 0.4
        while _t.time() < end:
            self.win.update()
            _t.sleep(0.01)

        def walk(w, want, out):
            for c in w.winfo_children():
                if isinstance(c, want):
                    out.append(c)
                walk(c, want, out)
            return out

        def under(w, anc):
            while w is not None:
                if w is anc:
                    return True
                w = w.master
            return False
        split = next(p for p in walk(self.win, tk.PanedWindow, [])
                     if str(p.cget('orient')) == 'horizontal')
        labels = [l for l in walk(self.win, tk.Label, [])
                  if str(l.cget('text')) in ('Input', 'Deobfuscated')
                  and not under(l, split)]
        self.assertEqual(len(labels), 2)          # labels live ABOVE the split
        self.assertLessEqual(max(l.winfo_rooty() + l.winfo_height()
                                 for l in labels), split.winfo_rooty() + 2)

    def test_dropdown_sits_left_of_the_button_and_lists_every_type(self):
        self.win.update()
        xs = [w.winfo_x() for w in (self.win.kind_btn, self.win.progress,
                                    self.win.status, self.win.identify_btn)]
        self.assertEqual(xs, sorted(xs))
        self.assertGreater(self.win.run_btn.winfo_rooty(),
                           self.win.notes_txt.winfo_rooty())
        self.assertEqual(self.win.kind_btn._dd_options,
                         [label for _k, label in R.DEOB_KINDS])
        self.assertGreaterEqual(len(R.DEOB_KINDS), 12)
        self.assertEqual(self.win.kind_var.get(), 'Auto-detect')

    def test_dropdown_shows_every_type_without_scrolling(self):
        self.win.update()
        self.win.kind_btn.invoke()
        self.addCleanup(lambda: R._pick_pop and R._pick_pop.destroy())
        top = R._pick_pop
        lb = next(c for f in top.winfo_children() for c in f.winfo_children())
        self.assertEqual(int(lb.cget('height')), len(R.DEOB_KINDS))

    def _identify(self, code):
        self.win.input_txt.set_content(code)
        self.win.identify_btn.invoke()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            self.win.update()
            if self.win.notes_txt.get('1.0', 'end-1c') != 'Identifying…':
                return
            time.sleep(0.01)
        self.fail('no result')

    def test_identify_selects_the_type_without_deobfuscating(self):
        self._identify(OBF)
        self.assertEqual(self.win.kind_var.get(), 'Obfuscator.io (string array)')
        self.assertEqual(self.win.status.state, 'success')
        self.assertEqual(self.win.output_txt.get('1.0', 'end-1c'), '')

    def test_identify_nothing_is_red(self):
        self._identify('function f(a) { return a; }')
        self.assertEqual(self.win.status.state, 'fail')

    def test_picking_a_type_does_not_run_it(self):
        with mock.patch.object(R, 'deobfuscate') as engine:
            self.win.kind_var.set('ROT13')
            self.win.update()
        engine.assert_not_called()

    def test_the_chosen_type_is_what_runs(self):
        self.win.input_txt.set_content('uryyb')
        self._deobfuscate('ROT13')
        self.assertIn('hello', self.win.output_txt.get('1.0', 'end'))

    def test_wrong_type_shows_the_red_status(self):
        self._deobfuscate('JSFuck')
        self.assertEqual(self.win.status.state, 'fail')
        self.assertIn('No JSFuck found', self.win.notes_txt.get('1.0', 'end'))

    def test_options_menu_rows(self):
        labels = [t for t, _c in self.win._opt_btn._sm_items()]
        self.assertIn('Save in Site Structure', labels)
        self.assertIn(R.divider('Save'), labels)
        for gone in ('Deobfuscate', 'Copy output', 'Save output…', R.divider('Output'),
                     R.divider('Deobfuscate')):
            self.assertNotIn(gone, labels)

    def test_send_to_graph(self):
        self._deobfuscate()
        rows = dict(self.win._opt_btn._sm_items())
        rows['Save in Site Structure']()
        self.assertEqual(len(self.saved), 1)
        self.assertIn("f('y')", self.saved[0].resp_body)
        self.assertEqual(self.saved[0].url, H + '/a.js')
        self.assertTrue(self.saved[0].edited)

    def test_send_to_graph_before_running_warns(self):
        with mock.patch.object(R.messagebox, 'showwarning') as warn:
            self.win._send_to_graph()
        self.assertEqual(warn.call_count, 1)
        self.assertEqual(self.saved, [])

    def test_send_to_graph_without_a_callback_warns(self):
        self._deobfuscate()
        self.win.on_save = None
        with mock.patch.object(R.messagebox, 'showwarning') as warn:
            self.win._send_to_graph()
        self.assertEqual(warn.call_count, 1)

    def test_shows_the_result(self):
        self._deobfuscate()
        self.assertIn("f('y')", self.win.output_txt.get('1.0', 'end'))
        self.assertIn('Decoded 1 string', self.win.notes_txt.get('1.0', 'end'))
        self.assertEqual(self.win.status.state, 'success')
        self.assertIn(H + '/a.js', self.win.title())

    def test_input_keeps_the_original(self):
        self._deobfuscate()
        self.assertIn('_0xa', self.win.input_txt.get('1.0', 'end'))

    def test_rerun_uses_the_edited_input(self):
        self.win.input_txt.set_content('x=0x10;')
        self.win.run_btn.invoke()
        self._wait()
        self.assertIn('x=16', self.win.output_txt.get('1.0', 'end'))

    def test_output_box_is_read_only(self):
        self.assertTrue(getattr(self.win.output_txt, '_readonly', False))

    def test_a_crash_is_reported_not_raised(self):
        with mock.patch.object(R, 'deobfuscate', side_effect=RuntimeError('boom')):
            self.win.run_btn.invoke()
            self._wait()
        self.assertIn('boom', self.win.notes_txt.get('1.0', 'end'))
        self.assertEqual(self.win.status.state, 'fail')

    def test_a_stale_result_is_ignored(self):
        self._deobfuscate()
        self.win._run_id += 1
        self.win._show(self.win._run_id - 1, R.DeobResult('old', ['old']), None)
        self.assertNotIn('old', self.win.output_txt.get('1.0', 'end'))

    def test_closing_during_a_run_is_harmless(self):
        self.win.run_btn.invoke()
        self.win.destroy()
        time.sleep(0.05)
        _root.update()


if __name__ == '__main__':
    unittest.main()
