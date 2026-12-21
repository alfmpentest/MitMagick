"""Unified Repeater (HTTP + WebSocket in ONE reused window):

  1. single window: open_repeater / open_ws_repeater / inspector.repeater all
     return the same window; close clears the singleton; next open is new.
  2. mode switch swaps the body in place; leaving WS tears down drain+session.
  3. dirty confirm: clean → silent; edited HTTP / live WS → askyesno, deny keeps,
     allow switches; titles 'Repeater — <url>' / 'Repeater — WS — <url>'.
  4. History WS row → real window in WS mode (url, captured handshake, text
     prefill); RequestEditorDialog alias.
  5. app.export_har passes ws_handshakes from controller.ws_handshake(url).
WS connect/send/transcript/close + leak fix live in test_wsrepeater."""
import json
import os
import tempfile
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _node(url='http://h.test/up'):
    return R.ProxyHistoryDialog._node_from_record(
        {'method': 'POST', 'url': url, 'req_headers': {'Host': 'h.test'},
         'req_body': 'a=1', 'status': 200, 'reason': 'OK',
         'resp_headers': {}, 'resp_body': ''})


@unittest.skipIf(_root is None, 'no display for Tk')
class _Base(unittest.TestCase):
    def setUp(self):
        self.ask = unittest.mock.Mock(return_value=True)
        p = unittest.mock.patch.object(R.messagebox, 'askyesno', self.ask)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        w = R._REPEATER_WIN
        if w is not None:
            try:
                w._on_close()
            except tk.TclError:
                pass
        settle()


class SingleWindow(_Base):
    def test_reuse_and_close(self):
        w1 = R.open_ws_repeater(_root, url='ws://a.test/ws')
        w2 = R.open_ws_repeater(_root, url='ws://b.test/ws')
        w3 = R.open_repeater(_root, _node())
        w4 = R.inspector.repeater(_root, _node())       # Node-Inspector path
        self.assertIsInstance(w1, R.RepeaterDialog)
        self.assertTrue(w1 is w2 is w3 is w4)
        self.assertIs(R._REPEATER_WIN, w1)
        w1._on_close()
        self.assertIsNone(R._REPEATER_WIN)
        w5 = R.open_repeater(_root, _node())
        self.assertIsNot(w5, w1)
        self.assertTrue(w5.winfo_exists())

    def test_alias(self):
        self.assertIs(R.RequestEditorDialog, R.RepeaterDialog)
        d = R.RequestEditorDialog(_root, _node())
        try:
            self.assertEqual(d._mode, 'http')
        finally:
            d._on_close()


class ModeSwitch(_Base):
    def test_http_to_ws_and_back(self):
        w = R.open_repeater(_root, _node())
        self.assertEqual((w._mode, str(w.title())),
                         ('http', 'Repeater — http://h.test/up'))
        req = w.req_txt
        w = R.open_ws_repeater(_root, url='ws://a.test/ws', message='hi')
        self.assertEqual(w._mode, 'ws')
        self.assertEqual(str(w.title()), 'Repeater — WS — ws://a.test/ws')
        self.assertFalse(req.winfo_exists())             # old body gone
        self.assertEqual(w.url_var.get(), 'ws://a.test/ws')
        self.assertIsNotNone(w._drain_id)
        sess = unittest.mock.Mock()
        w._session = sess                                # a live WS session
        self.ask.return_value = True
        R.open_repeater(_root, _node('http://h.test/two'))
        self.assertEqual(w._mode, 'http')
        self.assertIsNone(w._drain_id)
        self.assertFalse(w._ws_active)
        self.assertIsNone(w._session)
        self.assertTrue(self._waited(sess), 'WS session not closed on switch')
        self.assertEqual(str(w.title()), 'Repeater — http://h.test/two')

    def _waited(self, sess):
        import time
        end = time.time() + 2
        while time.time() < end and not sess.close.called:
            time.sleep(0.02)
        return sess.close.called


class DirtyConfirm(_Base):
    def test_clean_switch_is_silent(self):
        R.open_repeater(_root, _node())
        R.open_ws_repeater(_root, url='ws://a.test/ws')
        R.open_repeater(_root, _node())
        self.ask.assert_not_called()

    def test_edited_http_asks(self):
        w = R.open_repeater(_root, _node())
        w.req_txt.insert('end', '\nX-Edit: 1')
        self.assertTrue(w._is_dirty())
        self.ask.return_value = False                    # deny → keep
        R.open_ws_repeater(_root, url='ws://a.test/ws')
        self.ask.assert_called_once()
        self.assertEqual(w._mode, 'http')
        self.assertIn('X-Edit: 1', w.req_txt.get('1.0', 'end-1c'))
        self.ask.return_value = True                     # allow → switch
        R.open_ws_repeater(_root, url='ws://a.test/ws')
        self.assertEqual(w._mode, 'ws')

    def test_prefilled_unedited_ws_reuse_is_silent(self):
        w = R.open_ws_repeater(_root, url='ws://a.test/ws',
                               headers={'Cookie': 'a=1'}, message='frame-1')
        self.assertFalse(w._is_dirty())
        R.open_ws_repeater(_root, url='ws://a.test/ws', message='frame-2')
        self.ask.assert_not_called()
        self.assertEqual(w.msg_txt.get('1.0', 'end-1c'), 'frame-2')

    def test_edited_message_or_handshake_asks(self):
        for edit in ('msg', 'hs'):
            self.ask.reset_mock()
            w = R.open_ws_repeater(_root, url='ws://a.test/ws',
                                   headers={'Cookie': 'a=1'}, message='frame')
            box = w.msg_txt if edit == 'msg' else w.hs_txt
            box.insert('end', '\nX-Edit: 1')
            self.assertTrue(w._is_dirty(), edit)
            self.ask.return_value = False
            R.open_ws_repeater(_root, url='ws://b.test/ws', message='other')
            self.ask.assert_called_once()
            self.assertEqual(w.url_var.get(), 'ws://a.test/ws', edit)  # kept
            w._on_close()

    def test_live_ws_asks(self):
        w = R.open_ws_repeater(_root, url='ws://a.test/ws')
        self.assertFalse(w._is_dirty())
        w._session = unittest.mock.Mock()
        self.ask.return_value = False
        R.open_repeater(_root, _node())
        self.assertEqual(w._mode, 'ws')
        self.assertEqual(self.ask.call_count, 1)


class HistoryToRealWindow(_Base):
    def test_ws_row_loads_ws_mode(self):
        ctrl = R.InterceptProxy(port=0, ui_call=lambda fn: fn())
        url = 'wss://chat.test/socket'
        ctrl.record_ws_handshake(url, {'Host': 'chat.test', 'Cookie': 'sid=1'})
        rec = {'id': 1, 'source': 'proxy', 'method': 'WS→', 'url': url,
               'status': None, 'reason': 'text', 'req_size': 0, 'resp_size': 0,
               'req_headers': {}, 'resp_headers': {}, 'req_head': '',
               'req_body': '{"m":1}', 'resp_head': '', 'resp_body': '',
               'tags': [], 'note': '', 'flag': ''}
        panel = types.SimpleNamespace(
            history=[rec], _history_win=None, controller=ctrl,
            _import_har=lambda: None, _export_har=lambda: None,
            on_repeat_node=None)
        win = R.ProxyHistoryDialog(_root, panel)
        try:
            win.update()
            win.tree.selection_set(['1'])
            win.tree.focus('1')
            win._repeat_selected()
            w = R._REPEATER_WIN
            self.assertIsNotNone(w)
            self.assertEqual(w._mode, 'ws')
            self.assertEqual(w.url_var.get(), url)
            hs = w.hs_txt.get('1.0', 'end-1c')
            self.assertIn('Cookie: sid=1', hs)
            self.assertEqual(w.msg_txt.get('1.0', 'end-1c'), '{"m":1}')
        finally:
            win.destroy()


class WSOptionsMenu(_Base):
    HS = {'Host': 'chat.test', 'Origin': 'https://chat.test',
          'X-Forwarded-For': '1.1.1.1', 'Cookie': 'sid=1'}

    def _open(self, headers=None):
        return R.open_ws_repeater(_root, url='wss://chat.test/socket',
                                  headers=self.HS if headers is None else headers)

    def _labels(self, w):
        return [r[0] for r in w._ws_codec_btn._sm_items()]

    def test_menu_items_and_rightclick(self):
        w = self._open()
        labels = self._labels(w)
        for item in ('Open in browser', 'Save in Site Structure', 'Send'):
            self.assertIn(item, labels)
        self.assertTrue(any('Binary (hex)' in str(l) for l in labels), labels)
        self.assertTrue(any('Encode' in str(l) or 'Decode' in str(l)
                            for l in labels), labels)       # base toolkit
        self.assertNotIn('Follow redirects', ' '.join(map(str, labels)))
        # Right-click is bound (at build time) on the WS boxes to the same menu.
        for box in (w.hs_txt, w.msg_txt, w.transcript, w._content):
            self.assertTrue(box.bind('<Button-3>'), box)

    def test_binary_toggle_in_menu_not_inline(self):
        w = self._open()
        found = []

        def walk(x):
            for ch in x.winfo_children():
                if isinstance(ch, tk.Checkbutton):
                    found.append(str(ch.cget('text')))
                walk(ch)
        walk(w)
        self.assertNotIn('Binary (hex)', found)              # inline gone
        row = next(r for r in w._ws_codec_btn._sm_items()
                   if 'Binary (hex)' in str(r[0]))
        with unittest.mock.patch.object(w._ws_codec_btn, 'open_menu'):
            row[1]()
            self.assertIs(w._binary_var.get(), True)
            row[1]()
            self.assertIs(w._binary_var.get(), False)
        self.assertIn('Send', str(w.send_btn.cget('text')))  # inline Send kept

    def test_menu_send_and_inline_send(self):
        w = self._open()
        sess = unittest.mock.Mock()
        sess.is_open.return_value = True
        sess.send.return_value = True
        w._session = sess
        w.msg_txt.insert('1.0', 'hi')
        w.send_btn.config(state='normal')
        w.send_btn.invoke()
        dict(w._ws_codec_btn._sm_items())['Send']()
        self.assertEqual([c.args[0] for c in sess.send.call_args_list],
                         ['hi', 'hi'])
        w._session = None

    def test_open_in_browser_origin(self):
        cases = [(self.HS, 'https://chat.test'),
                 ({'Host': 'chat.test', 'Referer': 'https://chat.test/room'},
                  'https://chat.test/room'),
                 ({'Host': 'chat.test'}, 'https://chat.test/')]
        for headers, want in cases:
            w = self._open(headers)
            hook = unittest.mock.Mock()
            w.on_open_browser = hook
            w._ws_open_browser()
            hook.assert_called_once_with(want)
            w._on_close()
        self.assertEqual(R.ws_origin_page('ws://plain.test:81/ws', {}),
                         'http://plain.test:81/')

    def test_send_to_graph(self):
        w = self._open()
        hook = unittest.mock.Mock()
        w.on_graph_add = hook
        w._ws_send_to_graph()
        node = hook.call_args[0][0]
        self.assertEqual((node.url, node.req_method, node.status_code),
                         ('wss://chat.test/socket', 'GET', 101))
        self.assertEqual(node.req_headers.get('X-Forwarded-For'), '1.1.1.1')
        self.assertTrue(node.edited)

    def test_hooks_wired_from_live_app(self):
        app = types.SimpleNamespace(_open_url_in_browser=unittest.mock.Mock(),
                                    _add_edited_node=unittest.mock.Mock())
        with unittest.mock.patch.object(R, '_LIVE_APP', app, create=True):
            w = self._open()
        self.assertIs(w.on_open_browser, app._open_url_in_browser)
        self.assertIs(w.on_graph_add, app._add_edited_node)

    def test_handshake_head_syntax(self):
        w = self._open()
        self.assertEqual(w.hs_txt._syn['role'], 'head')

    def test_http_mode_menu_unchanged(self):
        w = R.open_repeater(_root, _node())
        self.assertFalse(hasattr(w, '_ws_codec_btn')
                         and w._ws_codec_btn.winfo_exists())


class BrowserUrlFor(unittest.TestCase):
    def test_ws_resolves_to_origin(self):
        node = types.SimpleNamespace(req_headers={'Origin': 'https://chat.test'})
        f = R.app._browser_url_for
        self.assertEqual(f('wss://chat.test/socket', node), 'https://chat.test')
        self.assertEqual(f('ws://p.test/ws', types.SimpleNamespace()),
                         'http://p.test/')
        self.assertEqual(f('https://a.test/x', node), 'https://a.test/x')
        self.assertEqual(f('', node), '')


class ExportHarWiring(unittest.TestCase):
    def test_export_passes_ws_handshakes(self):
        url = 'wss://chat.test/socket'
        hist = [{'method': 'WS→', 'url': url, 'status': None, 'reason': 'text',
                 'req_headers': {}, 'resp_headers': {}, 'req_body': 'hi',
                 'resp_body': ''}]
        proxy = unittest.mock.Mock()
        proxy.ws_handshake.side_effect = (
            lambda u: {'Host': 'chat.test', 'X-Forwarded-For': '1.1.1.1'}
            if u == url else {})
        app = types.SimpleNamespace(
            proxy_panel=types.SimpleNamespace(history=hist), proxy=proxy,
            root=None, status=[], warnings=[])
        app._status = app.status.append
        # export_har serializes on a worker thread behind a ProgressPopup and
        # posts UI updates through ui_call: fake the popup, run the worker
        # right away and the UI calls inline.
        app.ui_call = lambda fn: fn()
        app._op_warn = lambda *a: app.warnings.append(a)

        class _SyncThread:
            def __init__(self, target=None, daemon=None, **_kw):
                self._target = target

            def start(self):
                self._target()
        fd, path = tempfile.mkstemp(suffix='.har')
        os.close(fd)
        self.addCleanup(os.remove, path)
        with unittest.mock.patch.object(R, 'ProgressPopup'), \
                unittest.mock.patch.object(R.threading, 'Thread', _SyncThread):
            R.app.export_har(app, path)
        self.assertEqual(app.warnings, [])
        proxy.ws_handshake.assert_called_with(url)
        with open(path, encoding='utf-8') as fh:
            har = json.load(fh)
        e = har['log']['entries'][0]
        hdr = {h['name']: h['value'] for h in e['request']['headers']}
        self.assertEqual(hdr.get('X-Forwarded-For'), '1.1.1.1')
        self.assertEqual(e['_webSocketMessages'][0]['data'], 'hi')


if __name__ == '__main__':
    unittest.main()
