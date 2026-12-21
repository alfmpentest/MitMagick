"""WS Repeater (now the unified Repeater's WS mode) — Phase 1 (engine + dialog) and Phase 2 (History hook).

Engine (WSRepeaterSession, against a loopback ws:// / wss:// server):
  • custom handshake headers arrive; Sec-WebSocket-Extensions is never sent
    (no permessage-deflate) even when the user supplies it;
  • text (str) and binary (bytes, opcode='binary') send → masked on the wire,
    echo comes back with the agreed recv() keys; text is None for binary;
  • recv timeout → None (stream stays open); server Close → WS_CLOSED (by
    identity), is_open False; client close() → Close frame on the wire;
  • reconnect = new session with an edited header; rejected handshake →
    ok False + HTTP status (403).
Dialog (open_ws_repeater against the loopback server, Xvfb):
  • Connect → 'Connected (101)'; a received frame lands in the transcript;
    Send logs '→' and reaches the server; peer close flips status to Closed;
    a 403 shows 'Rejected (HTTP 403)'; message= prefills the composer.
Phase 2 (History "Send to WS Repeater"):
  • InterceptProxy.record_ws_handshake / ws_handshake: store/get, copies,
    unknown → {}, bounded 256 newest-wins; captured at a real upgrade;
  • _selected_is_ws, the WS-only menu row (Options ▾ == right-click),
    _ws_repeat_selected (captured headers → minimal fallback; text frames
    prefill the message, binary don't; non-WS / multi-select guarded).

Nothing is written to the user's settings; modal guards are stubbed."""
import base64
import hashlib
import os
import queue
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle
from test_ws_proxy import (GUID, WSClient, WSServer, _frame, _parse,
                           _read_head, _wait, HAVE_OPENSSL)

_root = _tk_root()


# ── loopback server: one thread per connection owns the socket (SSL-safe) ──
class _Srv:
    """Records each handshake head and every received frame. Text → echoes
    'echo:<x>' (text); binary → echoes the same bytes (binary); text
    'close-me' → sends a Close frame and ends. push(bytes) sends a text frame
    from the connection's own thread. reject=<code> answers the handshake with
    that HTTP status instead of 101."""

    def __init__(self, tls_ctx=None, reject=None):
        self.tls_ctx, self.reject = tls_ctx, reject
        self.heads, self.got, self.outq = [], [], queue.Queue()
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def url(self, path='/chat'):
        return '%s://127.0.0.1:%d%s' % ('wss' if self.tls_ctx else 'ws',
                                        self.port, path)

    def close(self):
        self.sock.close()

    def push(self, data):
        self.outq.put(data.encode() if isinstance(data, str) else data)

    def received(self):
        with self.lock:
            return list(self.got)

    def head_headers(self, i=-1):
        out = {}
        for ln in self.heads[i].split(b'\r\n')[1:]:
            if b':' in ln:
                k, v = ln.split(b':', 1)
                out[k.strip().decode().lower()] = v.strip().decode()
        return out

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        if self.tls_ctx:
            try:
                c = self.tls_ctx.wrap_socket(c, server_side=True)
            except Exception:
                return
        head = _read_head(c)
        with self.lock:
            self.heads.append(head)
        if self.reject:
            c.sendall(b'HTTP/1.1 %d Forbidden\r\nContent-Length: 0\r\n'
                      b'Connection: close\r\n\r\n' % self.reject)
            c.close()
            return
        key = ''
        for ln in head.split(b'\r\n'):
            if ln.lower().startswith(b'sec-websocket-key:'):
                key = ln.split(b':', 1)[1].strip().decode()
        acc = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest())
        c.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                  b'Connection: Upgrade\r\nSec-WebSocket-Accept: ' + acc
                  + b'\r\n\r\n')
        c.settimeout(0.02)
        buf = b''
        try:
            while True:
                try:
                    while True:
                        c.sendall(_frame(self.outq.get_nowait(), mask=False))
                except queue.Empty:
                    pass
                try:
                    d = c.recv(65536)
                except socket.timeout:
                    continue
                if not d:
                    return
                buf += d
                while True:
                    fr, used = _parse(buf)
                    if fr is None:
                        break
                    buf = buf[used:]
                    with self.lock:
                        self.got.append(fr)
                    op, pl = fr['opcode'], fr['payload']
                    if op == 0x8:
                        return
                    if op == 0x1 and pl == b'close-me':
                        c.sendall(_frame(b'\x03\xe8', opcode=0x8, mask=False))
                        return
                    if op == 0x1:
                        c.sendall(_frame(b'echo:' + pl, mask=False))
                    elif op == 0x2:
                        c.sendall(_frame(pl, opcode=0x2, mask=False))
        except OSError:
            return
        finally:
            try:
                c.close()
            except OSError:
                pass


_TLS = {}


def _tls_ctx():
    if 'ctx' not in _TLS:
        tmp = tempfile.mkdtemp()
        cert, key = os.path.join(tmp, 'c.pem'), os.path.join(tmp, 'k.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                        '-nodes', '-keyout', key, '-out', cert, '-days', '1',
                        '-subj', '/CN=127.0.0.1'], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        shutil.rmtree(tmp, True)
        _TLS['ctx'] = ctx
    return _TLS['ctx']


# ── Phase 1: engine ──────────────────────────────────────────────────────────
class _EngineMixin:
    tls = False
    KEYS = {'direction', 'opcode', 'opcode_name', 'fin', 'payload', 'text'}

    def setUp(self):
        # Never route the loopback session through Tor / a system proxy.
        for name in ('tor_enabled', 'use_system_proxy_enabled'):
            p = unittest.mock.patch.object(R, name, lambda: False, create=True)
            p.start()
            self.addCleanup(p.stop)
        self.srv = _Srv(_tls_ctx() if self.tls else None)
        self.addCleanup(self.srv.close)
        self.sessions = []

    def tearDown(self):
        for s in self.sessions:
            s.close()

    def _open(self, headers=None, srv=None):
        s = R.WSRepeaterSession((srv or self.srv).url(), headers=headers,
                                timeout=5.0)
        self.sessions.append(s)
        return s.connect()

    def test_custom_header_arrives_no_deflate(self):
        s = self._open({'X-Forwarded-For': '1.1.1.1', 'Cookie': 'a=1',
                        'Sec-WebSocket-Extensions': 'permessage-deflate'})
        self.assertIs(s.ok, True, s.result())
        self.assertEqual(s.status, 101)
        self.assertTrue(s.is_open())
        h = self.srv.head_headers()
        self.assertEqual(h.get('x-forwarded-for'), '1.1.1.1')
        self.assertEqual(h.get('cookie'), 'a=1')
        self.assertNotIn('sec-websocket-extensions', h)
        self.assertNotIn(b'deflate', self.srv.heads[-1].lower())
        self.assertEqual(h.get('sec-websocket-version'), '13')

    def test_text_send_echo(self):
        s = self._open()
        self.assertIs(s.send('héllo ✓'), True)
        fr = s.recv(timeout=3)
        self.assertIsInstance(fr, dict)
        self.assertEqual(set(fr), self.KEYS)
        self.assertEqual((fr['opcode'], fr['opcode_name'], fr['fin']),
                         (0x1, 'text', True))
        self.assertEqual(fr['payload'], 'echo:héllo ✓'.encode())
        self.assertEqual(fr['text'], 'echo:héllo ✓')
        got = self.srv.received()[0]
        self.assertTrue(got['masked'], 'client frame not masked')
        self.assertEqual((got['opcode'], got['payload']),
                         (0x1, 'héllo ✓'.encode()))

    def test_binary_send_echo(self):
        s = self._open()
        data = b'\x00\xff\x10binary'
        self.assertIs(s.send(data, opcode='binary'), True)
        fr = s.recv(timeout=3)
        self.assertEqual(set(fr), self.KEYS)
        self.assertEqual(fr['opcode'], 0x2)
        self.assertEqual(fr['opcode_name'], 'binary')
        self.assertEqual(fr['payload'], data)
        self.assertIsNone(fr['text'])
        self.assertEqual(self.srv.received()[0]['opcode'], 0x2)

    def test_recv_timeout_returns_none(self):
        s = self._open()
        t0 = time.time()
        self.assertIsNone(s.recv(timeout=0.3))
        self.assertLess(time.time() - t0, 2)
        self.assertTrue(s.is_open())
        s.send('still')                                 # stream still usable
        self.assertEqual(s.recv(timeout=3)['text'], 'echo:still')

    def test_server_close_returns_sentinel(self):
        s = self._open()
        s.send('close-me')
        self.assertIs(s.recv(timeout=3), R.WS_CLOSED)
        self.assertFalse(s.is_open())
        self.assertIs(s.recv(timeout=0.2), R.WS_CLOSED)
        self.assertIs(s.send('x'), False)

    def test_client_close(self):
        s = self._open()
        s.close()
        self.assertFalse(s.is_open())
        self.assertIs(s.recv(timeout=0.2), R.WS_CLOSED)
        self.assertTrue(_wait(lambda: any(f['opcode'] == 0x8
                                          for f in self.srv.received()), 3))
        s.close()                                       # idempotent

    def test_reconnect_with_edited_header(self):
        s1 = self._open({'X-Forwarded-For': '1.1.1.1'})
        self.assertTrue(s1.ok)
        s1.close()
        s2 = self._open({'X-Forwarded-For': '9.9.9.9'})
        self.assertTrue(s2.ok)
        self.assertEqual(len(self.srv.heads), 2)
        self.assertEqual(self.srv.head_headers(0)['x-forwarded-for'], '1.1.1.1')
        self.assertEqual(self.srv.head_headers(1)['x-forwarded-for'], '9.9.9.9')
        s2.send('again')
        self.assertEqual(s2.recv(timeout=3)['text'], 'echo:again')

    def test_rejected_handshake(self):
        bad = _Srv(_tls_ctx() if self.tls else None, reject=403)
        self.addCleanup(bad.close)
        s = self._open({'X-Forwarded-For': '6.6.6.6'}, srv=bad)
        self.assertIs(s.ok, False)
        self.assertEqual(s.status, 403)
        self.assertFalse(s.is_open())
        self.assertEqual(s.result()['status'], 403)
        self.assertIs(s.result()['ok'], False)
        self.assertIs(s.recv(timeout=0.2), R.WS_CLOSED)


class TestEnginePlain(_EngineMixin, unittest.TestCase):
    tls = False


@unittest.skipUnless(HAVE_OPENSSL, 'openssl needed for the test certificate')
class TestEngineSecure(_EngineMixin, unittest.TestCase):
    tls = True


# ── Phase 1: dialog ──────────────────────────────────────────────────────────
@unittest.skipIf(_root is None, 'no display for Tk')
class TestDialog(unittest.TestCase):
    def setUp(self):
        for name in ('tor_enabled', 'use_system_proxy_enabled'):
            p = unittest.mock.patch.object(R, name, lambda: False, create=True)
            p.start()
            self.addCleanup(p.stop)
        self.srv = _Srv()
        self.addCleanup(self.srv.close)
        self.dlg = None

    def tearDown(self):
        if self.dlg is not None:
            try:
                self.dlg._on_close()
            except tk.TclError:
                pass
        settle()

    def _pump(self, cond, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            self.dlg.update()
            if cond():
                return True
            time.sleep(0.02)
        return cond()

    def _status(self):
        return str(self.dlg.status_lbl.cget('text'))

    def _log(self):
        return self.dlg.transcript.get('1.0', 'end-1c')

    def _open(self, srv=None, **kw):
        self.dlg = R.open_ws_repeater(_root, url=(srv or self.srv).url(), **kw)
        self.assertIsInstance(self.dlg, R.RepeaterDialog)
        return self.dlg

    def _connect(self):
        self.dlg._connect()
        self.assertTrue(self._pump(lambda: self._status().startswith(
            'Connected')), self._status())

    def test_connect_send_recv_close(self):
        d = self._open(headers={'X-Forwarded-For': '1.1.1.1'})
        self.assertEqual(str(d.send_btn.cget('state')), 'disabled')
        self._connect()
        self.assertEqual(self.srv.head_headers().get('x-forwarded-for'),
                         '1.1.1.1')
        self.assertEqual(str(d.send_btn.cget('state')), 'normal')
        self.assertEqual(str(d.connect_btn.cget('text')), 'Reconnect')
        # Server-initiated frame lands in the transcript.
        self.srv.push('server-hello')
        self.assertTrue(self._pump(lambda: '← text (12) server-hello'
                                   in self._log()), self._log())
        # Send logs '→' and reaches the server; the echo is logged '←'.
        d.msg_txt.insert('1.0', 'hi ✓')
        d._send_ws()
        self.assertIn('→ text (%d) hi ✓' % len('hi ✓'.encode()), self._log())
        self.assertTrue(_wait(lambda: any(f['payload'] == 'hi ✓'.encode()
                                          for f in self.srv.received()), 3))
        self.assertTrue(self._pump(lambda: 'echo:hi ✓' in self._log()))
        # Peer close (WS_CLOSED) flips the status to Closed.
        d.msg_txt.delete('1.0', 'end')
        d.msg_txt.insert('1.0', 'close-me')
        d._send_ws()
        self.assertTrue(self._pump(lambda: self._status().startswith('Closed')),
                        self._status())
        self.assertEqual(str(d.send_btn.cget('state')), 'disabled')
        self.assertIsNone(d._session)

    def test_peer_close_closes_session_once(self):
        """Leak fix: a peer close closes the engine socket exactly once (no
        ResourceWarning), and a later dialog close doesn't close it again."""
        import gc
        import warnings
        d = self._open()
        self._connect()
        sess = d._session
        calls = []
        real_close = sess.close
        sess.close = lambda: (calls.append(1), real_close())
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always', ResourceWarning)
            d.msg_txt.insert('1.0', 'close-me')
            d._send_ws()
            self.assertTrue(self._pump(lambda: self._status().startswith(
                'Closed')), self._status())
            self.assertTrue(_wait(lambda: calls, 3), 'session not closed')
            self.assertIsNone(sess._sock)                # transport torn down
            d._on_close()                                # dialog teardown
            self.dlg = None
            time.sleep(0.2)
            del sess, real_close
            gc.collect()
        self.assertEqual(len(calls), 1, 'double close')
        leaks = [w for w in caught if issubclass(w.category, ResourceWarning)
                 and 'socket' in str(w.message)]
        self.assertEqual(leaks, [], [str(w.message) for w in leaks])

    def test_binary_send_logs_hex(self):
        d = self._open()
        self._connect()
        d._binary_var.set(True)
        d.msg_txt.insert('1.0', '48 69')
        d._send_ws()
        self.assertTrue(_wait(lambda: any(f['opcode'] == 0x2 and
                                          f['payload'] == b'Hi'
                                          for f in self.srv.received()), 3))
        self.assertTrue(self._pump(lambda: self._log().count('binary (2)') >= 2),
                        self._log())                     # sent + echoed

    def test_rejected_status(self):
        bad = _Srv(reject=403)
        self.addCleanup(bad.close)
        d = self._open(srv=bad)
        d._connect()
        self.assertTrue(self._pump(lambda: 'Rejected (HTTP 403)'
                                   in self._status()), self._status())
        self.assertEqual(str(d.send_btn.cget('state')), 'disabled')

    def test_message_prefill_and_default(self):
        d = self._open(message='{"op":"hi"}')
        self.assertEqual(d.msg_txt.get('1.0', 'end-1c'), '{"op":"hi"}')
        d._on_close()
        self.dlg = R.open_ws_repeater(_root, url='ws://x/')   # no message=
        self.assertIsNot(self.dlg, d)                     # fresh after close
        self.assertEqual(self.dlg.msg_txt.get('1.0', 'end-1c'), '')
        self.assertEqual(self.dlg.url_var.get(), 'ws://x/')


# ── Phase 2: handshake capture on the controller ─────────────────────────────
class TestHandshakeCapture(unittest.TestCase):
    def setUp(self):
        self.ctrl = R.InterceptProxy(port=0, ui_call=lambda fn: fn())

    def test_store_get_unknown(self):
        self.ctrl.record_ws_handshake('wss://a/ws', {'Cookie': 'a=1'})
        self.assertEqual(self.ctrl.ws_handshake('wss://a/ws'), {'Cookie': 'a=1'})
        self.assertEqual(self.ctrl.ws_handshake('wss://nope/ws'), {})

    def test_copy_semantics(self):
        src = {'Cookie': 'a=1'}
        self.ctrl.record_ws_handshake('ws://a/', src)
        src['Cookie'] = 'changed'                       # caller's dict later
        got = self.ctrl.ws_handshake('ws://a/')
        got['Cookie'] = 'mutated'                       # returned copy
        self.assertEqual(self.ctrl.ws_handshake('ws://a/'), {'Cookie': 'a=1'})
        self.assertEqual(self.ctrl.ws_handshake('ws://none/'), {})
        self.ctrl.ws_handshake('ws://none/')['x'] = 1   # unknown → fresh {}
        self.assertEqual(self.ctrl.ws_handshake('ws://none/'), {})

    def test_bounded_newest_wins(self):
        rec = self.ctrl.record_ws_handshake
        for i in range(256):
            rec('ws://h/%d' % i, {'n': str(i)})
        rec('ws://h/0', {'n': 'new'})                   # refresh → most recent
        rec('ws://h/256', {'n': '256'})                 # 257th → evict oldest
        self.assertEqual(len(self.ctrl._ws_handshakes), 256)
        self.assertEqual(self.ctrl.ws_handshake('ws://h/1'), {})   # evicted
        self.assertEqual(self.ctrl.ws_handshake('ws://h/0'), {'n': 'new'})
        self.assertEqual(self.ctrl.ws_handshake('ws://h/256'), {'n': '256'})
        self.assertEqual(self.ctrl.ws_handshake('ws://h/2'), {'n': '2'})

    def test_captured_at_real_upgrade(self):
        log = []
        proxy = R.InterceptProxy(port=0, on_ws=log.append,
                                 ui_call=lambda fn: fn())
        self.assertTrue(proxy.start_any())
        srv = WSServer()
        try:
            cli = WSClient(proxy.port, srv.port,
                           extra='X-Forwarded-For: 7.7.7.7\r\n')
            self.assertIn(b' 101 ', cli.status_line)
            cli.send('hi')
            self.assertIsNotNone(cli.recv())
            self.assertTrue(_wait(lambda: log))
            url = log[0]['url']                         # the History row's url
            hs = proxy.ws_handshake(url)
            low = {k.lower(): v for k, v in hs.items()}
            self.assertEqual(low.get('x-forwarded-for'), '7.7.7.7', hs)
            self.assertIn('sec-websocket-key', low)
            cli.close()
        finally:
            srv.close()
            proxy.stop()


# ── Phase 2: History "Send to WS Repeater" ───────────────────────────────────
def _rec(i, method, url, req_body='', resp_body=''):
    return {'id': i, 'source': 'proxy', 'method': method, 'url': url,
            'status': None, 'reason': '', 'req_size': 0, 'resp_size': 0,
            'req_headers': {}, 'resp_headers': {}, 'req_head': '',
            'req_body': req_body, 'resp_head': '', 'resp_body': resp_body,
            'tags': [], 'note': '', 'flag': ''}


@unittest.skipIf(_root is None, 'no display for Tk')
class TestHistoryHook(unittest.TestCase):
    WS_URL = 'wss://chat.test:8443/socket?room=1'

    def setUp(self):
        self.ctrl = R.InterceptProxy(port=0, ui_call=lambda fn: fn())
        hist = [
            _rec(1, 'WS→', self.WS_URL, req_body='{"msg":"hi ✓"}'),
            _rec(2, 'WS←', self.WS_URL,
                 resp_body='[binary 3 bytes] 00 ff 10'),
            _rec(3, 'GET', 'https://chat.test/'),
            _rec(4, 'SSE←', 'https://chat.test/events', resp_body='data: x'),
            _rec(5, 'WS←', 'ws://plain.test/ws', resp_body='pong'),
        ]
        self.panel = types.SimpleNamespace(
            history=hist, _history_win=None, controller=self.ctrl,
            _import_har=lambda: None, _export_har=lambda: None,
            on_repeat_node=None)
        self.win = R.ProxyHistoryDialog(_root, self.panel)
        self.win.update()
        self.opened = unittest.mock.Mock()
        self.warn = unittest.mock.Mock()
        self.info = unittest.mock.Mock()
        for target, attr, new in ((R, 'open_ws_repeater', self.opened),
                                  (R, 'warn_unavailable', self.warn),
                                  (R.messagebox, 'showinfo', self.info)):
            p = unittest.mock.patch.object(target, attr, new)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.win.destroy()
        settle()

    def _select(self, *ids):
        ids = [str(i) for i in ids]
        self.win.tree.selection_set(ids)
        self.win.tree.focus(ids[0])

    def _labels(self, include_view=True):
        return [r[0] for r in self.win._history_options(include_view)]

    def test_selected_is_ws(self):
        for rid, want in ((1, True), (2, True), (3, False), (4, False),
                          (5, True)):
            self._select(rid)
            self.assertIs(self.win._selected_is_ws(), want, rid)

    def test_menu_row_only_on_ws_rows(self):
        http_only = ['Send to Fuzzer', 'Save in Site Structure', 'Send to Deobfuscator',
                     'Send to Disassembler']
        for rid, ws in ((1, True), (2, True), (3, False), (4, False)):
            self._select(rid)
            for view in (True, False):               # Options ▾ / right-click
                labels = self._labels(view)
                self.assertEqual(labels.count('Send to Repeater'), 1, rid)
                self.assertNotIn('Send to WS Repeater', labels)
                for item in http_only:
                    self.assertEqual(item in labels, not ws, (rid, item))
            self.assertIn('Send to Repeater',
                          [r[0] for r in self.win._opt_btn._sm_items()])

    def test_menu_row_invokes_hook(self):
        self._select(1)
        cb = dict(self.win._history_options())['Send to Repeater']
        cb()
        self.opened.assert_called_once()

    def test_text_row_captured_headers_and_prefill(self):
        cap = {'Host': 'chat.test:8443', 'Cookie': 'sid=abc',
               'X-Forwarded-For': '1.1.1.1'}
        self.ctrl.record_ws_handshake(self.WS_URL, cap)
        self._select(1)
        self.win._repeat_selected()
        self.opened.assert_called_once()
        args, kw = self.opened.call_args
        self.assertIs(args[0], self.win.winfo_toplevel())
        self.assertEqual(kw['url'], self.WS_URL)
        self.assertEqual(kw['headers'], cap)
        self.assertEqual(kw['message'], '{"msg":"hi ✓"}')

    def test_minimal_fallback_when_not_captured(self):
        self._select(1)
        self.win._repeat_selected()
        kw = self.opened.call_args[1]
        self.assertEqual(kw['headers'], {'Host': 'chat.test:8443',
                                         'Origin': 'https://chat.test:8443'})
        self.opened.reset_mock()
        self._select(5)                               # ws:// → http origin
        self.win._repeat_selected()
        kw = self.opened.call_args[1]
        self.assertEqual(kw['headers'], {'Host': 'plain.test',
                                         'Origin': 'http://plain.test'})
        self.assertEqual(kw['message'], 'pong')       # ← text frame prefilled

    def test_binary_row_no_prefill(self):
        self._select(2)
        self.win._repeat_selected()
        kw = self.opened.call_args[1]
        self.assertEqual(kw['message'], '')
        self.assertEqual(kw['url'], self.WS_URL)

    def test_non_ws_row_goes_http(self):
        nodes = []
        self.panel.on_repeat_node = nodes.append
        for rid in (3, 4):                            # GET, SSE → HTTP mode
            self._select(rid)
            self.win._repeat_selected()
        self.opened.assert_not_called()
        self.assertEqual([n.req_url or n.url for n in nodes],
                         ['https://chat.test/', 'https://chat.test/events'])

    def test_no_selection_guarded(self):
        self.win.tree.selection_set([])
        self.win._repeat_selected()
        self.opened.assert_not_called()
        self.warn.assert_called_once()

    def test_multi_select_guarded(self):
        self._select(1, 2)
        self.win._repeat_selected()
        self.opened.assert_not_called()
        self.info.assert_called_once()
        self.assertIn('Send to Repeater', self.info.call_args[0][1])


if __name__ == '__main__':
    unittest.main()
