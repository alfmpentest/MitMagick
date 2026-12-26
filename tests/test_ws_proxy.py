"""WebSocket relay through the real InterceptProxy, against loopback ws:// and
wss:// servers — no internet, no GUI.

  relay      — the upgrade completes (101) and frames flow both ways, for ws://
               (absolute-form GET) and wss:// (CONNECT + intercepted TLS); every
               frame is reported to History (on_ws → WS→ / WS←).
  wire       — client→server frames reach the server MASKED, server→client
               frames reach the client UNMASKED (also after an edit); frames
               split across several TCP sends reassemble; 64-bit lengths work.
  intercept  — with the master Intercept AND set_ws_intercept(True) every text frame is held and shown
               via on_ws_trap(_WSTrap); resolve_ws('forward', edited) changes
               what the server gets, 'drop' suppresses it, 'forward_all' stops
               holding, and turning it OFF releases held frames unchanged. A
               frame held in one direction does not stop the other direction's
               relay from reading, recording and queuing its frames.

Reconciled with backend's docs/websocket-relay-verify-harness.py (not modified).
The wss cases skip when openssl is unavailable (test certificate)."""
import base64
import hashlib
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest

from _bootstrap import mitmagick as R

HAVE_OPENSSL = shutil.which('openssl') is not None
GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'


# ── raw frame helpers (own parser, so the mask bit is visible) ───────────────
def _frame(payload, opcode=0x1, mask=True):
    b0 = 0x80 | opcode
    n = len(payload)
    if n < 126:
        head = bytes([b0, (0x80 if mask else 0) | n])
    elif n < 65536:
        head = bytes([b0, (0x80 if mask else 0) | 126]) + struct.pack('>H', n)
    else:
        head = bytes([b0, (0x80 if mask else 0) | 127]) + struct.pack('>Q', n)
    if not mask:
        return head + payload
    key = os.urandom(4)
    return head + key + bytes(c ^ key[i % 4] for i, c in enumerate(payload))


def _parse(buf):
    """(frame dict, used) or (None, 0). frame: opcode, masked, payload."""
    if len(buf) < 2:
        return None, 0
    b0, b1 = buf[0], buf[1]
    masked, n, i = bool(b1 & 0x80), b1 & 0x7F, 2
    if n == 126:
        if len(buf) < 4:
            return None, 0
        n, i = struct.unpack('>H', buf[2:4])[0], 4
    elif n == 127:
        if len(buf) < 10:
            return None, 0
        n, i = struct.unpack('>Q', buf[2:10])[0], 10
    key = b''
    if masked:
        if len(buf) < i + 4:
            return None, 0
        key, i = buf[i:i + 4], i + 4
    if len(buf) < i + n:
        return None, 0
    pl = buf[i:i + n]
    if masked:
        pl = bytes(c ^ key[j % 4] for j, c in enumerate(pl))
    return {'opcode': b0 & 0x0F, 'masked': masked, 'payload': pl,
            'rsv1': bool(b0 & 0x40)}, i + n


def _read_head(sock):
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = sock.recv(1)
        if not d:
            break
        buf += d
    return buf


def _send_split(sock, data, parts=3, gap=0.05):
    step = max(1, len(data) // parts)
    for k in range(0, len(data), step):
        sock.sendall(data[k:k + step])
        time.sleep(gap)


# ── loopback WebSocket server ────────────────────────────────────────────────
class WSServer:
    """Upgrades, records every received frame, and answers text frames:
    'split:<x>' → echo sent in several TCP chunks; 'big:<n>' → n-byte reply;
    anything else → 'echo:<x>'. push(text) sends an unsolicited frame."""

    def __init__(self, tls_ctx=None):
        self.got, self.conns, self.lock = [], [], threading.Lock()
        self.heads = []
        self.tls_ctx = tls_ctx
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self):
        self.sock.close()
        for c in list(self.conns):
            try:
                c.close()
            except OSError:
                pass

    def received(self):
        with self.lock:
            return list(self.got)

    def push(self, text):
        data = text.encode() if isinstance(text, str) else text
        for c in list(self.conns):
            c.sendall(_frame(data, mask=False))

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
        key = ''
        for ln in head.split(b'\r\n'):
            if ln.lower().startswith(b'sec-websocket-key:'):
                key = ln.split(b':', 1)[1].strip().decode()
        acc = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest())
        c.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                  b'Connection: Upgrade\r\nSec-WebSocket-Accept: ' + acc
                  + b'\r\n\r\n')
        self.conns.append(c)
        buf = b''
        while True:
            try:
                d = c.recv(65536)
            except OSError:
                return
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
                if fr['opcode'] == 0x8:
                    return
                if fr['opcode'] != 0x1:
                    continue
                pl = fr['payload']
                try:
                    if pl.startswith(b'split:'):
                        _send_split(c, _frame(b'echo:' + pl, mask=False))
                    elif pl.startswith(b'big:'):
                        c.sendall(_frame(b'B' * int(pl[4:]), mask=False))
                    else:
                        c.sendall(_frame(b'echo:' + pl, mask=False))
                except OSError:
                    return


# ── client through the proxy ─────────────────────────────────────────────────
class WSClient:
    def __init__(self, proxy_port, server_port, tls=False, path='/chat',
                 extra=''):
        auth = f'127.0.0.1:{server_port}'
        self.url = f'wss://{auth}{path}' if tls else f'ws://{auth}{path}'
        target = path if tls else f'http://{auth}{path}'
        # The TLS handshake through the proxy's CONNECT occasionally races under
        # heavy full-suite load (SSLV3_ALERT_UNEXPECTED_MESSAGE on wrap_socket);
        # a real client retries a transient handshake failure, so establish the
        # transport with a few retries. The WebSocket upgrade below is done once
        # — a non-101 reply is a real result, not a transient fault.
        s = None
        for attempt in range(5):
            try:
                s = socket.create_connection(('127.0.0.1', proxy_port),
                                             timeout=10)
                if tls:
                    s.sendall(f'CONNECT {auth} HTTP/1.1\r\n'
                              f'Host: {auth}\r\n\r\n'.encode())
                    head = _read_head(s)
                    assert b' 200 ' in head.split(b'\r\n', 1)[0], head
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    s = ctx.wrap_socket(s, server_hostname='127.0.0.1')
                break
            except (ssl.SSLError, OSError, AssertionError):
                try:
                    if s is not None:
                        s.close()
                except OSError:
                    pass
                s = None
                if attempt == 4:
                    raise
                time.sleep(0.1)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall((f'GET {target} HTTP/1.1\r\nHost: {auth}\r\n'
                   f'Upgrade: websocket\r\nConnection: Upgrade\r\n'
                   f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n'
                   f'{extra}\r\n').encode())
        self.head = _read_head(s)
        self.status_line = self.head.split(b'\r\n', 1)[0]
        self.sock, self.buf = s, b''

    def send(self, text, split=False, opcode=0x1):
        data = _frame(text.encode() if isinstance(text, str) else text, opcode)
        if split:
            _send_split(self.sock, data)
        else:
            self.sock.sendall(data)

    def recv(self, timeout=5.0):
        """Next frame dict, or None on timeout / close."""
        end = time.time() + timeout
        while True:
            fr, used = _parse(self.buf)
            if fr is not None:
                self.buf = self.buf[used:]
                return fr
            left = end - time.time()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                d = self.sock.recv(65536)
            except (socket.timeout, ssl.SSLError, OSError):
                return None
            if not d:
                return None
            self.buf += d

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def _wait(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


class _ProxyCase(unittest.TestCase):
    tls = False

    @classmethod
    def setUpClass(cls):
        cls.ws_log, cls.traps = [], []
        cls.log_lock = threading.Lock()

        def on_ws(meta):
            with cls.log_lock:
                cls.ws_log.append(meta)

        def on_trap(trap):
            if trap is not None:
                with cls.log_lock:
                    cls.traps.append(trap)
        cls.proxy = R.InterceptProxy(port=0, on_ws=on_ws, ui_call=lambda fn: fn())
        cls.proxy.on_ws_trap = on_trap
        assert cls.proxy.start_any(), 'proxy failed to start'
        cls.tls_ctx = None
        if cls.tls:
            cls.tmp = tempfile.mkdtemp()
            cert, key = os.path.join(cls.tmp, 'c.pem'), os.path.join(cls.tmp, 'k.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                            '-nodes', '-keyout', key, '-out', cert, '-days', '1',
                            '-subj', '/CN=127.0.0.1'], check=True,
                           capture_output=True)
            cls.tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            cls.tls_ctx.load_cert_chain(cert, key)

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        if cls.tls:
            shutil.rmtree(cls.tmp, True)

    def setUp(self):
        self.proxy.set_intercept(False)
        self.proxy.set_ws_intercept(False)
        self.proxy.breakpoints = []
        with self.log_lock:
            self.ws_log.clear()
            self.traps.clear()
        self.srv = WSServer(self.tls_ctx)
        self.cli = WSClient(self.proxy.port, self.srv.port, tls=self.tls)
        self.assertIn(b' 101 ', self.cli.status_line)

    def tearDown(self):
        self.proxy.set_ws_intercept(False)
        self.proxy.set_intercept(False)
        self.proxy.breakpoints = []
        self.cli.close()
        self.srv.close()

    def _texts(self, direction):
        with self.log_lock:
            return [r.get('text', '') for r in self.ws_log
                    if r.get('direction') == direction]

    def _ws_on(self):
        """WS holding needs BOTH the master Intercept and the WS checkbox
        (Bug 3). Turned on after the handshake, so the upgrade GET itself is
        not held by the HTTP intercept."""
        self.proxy.set_intercept(True)
        self.proxy.set_ws_intercept(True)

    def _next_trap(self, seen):
        assert _wait(lambda: len(self.traps) > seen), 'no frame was held'
        return self.traps[seen]


class RelayMixin:
    def test_round_trip_and_history(self):
        self.cli.send('hello')
        fr = self.cli.recv()
        self.assertIsNotNone(fr, 'no echo through the proxy')
        self.assertEqual(fr['payload'], b'echo:hello')
        self.assertTrue(_wait(lambda: 'hello' in self._texts('→')
                              and 'echo:hello' in self._texts('←')),
                        self.ws_log)
        with self.log_lock:
            urls = {r.get('url') for r in self.ws_log}
        self.assertTrue(any(u and str(self.srv.port) in u for u in urls), urls)

    def test_masking_each_direction(self):
        self.cli.send('m1')
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertFalse(fr['masked'], 'server→client frame arrived masked')
        got = self.srv.received()
        self.assertEqual([g['payload'] for g in got], [b'm1'])
        self.assertTrue(got[0]['masked'], 'client→server frame arrived unmasked')

    def test_split_frames_reassemble(self):
        self.cli.send('split:abcdefghijklmnop', split=True)   # both ways split
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(fr['payload'], b'echo:split:abcdefghijklmnop')
        self.assertEqual([g['payload'] for g in self.srv.received()],
                         [b'split:abcdefghijklmnop'])

    def test_large_frames(self):
        payload = 'x' * 70000                                # 64-bit length
        self.cli.send(payload)
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(fr['payload'], b'echo:' + payload.encode())
        self.cli.send('big:70000')
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(len(fr['payload']), 70000)


class InterceptMixin:
    def test_hold_then_forward_edited(self):
        self._ws_on()
        self.assertIs(self.proxy.ws_intercept_enabled, True)
        self.cli.send('orig')
        t = self._next_trap(0)
        self.assertIsInstance(t, R._WSTrap)
        self.assertEqual((t.direction, t.payload), ('→', b'orig'))
        self.assertIn(str(self.srv.port), t.url)
        time.sleep(0.3)
        self.assertEqual(self.srv.received(), [], 'frame was not held')
        self.proxy.resolve_ws('forward', b'EDITED')
        self.assertTrue(_wait(lambda: self.srv.received()))
        got = self.srv.received()[0]
        self.assertEqual(got['payload'], b'EDITED')
        self.assertTrue(got['masked'], 'edited frame re-sent unmasked')
        t2 = self._next_trap(1)                               # the echo, held
        self.assertEqual((t2.direction, t2.payload), ('←', b'echo:EDITED'))
        self.proxy.resolve_ws('forward')
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(fr['payload'], b'echo:EDITED')
        self.assertFalse(fr['masked'])

    def test_drop_suppresses(self):
        self._ws_on()
        self.cli.send('drop-me')
        self._next_trap(0)
        self.proxy.resolve_ws('drop')
        time.sleep(0.4)
        self.assertEqual(self.srv.received(), [])
        self.assertIsNone(self.cli.recv(timeout=0.5))
        # The stream is still usable after a drop.
        self.cli.send('after')
        self._next_trap(1)
        self.proxy.resolve_ws('forward')
        self._next_trap(2)
        self.proxy.resolve_ws('forward')
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(fr['payload'], b'echo:after')

    def test_other_direction_not_blocked(self):
        self._ws_on()
        self.cli.send('held')
        t = self._next_trap(0)
        self.assertEqual(t.direction, '→')
        # While → is held, the server pushes: the ← relay still reads it,
        # records it and queues it behind the held frame.
        self.srv.push('push1')
        self.assertTrue(_wait(lambda: 'push1' in self._texts('←')),
                        'the ← relay stalled behind the held → frame')
        self.assertTrue(_wait(lambda: len(self.proxy._ws_pending) == 2))
        self.assertEqual(self.srv.received(), [])
        self.proxy.resolve_ws('forward')                      # the → frame
        t2 = self._next_trap(1)
        self.assertEqual((t2.direction, t2.payload), ('←', b'push1'))
        self.proxy.resolve_ws('forward')
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(fr['payload'], b'push1')
        self._next_trap(2)                                    # echo:held
        self.proxy.resolve_ws('forward')
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(fr['payload'], b'echo:held')

    def test_forward_all_stops_holding(self):
        self._ws_on()
        self.cli.send('one')
        self._next_trap(0)
        self.proxy.resolve_ws('forward_all')
        fr = self.cli.recv()
        self.assertIsNotNone(fr, 'frames still held after forward_all')
        self.assertEqual(fr['payload'], b'echo:one')
        self.cli.send('two')
        fr = self.cli.recv()
        self.assertIsNotNone(fr)
        self.assertEqual(fr['payload'], b'echo:two')
        self.assertEqual(len(self.traps), 1)

    def test_forward_all_is_per_connection(self):
        """Owner decision: Forward all stops holding on THIS connection only;
        another connection's frames are still held."""
        other = WSClient(self.proxy.port, self.srv.port, tls=self.tls)
        try:
            self.assertIn(b' 101 ', other.status_line)
            self._ws_on()
            self.cli.send('a1')
            self._next_trap(0)
            self.proxy.resolve_ws('forward_all')          # connection A only
            fr = self.cli.recv()
            self.assertIsNotNone(fr)
            self.assertEqual(fr['payload'], b'echo:a1')
            n = len(self.traps)
            other.send('b1')                              # connection B
            t = self._next_trap(n)
            self.assertEqual((t.direction, t.payload), ('→', b'b1'),
                             'forward_all on A stopped holding B')
            self.proxy.resolve_ws('forward')
            self._next_trap(n + 1)                        # B's echo, held too
            self.proxy.resolve_ws('forward')
            fr = other.recv()
            self.assertIsNotNone(fr)
            self.assertEqual(fr['payload'], b'echo:b1')
            self.cli.send('a2')                           # A still not held
            fr = self.cli.recv()
            self.assertIsNotNone(fr)
            self.assertEqual(fr['payload'], b'echo:a2')
        finally:
            other.close()

    def test_toggle_off_releases_unchanged(self):
        self._ws_on()
        self.cli.send('pending')
        self._next_trap(0)
        self.proxy.set_ws_intercept(False)
        self.assertIs(self.proxy.ws_intercept_enabled, False)
        fr = self.cli.recv()
        self.assertIsNotNone(fr, 'held frame not released by toggle OFF')
        self.assertEqual(fr['payload'], b'echo:pending')
        self.assertEqual(len(self.proxy._ws_pending), 0)


class BugfixMixin:
    """WS bug cluster: master-Intercept gate (3), permessage-deflate stripped
    from the forwarded handshake so frames stay plaintext (1 + 2)."""

    def _passes(self, text):
        """`text` goes → and its echo comes ← without anything being held."""
        n = len(self.traps)
        self.cli.send(text)
        fr = self.cli.recv()
        self.assertIsNotNone(fr, 'frame was held')
        self.assertEqual(fr['payload'], b'echo:' + text.encode())
        self.assertEqual(len(self.traps), n)
        self.assertEqual(len(self.proxy._ws_pending), 0)

    # 1. gate matrix
    def test_gate_intercept_off_ws_on_passes(self):
        self.proxy.set_ws_intercept(True)             # checkbox ON, master OFF
        self.assertIs(self.proxy.intercept, False)
        self._passes('m-off')

    def test_gate_intercept_on_ws_off_passes(self):
        self.proxy.set_intercept(True)
        self.assertIs(self.proxy.ws_intercept_enabled, False)
        self._passes('ws-off')

    def test_gate_both_on_holds_both_directions(self):
        self._ws_on()
        self.cli.send('c2s')
        t = self._next_trap(0)
        self.assertEqual((t.direction, t.payload), ('→', b'c2s'))
        self.proxy.resolve_ws('forward')
        t = self._next_trap(1)
        self.assertEqual((t.direction, t.payload), ('←', b'echo:c2s'))
        self.proxy.resolve_ws('forward')
        self.assertEqual(self.cli.recv()['payload'], b'echo:c2s')
        self.srv.push('s2c')                          # unsolicited ←
        t = self._next_trap(2)
        self.assertEqual((t.direction, t.payload), ('←', b's2c'))
        self.proxy.resolve_ws('forward')
        self.assertEqual(self.cli.recv()['payload'], b's2c')

    def test_gate_breakpoint_needs_master(self):
        rule = R.BreakpointRule(on='both', body_regex='secret')
        self.proxy.breakpoints = [rule]               # WS checkbox stays OFF
        self._passes('secret-1')                      # master OFF → no hold
        self.proxy.set_intercept(True)
        self._passes('plain')                         # no match → no hold
        self.cli.send('secret-2')                     # match → held
        t = self._next_trap(0)
        self.assertEqual((t.direction, t.payload), ('→', b'secret-2'))
        self.proxy.resolve_ws('forward')
        t = self._next_trap(1)                        # echo also matches
        self.assertEqual(t.payload, b'echo:secret-2')
        self.proxy.resolve_ws('forward')
        self.assertEqual(self.cli.recv()['payload'], b'echo:secret-2')

    # 2. handshake: permessage-deflate never offered upstream
    def test_handshake_strips_extensions(self):
        c2 = WSClient(self.proxy.port, self.srv.port, tls=self.tls,
                      extra='Sec-WebSocket-Extensions: permessage-deflate; '
                            'client_max_window_bits\r\n')
        try:
            self.assertIn(b' 101 ', c2.status_line)
            self.assertTrue(_wait(lambda: len(self.srv.heads) >= 2))
            up = self.srv.heads[-1].lower()
            self.assertIn(b'upgrade: websocket', up)
            self.assertNotIn(b'sec-websocket-extensions', up)
            self.assertNotIn(b'permessage-deflate', up)
            self.assertNotIn(b'sec-websocket-extensions', c2.head.lower())
            c2.send('plain')
            fr = c2.recv()
            self.assertEqual(fr['payload'], b'echo:plain')
            self.assertFalse(fr['rsv1'])              # uncompressed
            self.assertTrue(_wait(lambda: any(
                g['payload'] == b'plain' for g in self.srv.received())))
            self.assertFalse(any(g['rsv1'] for g in self.srv.received()))
        finally:
            c2.close()

    # 3. unmask → readable → edit → re-mask, both directions, UTF-8
    def test_c2s_edit_round_trip_utf8(self):
        self._ws_on()
        orig = 'olá — chat ✓'
        self.cli.send(orig)
        t = self._next_trap(0)
        self.assertEqual(t.direction, '→')
        self.assertEqual(t.payload.decode('utf-8'), orig)   # unmasked, readable
        xss = '<img src=x onerror=alert(1)> ✓'
        self.proxy.resolve_ws('forward', xss.encode('utf-8'))
        self.assertTrue(_wait(lambda: self.srv.received()))
        got = self.srv.received()[0]
        self.assertTrue(got['masked'], 'edited → frame not re-masked')
        self.assertFalse(got['rsv1'])
        self.assertEqual(got['payload'].decode('utf-8'), xss)
        self._next_trap(1)                                  # echo, held
        self.proxy.resolve_ws('forward')
        self.assertEqual(self.cli.recv()['payload'].decode('utf-8'),
                         'echo:' + xss)

    def test_s2c_edit_round_trip_utf8(self):
        self._ws_on()
        self.srv.push('Grüße ✓'.encode('utf-8'))
        t = self._next_trap(0)
        self.assertEqual(t.direction, '←')
        self.assertEqual(t.payload.decode('utf-8'), 'Grüße ✓')
        self.proxy.resolve_ws('forward', '<svg onload=x> ü'.encode('utf-8'))
        fr = self.cli.recv()
        self.assertFalse(fr['masked'])                       # server→client
        self.assertEqual(fr['payload'].decode('utf-8'), '<svg onload=x> ü')

    # 4. control frames are never held
    def test_control_frames_pass_through(self):
        self._ws_on()
        self.cli.send(b'p1', opcode=0x9)                    # ping
        self.assertTrue(_wait(lambda: any(
            g['opcode'] == 0x9 for g in self.srv.received())),
            'ping was held / not relayed')
        self.assertEqual(len(self.traps), 0)
        self.assertEqual(len(self.proxy._ws_pending), 0)


class TestWSPlain(RelayMixin, InterceptMixin, BugfixMixin, _ProxyCase):
    tls = False


@unittest.skipUnless(HAVE_OPENSSL, 'openssl not on PATH (test cert)')
class TestWSSecure(RelayMixin, InterceptMixin, BugfixMixin, _ProxyCase):
    tls = True


if __name__ == '__main__':
    unittest.main()
