"""WS held-frame DELIVERY (live bug: ▶▮ / ▶ didn't deliver, only Intercept OFF
did). Asserts the bytes the CLIENT socket actually receives — not just that
resolve_ws was called — over ws:// and wss:// (CONNECT + intercepted TLS),
with a background reader on the client and traffic in both directions:

  • ▶▮ forward (step): held server→client frame reaches the client; held
    client→server frame reaches the server and its echo reaches the client;
  • edit-then-forward both directions (UTF-8 + XSS payload), exact bytes;
  • ▶ forward_all (with the toolbar's payload): held frame delivered, later
    frames on that connection flow unheld both ways;
  • concurrent bidirectional holding: every frame delivered, in order;
  • drop: dropped frame never arrives, the next forwarded one does;
  • teardown footgun (plain ws, well-defined TCP half-close): after the
    client half-closes its send side, a held server→client frame still
    delivers on forward (relay exit shuts only dst's write side).

Reconciled with backend's docs/websocket-forward-delivery-harness.py and
docs/websocket-forward-footgun-harness.py (not modified)."""
import base64
import hashlib
import queue
import socket
import threading
import time
import unittest

from test_ws_proxy import (GUID, WSClient, WSServer, _ProxyCase, _frame,
                           _parse, _read_head, _wait, HAVE_OPENSSL)


class _OneThreadServer(WSServer):
    """WSServer whose push() is queued and sent by the connection's own
    thread: an SSL object must not be read and written from two threads at
    once (the base server's push races its recv → corrupt TLS records)."""

    def __init__(self, tls_ctx=None):
        self.outq = queue.Queue()
        self.exit_reason = None
        super().__init__(tls_ctx)

    def push(self, text):
        self.outq.put(text.encode() if isinstance(text, str) else text)

    def _handle(self, c):
        if self.tls_ctx:
            try:
                c = self.tls_ctx.wrap_socket(c, server_side=True)
            except Exception:
                return
        head = _read_head(c)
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
                c.settimeout(10)            # sends block (never half-sent)
                while True:
                    c.sendall(_frame(self.outq.get_nowait(), mask=False))
            except queue.Empty:
                pass
            except OSError as e:            # incl. the socket closed in tearDown
                self.exit_reason = 'push send: %r' % e
                return
            try:
                c.settimeout(0.02)
                d = c.recv(65536)
            except socket.timeout:
                continue
            except OSError as e:
                self.exit_reason = 'recv: %r' % e
                return
            if not d:
                self.exit_reason = 'EOF'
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
                if fr['opcode'] == 0x1:
                    try:
                        c.settimeout(10)
                        c.sendall(_frame(b'echo:' + fr['payload'], mask=False))
                    except OSError as e:
                        self.exit_reason = 'echo send: %r' % e
                        return


class _Reader:
    """Owns the client socket on ONE thread (SSL objects are not thread-safe):
    sends queued frames, then reads; collects parsed frames."""

    def __init__(self, sock):
        self.sock, self.frames, self.lock = sock, [], threading.Lock()
        self.io = threading.Lock()          # held for every op on the socket
        self.outq = queue.Queue()
        self.stop = False
        self.exit_reason = None
        sock.settimeout(0.01)
        threading.Thread(target=self._run, daemon=True).start()

    def send(self, data):
        self.outq.put(data)

    def flushed(self, timeout=10.0):
        return _wait(lambda: self.outq.empty(), timeout)

    def _run(self):
        buf = b''
        while not self.stop:
            with self.io:
                self.sock.settimeout(10)    # sends block (never half-sent)
                try:
                    while True:
                        self.sock.sendall(self.outq.get_nowait())
                except queue.Empty:
                    pass
                except Exception as e:
                    self.exit_reason = 'send: %r' % e
                    return
                self.sock.settimeout(0.01)
                try:
                    d = self.sock.recv(65536)
                except socket.timeout:
                    d = None
                except Exception as e:
                    self.exit_reason = 'recv: %r' % e
                    return
            if d is None:
                time.sleep(0.001)
                continue
            if not d:
                self.exit_reason = 'EOF'
                return
            buf += d
            while True:
                fr, used = _parse(buf)
                if fr is None:
                    break
                buf = buf[used:]
                with self.lock:
                    self.frames.append(fr)

    def texts(self):
        with self.lock:
            return [f['payload'] for f in self.frames if f['opcode'] == 0x1]

    def has(self, payload, timeout=3.0):
        return _wait(lambda: payload in self.texts(), timeout)


class DeliveryMixin:
    def setUp(self):
        super().setUp()
        self.cli.close()                    # swap in the one-thread server
        self.srv.close()
        self.srv = _OneThreadServer(self.tls_ctx)
        self.cli = WSClient(self.proxy.port, self.srv.port, tls=self.tls)
        self.assertIn(b' 101 ', self.cli.status_line)
        self.rd = _Reader(self.cli.sock)

    def tearDown(self):
        self.rd.stop = True
        super().tearDown()

    def _send(self, text):
        self.rd.send(_frame(text.encode() if isinstance(text, str) else text))

    def _srv_payloads(self):
        return [g['payload'] for g in self.srv.received() if g['opcode'] == 0x1]

    def test_step_forward_s2c_delivers(self):
        self._ws_on()
        self.srv.push('GREETING')
        t = self._next_trap(0)
        self.assertEqual((t.direction, t.payload), ('←', b'GREETING'))
        time.sleep(0.3)
        self.assertNotIn(b'GREETING', self.rd.texts(), 'frame was not held')
        self.proxy.resolve_ws('forward')
        self.assertTrue(self.rd.has(b'GREETING'), self.rd.texts())
        self.assertFalse(self.rd.frames[0]['masked'])

    def test_step_forward_c2s_then_echo_delivers(self):
        self._ws_on()
        self._send('chatmsg')
        t = self._next_trap(0)
        self.assertEqual(t.direction, '→')
        self.proxy.resolve_ws('forward')
        self.assertTrue(_wait(lambda: b'chatmsg' in self._srv_payloads()))
        t2 = self._next_trap(1)
        self.assertEqual((t2.direction, t2.payload), ('←', b'echo:chatmsg'))
        self.proxy.resolve_ws('forward')
        self.assertTrue(self.rd.has(b'echo:chatmsg'), self.rd.texts())

    def test_edit_then_forward_both_directions(self):
        self._ws_on()
        xss = '<img src=1 onerror=alert(1)> ✓'.encode()
        back = 'olá ✓ <svg onload=alert(2)>'.encode()
        self._send('plain')
        self._next_trap(0)
        self.proxy.resolve_ws('forward', xss)
        self.assertTrue(_wait(lambda: xss in self._srv_payloads()),
                        self._srv_payloads())
        t2 = self._next_trap(1)
        self.assertEqual(t2.payload, b'echo:' + xss)
        self.proxy.resolve_ws('forward', back)
        self.assertTrue(self.rd.has(back), self.rd.texts())
        self.assertNotIn(b'echo:' + xss, self.rd.texts())

    def test_forward_all_delivers_and_stops_holding(self):
        self._ws_on()
        self.srv.push('first')
        self._next_trap(0)
        self.proxy.resolve_ws('forward_all', b'first-edited')   # toolbar ▶
        self.assertTrue(self.rd.has(b'first-edited'), self.rd.texts())
        n = len(self.traps)
        self.srv.push('second')
        self._send('ping-c2s')
        self.assertTrue(self.rd.has(b'second'), self.rd.texts())
        self.assertTrue(self.rd.has(b'echo:ping-c2s'), self.rd.texts())
        self.assertIn(b'ping-c2s', self._srv_payloads())
        self.assertEqual(len(self.traps), n, 'held after forward_all')

    def test_concurrent_bidirectional_holding(self):
        self._ws_on()
        pushes = [b'push%d' % i for i in range(4)]
        sends = ['c%d' % i for i in range(4)]

        def server_side():
            for p in pushes:
                self.srv.push(p)
                time.sleep(0.03)
        threading.Thread(target=server_side, daemon=True).start()
        for s in sends:
            self._send(s)
            time.sleep(0.03)
        want_cli = pushes + [b'echo:' + s.encode() for s in sends]
        end, seen = time.time() + 10, 0
        while time.time() < end and not (
                all(w in self.rd.texts() for w in want_cli)
                and len(self._srv_payloads()) == len(sends)):
            if len(self.traps) > seen:
                seen += 1
                self.proxy.resolve_ws('forward')
            time.sleep(0.02)
        got = self.rd.texts()
        for w in want_cli:
            self.assertIn(w, got)
        self.assertEqual([g for g in got if g.startswith(b'push')], pushes)
        self.assertEqual([g for g in got if g.startswith(b'echo:')],
                         [b'echo:' + s.encode() for s in sends])
        self.assertEqual(self._srv_payloads(), [s.encode() for s in sends])
        self.assertEqual(seen, len(pushes) + 2 * len(sends))   # all were held

    N = 400

    def _load(self, intercept):
        """N frames each way at once (server pushes + client sends, each
        echoed); with intercept every held frame is forwarded as it shows."""
        if intercept:
            self._ws_on()
        n = self.N
        pushes = [b'p%03d' % i for i in range(n)]
        sends = [b'c%03d' % i for i in range(n)]
        for p in pushes:
            self.srv.push(p)
        for c in sends:
            self.rd.send(_frame(c))
        want_echo = [b'echo:' + c for c in sends]
        end, seen = time.time() + 60, 0

        def done():
            got = self.rd.texts()
            return (len(got) >= 2 * n
                    and len(self._srv_payloads()) >= n)
        while time.time() < end and not done():
            while len(self.traps) > seen:
                seen += 1
                self.proxy.resolve_ws('forward')
            time.sleep(0.002)
        time.sleep(0.2)
        got = self.rd.texts()
        lost_p = [p for p in pushes if p not in got]
        lost_e = [e for e in want_echo if e not in got]
        self.assertEqual((len(lost_p), len(lost_e)), (0, 0),
                         'server→client frames dropped: %d pushes, %d echoes'
                         % (len(lost_p), len(lost_e)))
        self.assertEqual([g for g in got if g.startswith(b'p')], pushes)
        self.assertEqual([g for g in got if g.startswith(b'echo:')], want_echo)
        self.assertEqual(len(got), 2 * n, 'duplicates')
        self.assertEqual(self._srv_payloads(), sends)
        if intercept:
            self.assertEqual(seen, 3 * n)       # every data frame was held

    def test_tls_race_load_intercept_pumped(self):
        self._load(intercept=True)

    def test_tls_race_load_passthrough(self):
        self._load(intercept=False)

    def test_drop_then_forward(self):
        self._ws_on()
        self.srv.push('dropme')
        self._next_trap(0)
        self.proxy.resolve_ws('drop')
        self.srv.push('keepme')
        self._next_trap(1)
        self.proxy.resolve_ws('forward')
        self.assertTrue(self.rd.has(b'keepme'), self.rd.texts())
        time.sleep(0.2)
        self.assertNotIn(b'dropme', self.rd.texts())


class TestDeliveryPlain(DeliveryMixin, _ProxyCase):
    tls = False

    def test_held_s2c_delivers_after_client_half_close(self):
        """Footgun: the → relay exiting must not tear down the client socket
        the ← relay still writes to."""
        self._ws_on()
        self.srv.push('push0')
        t = self._next_trap(0)
        self.assertEqual(t.direction, '←')
        self.assertTrue(self.rd.flushed())
        with self.rd.io:
            self.cli.sock.shutdown(socket.SHUT_WR)
        time.sleep(0.4)                     # → relay sees EOF and exits
        self.proxy.resolve_ws('forward')
        self.assertTrue(self.rd.has(b'push0'), self.rd.texts())


@unittest.skipUnless(HAVE_OPENSSL, 'openssl needed for the test certificate')
class TestDeliverySecure(DeliveryMixin, _ProxyCase):
    tls = True


if __name__ == '__main__':
    unittest.main()
