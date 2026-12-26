"""Race-condition send engine (mitmagick/raceengine.py, send_parallel) against
local loopback servers — no GUI, no internet.

  threadpool   — all N requests reach the server, results in input order.
  lastbyte     — every connection is primed (all but its final byte received)
                 BEFORE any final byte lands; the final bytes cluster tightly.
                 POST bodies arrive byte-exact.
  singlepacket — over a loopback HTTP/2 (ALPN h2) server, every stream's
                 END_STREAM arrives in ONE recv(); against a server without h2
                 it falls back to last-byte (note in each raw_text).
  parse error  — an unparseable request yields (None, note) in its own slot.

The HTTP/2 cases skip (with a reason) when h2 or openssl is unavailable.
Approach from backend's docs/raceengine-verification.md."""
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

from _bootstrap import mitmagick as R

try:
    import h2.config
    import h2.connection
    import h2.events
    HAVE_H2 = True
except ImportError:
    HAVE_H2 = False
HAVE_OPENSSL = shutil.which('openssl') is not None

# Slack for cross-thread timestamp recording on the server side. The engine's
# real invariant is prime-before-release; widen this, never drop the check.
SLACK_S = 0.02


# ── servers ──────────────────────────────────────────────────────────────────
class _RecHandler(http.server.BaseHTTPRequestHandler):
    def _h(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        body = self.rfile.read(n) if n else b''
        self.server.hits.append((self.command, self.path, body))
        b = b'ok:' + self.path.encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    do_GET = do_POST = _h

    def log_message(self, *a):
        pass


def _http_server():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _RecHandler)
    srv.hits = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _lastbyte_server(n):
    """Raw server reading ONE byte at a time. Per connection it records when
    the request was primed (everything but its final byte in) and when it
    completed (final byte in). Requests must be bodiless GETs."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 0))
    s.listen(n + 2)
    rec = {'primed': [], 'complete': [], 'lock': threading.Lock()}

    def handle(c):
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        buf = b''
        try:
            while not buf.endswith(b'\r\n\r\n'):
                b1 = c.recv(1)
                if not b1:
                    return
                buf += b1
                if buf.endswith(b'\r\n\r'):         # all but the final '\n'
                    with rec['lock']:
                        rec['primed'].append(time.perf_counter())
            with rec['lock']:
                rec['complete'].append(time.perf_counter())
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
        except OSError:
            pass
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return s, s.getsockname()[1], rec


def _make_cert(tmp):
    cert, key = os.path.join(tmp, 'c.pem'), os.path.join(tmp, 'k.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', key, '-out', cert, '-days', '1',
                    '-subj', '/CN=127.0.0.1'], check=True, capture_output=True)
    return cert, key


def _tls_server(cert, key, handler, alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 0))
    s.listen(16)

    def wrap(c):
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            tls = ctx.wrap_socket(c, server_side=True)
        except Exception:
            c.close()
            return
        try:
            handler(tls)
        except Exception:
            pass
        finally:
            try:
                tls.close()
            except Exception:
                pass

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=wrap, args=(c,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return s, s.getsockname()[1]


def _get(path, port):
    return f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n'


def _codes(res):
    return [r.status_code if r is not None else None for r, _t in res]


# ── tests ────────────────────────────────────────────────────────────────────
class TestThreadPool(unittest.TestCase):
    def setUp(self):
        self.srv = _http_server()
        self.port = self.srv.server_address[1]
        self.base = f'http://127.0.0.1:{self.port}'

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_all_sent_in_order(self):
        reqs = [_get(f'/r{i}', self.port) for i in range(8)]
        res = R.send_parallel(reqs, self.base, 'threadpool', timeout=10)
        self.assertEqual(len(res), 8)
        self.assertEqual(_codes(res), [200] * 8)
        for i, (r, _t) in enumerate(res):
            self.assertEqual(r.content, f'ok:/r{i}'.encode())
            self.assertIsInstance(r.mm_time_ms, (int, float))
            self.assertGreaterEqual(r.mm_time_ms, 0)
        self.assertEqual(sorted(p for _m, p, _b in self.srv.hits),
                         sorted(f'/r{i}' for i in range(8)))

    def test_parse_error_isolated_to_its_slot(self):
        reqs = [_get('/a', self.port), 'nonsense line', _get('/c', self.port)]
        res = R.send_parallel(reqs, self.base, 'threadpool', timeout=10)
        self.assertEqual(len(res), 3)
        self.assertIsNone(res[1][0])
        self.assertIn('parse', res[1][1].lower())
        self.assertEqual(res[0][0].content, b'ok:/a')
        self.assertEqual(res[2][0].content, b'ok:/c')

    def test_post_body_byte_exact(self):
        bodies = [f'a={i}&b=%26xé'.encode() for i in range(4)]
        reqs = [f'POST /p{i} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n'
                f'Content-Type: application/x-www-form-urlencoded\r\n'
                f'Content-Length: {len(b)}\r\n\r\n' + b.decode()
                for i, b in enumerate(bodies)]
        for mode in ('threadpool', 'lastbyte'):
            self.srv.hits.clear()
            res = R.send_parallel(reqs, self.base, mode, timeout=10)
            self.assertEqual(_codes(res), [200] * 4, mode)
            got = {p: b for _m, p, b in self.srv.hits}
            self.assertEqual(got, {f'/p{i}': b for i, b in enumerate(bodies)},
                             mode)


class TestRedirectsNotFollowed(unittest.TestCase):
    """follow_redirects is intentionally NOT honoured: a race fires exactly
    the given requests, so a 302 comes back as the 302."""

    def test_302_returned_as_is(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.paths.append(self.path)
                self.send_response(302)
                self.send_header('Location', '/elsewhere')
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        srv.paths = []
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            for mode in ('threadpool', 'lastbyte'):
                srv.paths.clear()
                res = R.send_parallel([_get('/start', port)] * 3,
                                      f'http://127.0.0.1:{port}', mode,
                                      timeout=10, follow_redirects=True)
                self.assertEqual(_codes(res), [302] * 3, mode)
                self.assertNotIn('/elsewhere', srv.paths, mode)
        finally:
            srv.shutdown()
            srv.server_close()


class TestLastByte(unittest.TestCase):
    N = 10

    def setUp(self):
        self.sock, self.port, self.rec = _lastbyte_server(self.N)

    def tearDown(self):
        self.sock.close()

    def test_primed_before_release_and_clustered(self):
        # The primed-before-release ordering is a hard invariant and is checked
        # on every attempt. The final-byte CLUSTERING (spread) is a wall-clock
        # property: a one-off OS scheduler stall under full-suite CPU load can
        # spread the server threads' recorded completion times past the
        # threshold even though the engine primed and released them together.
        # So retry the measurement on a fresh server and require one clean run
        # — a genuine regression (no clustering) fails every attempt.
        spread_ms = None
        for attempt in range(8):
            if attempt:                      # setUp made the first server
                self.sock.close()
                self.sock, self.port, self.rec = _lastbyte_server(self.N)
            reqs = [_get(f'/lb{i}', self.port) for i in range(self.N)]
            res = R.send_parallel(reqs, f'http://127.0.0.1:{self.port}',
                                  'lastbyte', timeout=10)
            self.assertEqual(_codes(res), [200] * self.N)
            rec = self.rec
            self.assertEqual(len(rec['primed']), self.N)
            self.assertEqual(len(rec['complete']), self.N)
            # The invariant: no final byte lands before every socket is primed.
            self.assertLessEqual(max(rec['primed']),
                                 min(rec['complete']) + SLACK_S,
                                 'a final byte was released before all sockets '
                                 'were primed')
            spread_ms = (max(rec['complete']) - min(rec['complete'])) * 1000
            if spread_ms < 50:
                break
        self.assertLess(spread_ms, 50,
                        f'final bytes spread {spread_ms:.1f} ms on every attempt')

    def test_singlepacket_over_plain_http_falls_back(self):
        reqs = [_get(f'/f{i}', self.port) for i in range(4)]
        res = R.send_parallel(reqs, f'http://127.0.0.1:{self.port}',
                              'singlepacket', timeout=10)
        self.assertEqual(_codes(res), [200] * 4)
        self.assertTrue(all('last-byte' in t for _r, t in res),
                        [t[-80:] for _r, t in res])


@unittest.skipUnless(HAVE_H2, 'h2 not installed in this interpreter')
@unittest.skipUnless(HAVE_OPENSSL, 'openssl not on PATH (test cert)')
class TestSinglePacket(unittest.TestCase):
    K = 12

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cert, cls.key = _make_cert(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_all_end_streams_in_one_recv(self):
        info = {'max_ends': 0, 'streams': 0}

        def h2_handler(tls):
            conn = h2.connection.H2Connection(
                config=h2.config.H2Configuration(client_side=False))
            conn.initiate_connection()
            tls.sendall(conn.data_to_send())
            while True:
                data = tls.recv(65536)
                if not data:
                    return
                ends = 0
                for ev in conn.receive_data(data):
                    if isinstance(ev, h2.events.StreamEnded):
                        ends += 1
                        info['streams'] += 1
                        conn.send_headers(ev.stream_id, [(':status', '200'),
                                                         ('content-length', '4')])
                        conn.send_data(ev.stream_id, b'resp', end_stream=True)
                    elif isinstance(ev, h2.events.DataReceived):
                        conn.acknowledge_received_data(
                            ev.flow_controlled_length, ev.stream_id)
                info['max_ends'] = max(info['max_ends'], ends)
                out = conn.data_to_send()
                if out:
                    tls.sendall(out)

        s, port = _tls_server(self.cert, self.key, h2_handler, alpn=['h2'])
        try:
            reqs = [_get(f'/sp{i}', port) for i in range(self.K)]
            res = R.send_parallel(reqs, f'https://127.0.0.1:{port}',
                                  'singlepacket', timeout=10)
        finally:
            s.close()
        self.assertEqual(_codes(res), [200] * self.K)
        self.assertEqual(info['streams'], self.K)
        self.assertEqual(info['max_ends'], self.K,
                         'END_STREAM frames were split over several reads')
        self.assertFalse(any('last-byte' in t for _r, t in res),
                         'should not have fallen back on an h2 server')

    def test_falls_back_without_h2_alpn(self):
        def http1_handler(tls):
            buf = b''
            while b'\r\n\r\n' not in buf:
                d = tls.recv(1)
                if not d:
                    return
                buf += d
            tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')

        s, port = _tls_server(self.cert, self.key, http1_handler)   # no ALPN
        try:
            reqs = [_get(f'/f{i}', port) for i in range(4)]
            res = R.send_parallel(reqs, f'https://127.0.0.1:{port}',
                                  'singlepacket', timeout=10)
        finally:
            s.close()
        self.assertEqual(_codes(res), [200] * 4)
        self.assertTrue(all('last-byte' in t for _r, t in res),
                        [t[-80:] for _r, t in res])


if __name__ == '__main__':
    unittest.main()
