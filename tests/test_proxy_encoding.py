"""Proxy relay body integrity ("Response Body is binary junk", "intercepted
request line is control-char garbage").

- Firefox advertises `Accept-Encoding: gzip, deflate, br, zstd`; forwarded as-is,
  a br/zstd reply stayed compressed (requests can't decode it without the
  brotli/zstandard modules) and lost its Content-Encoding header, so both the
  viewer and the browser got raw compressed bytes. The relay must only ask for
  codings it can decode, and keep Content-Encoding on a body it couldn't.
- The TLS tunnel reads through an unbuffered socket file, where read(n) returns
  one TLS record: a large request body was cut short and its tail (a gzip body:
  1f 8b 08 …) parsed as the next request. Bodies must be read exactly, and a
  non-HTTP/1.x request line must never reach the interceptor.
"""
import gzip
import http.server
import os
import socket
import threading
import time
import unittest

from _bootstrap import mitmagick as R

try:
    import requests
except ImportError:            # pragma: no cover
    requests = None

TEXT = b'hello from upstream'


class _Up(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        ae = self.headers.get('Accept-Encoding', '')
        _Up.seen.append(ae)
        if self.path == '/forced-br' or 'br' in ae:
            body, ce = b'\x1b\x13\x00\xf8 not decodable', 'br'
        elif 'gzip' in ae:
            body, ce = gzip.compress(TEXT), 'gzip'
        else:
            body, ce = TEXT, None
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        if ce:
            self.send_header('Content-Encoding', ce)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


@unittest.skipIf(requests is None, 'requests not installed')
class EncodingE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Up)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.nodes, cls.shown = [], []
        cls.proxy = R.InterceptProxy(port=free_port(), on_node=cls.nodes.append,
                                     on_show=cls.shown.append)
        assert cls.proxy.start()
        cls.sess = requests.Session()
        cls.sess.trust_env = False
        cls.px = {'http': 'http://127.0.0.1:%d' % cls.proxy.port}
        cls.base = 'http://127.0.0.1:%d' % cls.up.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        cls.up.shutdown()
        cls.up.server_close()

    def _wait_node(self, n0):
        end = time.time() + 5
        while len(self.nodes) <= n0 and time.time() < end:
            time.sleep(0.02)
        self.assertGreater(len(self.nodes), n0, 'no flow reached on_node')
        return self.nodes[-1]

    def test_browser_accept_encoding_narrowed_to_decodable(self):
        n0 = len(self.nodes)
        r = self.sess.get(self.base + '/page', proxies=self.px, timeout=10,
                          headers={'Accept-Encoding': 'gzip, deflate, br, zstd'})
        sent = {t.strip() for t in _Up.seen[-1].split(',')}
        self.assertTrue(sent <= R._DECODABLE, sent)
        if 'br' not in R._DECODABLE:
            # Decoded plain text, relayed as the server's bytes.
            self.assertTrue(r.content.startswith(TEXT), r.content[:40])
            flow = self._wait_node(n0)
            self.assertTrue(flow.resp_body.startswith(TEXT))
            self.assertEqual(R._header_get(flow.resp_headers,
                                           'Content-Encoding'), '')

    def test_only_undecodable_codings_becomes_identity(self):
        self.sess.get(self.base + '/page', proxies=self.px, timeout=10,
                      headers={'Accept-Encoding': 'compress, x-made-up'})
        self.assertEqual(_Up.seen[-1], 'identity')

    @unittest.skipIf('br' in R._DECODABLE, 'brotli installed: br is decoded')
    def test_unasked_undecodable_coding_keeps_header(self):
        n0 = len(self.nodes)
        r = self.sess.get(self.base + '/forced-br', proxies=self.px, timeout=10,
                          headers={'Accept-Encoding': 'gzip'}, stream=True)
        self.assertEqual(r.headers.get('Content-Encoding'), 'br')
        r.close()
        flow = self._wait_node(n0)
        self.assertEqual(R._header_get(flow.resp_headers, 'Content-Encoding'),
                         'br')

    def test_garbage_request_line_never_reaches_interceptor(self):
        n0, s0 = len(self.nodes), len(self.shown)
        self.proxy.set_intercept(True)
        try:
            c = socket.create_connection(('127.0.0.1', self.proxy.port), 5)
            c.sendall(b'\x1f\x8b\x08\x00 \x03junk HTTP/1.1\r\n\r\n')
            c.settimeout(5)
            self.assertIn(c.recv(1024), (b'',))     # closed, nothing served
            c.close()
            time.sleep(0.2)
        finally:
            self.proxy.set_intercept(False)
        self.assertEqual(len(self.nodes), n0)
        self.assertEqual([f for f in self.shown[s0:] if f is not None], [])


class ReadExactTest(unittest.TestCase):
    def test_body_split_across_reads_is_read_whole(self):
        """Unbuffered socket file (like the TLS tunnel's): the body arrives in
        two pieces; the next request on the connection must stay intact."""
        a, b = socket.socketpair()
        rfile = a.makefile('rb', buffering=0)
        body = gzip.compress(os.urandom(50000))   # incompressible: > 1 read

        def writer():
            b.sendall(b'POST /log HTTP/1.1\r\nHost: h\r\ncontent-length: %d\r\n\r\n'
                      % len(body) + body[:1000])
            time.sleep(0.2)
            b.sendall(body[1000:] + b'GET /next HTTP/1.1\r\nHost: h\r\n\r\n')
        threading.Thread(target=writer, daemon=True).start()
        start, _, got = R._read_http_message(rfile)
        self.assertEqual((start, got), ('POST /log HTTP/1.1', body))
        self.assertEqual(R._read_http_message(rfile)[0], 'GET /next HTTP/1.1')
        a.close()
        b.close()


if __name__ == '__main__':
    unittest.main()
