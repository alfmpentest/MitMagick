"""Bodies compressed by the client/server itself (Firefox telemetry POSTs carry
`Content-Encoding: gzip`): every viewer shows them DECODED, while forwarding
stays byte-exact — an untouched body is sent as the original compressed bytes,
an edited one is re-encoded with the same coding and its Content-Length fixed.

decode_body / encode_body / decoded_text / edited_body are pure; the E2E part
drives the real InterceptProxy with Intercept ON (no Tk).
"""
import gzip
import http.server
import json
import socket
import threading
import time
import unittest
import zlib

from _bootstrap import mitmagick as R

try:
    import requests
except ImportError:            # pragma: no cover
    requests = None

JSON = json.dumps({'payload': {'histograms': list(range(200))}}).encode()
GZ = {'Content-Encoding': 'gzip', 'Content-Type': 'application/json'}


class DecodeBodyTest(unittest.TestCase):
    def test_gzip_and_deflate_decode(self):
        self.assertEqual(R.decode_body(gzip.compress(JSON), GZ),
                         (JSON, 'gzip', True))
        self.assertEqual(R.decode_body(zlib.compress(JSON),
                                       {'content-encoding': 'deflate'}),
                         (JSON, 'deflate', True))
        raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw = raw_deflate.compress(JSON) + raw_deflate.flush()
        self.assertEqual(R.decode_body(raw, {'Content-Encoding': 'deflate'})[0],
                         JSON)

    def test_stacked_codings_undone_in_reverse(self):
        raw = gzip.compress(zlib.compress(JSON))
        self.assertEqual(
            R.decode_body(raw, {'Content-Encoding': 'deflate, gzip'}),
            (JSON, 'deflate, gzip', True))

    def test_plain_undecodable_and_corrupt(self):
        self.assertEqual(R.decode_body(JSON, {}), (JSON, '', False))
        self.assertEqual(R.decode_body(JSON, {'Content-Encoding': 'identity'}),
                         (JSON, '', False))
        if 'br' not in R._DECODABLE:
            self.assertEqual(R.decode_body(b'\x1b\x00junk',
                                           {'Content-Encoding': 'br'}),
                             (b'\x1b\x00junk', 'br', False))
        self.assertEqual(R.decode_body(b'not gzip', GZ),
                         (b'not gzip', 'gzip', False))

    def test_encode_is_inverse(self):
        for coding in ('gzip', 'deflate', 'deflate, gzip', ''):
            enc = R.encode_body(JSON, coding)
            self.assertEqual(
                R.decode_body(enc, {'Content-Encoding': coding})[0], JSON)
        with self.assertRaises(ValueError):
            R.encode_body(JSON, 'x-made-up')

    def test_decoded_text(self):
        self.assertEqual(R.decoded_text(gzip.compress(JSON), GZ), JSON.decode())


class EditedBodyTest(unittest.TestCase):
    def setUp(self):
        self.raw = gzip.compress(JSON)

    def test_untouched_text_or_bytes_returns_original_wire_bytes(self):
        for edited in (JSON, JSON.decode(), JSON.decode() + '\n'):
            self.assertIs(R.edited_body(self.raw, GZ, GZ, edited), self.raw)

    def test_edit_is_reencoded_with_same_coding(self):
        out = R.edited_body(self.raw, GZ, GZ, '{"x": 1}')
        self.assertEqual(gzip.decompress(out), b'{"x": 1}')

    def test_raw_view_untouched_and_edited_not_double_compressed(self):
        # Decompress OFF: the box holds the compressed bytes themselves.
        self.assertIs(R.edited_body(self.raw, GZ, GZ, self.raw), self.raw)
        other = gzip.compress(b'{"b": 2}')
        self.assertEqual(R.edited_body(self.raw, GZ, GZ, other), other)

    def test_coding_removed_in_edited_headers_sends_plain(self):
        out = R.edited_body(self.raw, GZ, {'Content-Type': 'application/json'},
                            b'{"x": 1}')
        self.assertEqual(out, b'{"x": 1}')

    def test_binary_body_untouched_is_byte_exact(self):
        blob = bytes(range(256)) * 4
        self.assertIs(R.edited_body(blob, {}, {},
                                    blob.decode('utf-8', 'replace')), blob)


class _Up(http.server.BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        _Up.got.append((dict(self.headers), self.rfile.read(n)))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *a):
        pass


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


@unittest.skipIf(requests is None, 'requests not installed')
class InterceptForwardE2E(unittest.TestCase):
    """Intercept ON: the panel hands back (head text, body) and the request
    must reach upstream byte-exact when untouched, re-gzipped when edited."""

    @classmethod
    def setUpClass(cls):
        cls.up = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Up)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.nodes = []
        cls.edit = None
        cls.proxy = R.InterceptProxy(port=free_port(), on_node=cls.nodes.append,
                                     on_show=cls._on_show)
        assert cls.proxy.start()
        cls.sess = requests.Session()
        cls.sess.trust_env = False
        cls.px = {'http': 'http://127.0.0.1:%d' % cls.proxy.port}
        cls.url = 'http://127.0.0.1:%d/submit' % cls.up.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.proxy.set_intercept(False)
        cls.proxy.stop()
        cls.up.shutdown()
        cls.up.server_close()

    def setUp(self):
        # Byte-exact forwarding is the default; pin the 'Send body as CRLF'
        # toggle OFF so a machine that persisted it ON (settings.json) can't
        # promote lone LFs (incl. bytes inside a gzip stream) on the wire.
        _crlf = unittest.mock.patch.object(R, 'crlf_body_enabled', lambda: False)
        _crlf.start()
        self.addCleanup(_crlf.stop)

    @classmethod
    def _on_show(cls, flow):
        """Stand-in for ProxyPanel: what the boxes would show, handed back."""
        if flow is None:
            return
        if flow.phase == 'request':
            head = flow.raw_request().split('\n\n', 1)[0]
            shown = R.decoded_text(flow.req_body, flow.req_headers)
            body = shown if cls.edit is None else cls.edit
            threading.Thread(target=cls.proxy.resolve,
                             args=('forward', head, body), daemon=True).start()
        else:
            threading.Thread(target=cls.proxy.resolve, args=('forward',),
                             daemon=True).start()

    def _post(self, body):
        self.proxy.set_intercept(True)
        try:
            r = self.sess.post(self.url, data=body, proxies=self.px, timeout=10,
                               headers=GZ)
        finally:
            self.proxy.set_intercept(False)
        self.assertEqual(r.status_code, 200)
        return _Up.got[-1]

    def test_untouched_gzip_body_forwarded_byte_exact(self):
        InterceptForwardE2E.edit = None
        raw = gzip.compress(JSON)
        headers, got = self._post(raw)
        self.assertEqual(got, raw)

    def test_edited_body_regzipped_with_fixed_length(self):
        InterceptForwardE2E.edit = '{"edited": true}'
        try:
            headers, got = self._post(gzip.compress(JSON))
        finally:
            InterceptForwardE2E.edit = None
        self.assertEqual(gzip.decompress(got), b'{"edited": true}')
        self.assertEqual(int(headers['Content-Length']), len(got))

    def test_history_record_shows_decoded_and_keeps_raw(self):
        n0 = len(self.nodes)
        raw = gzip.compress(JSON)
        self._post(raw)
        end = time.time() + 5
        while len(self.nodes) <= n0 and time.time() < end:
            time.sleep(0.02)
        flow = self.nodes[-1]
        panel = type('P', (), {'history': [], '_history_win': None})()
        R.ProxyPanel.record_flow(panel, flow)
        rec = panel.history[0]
        self.assertEqual(rec['req_body'], JSON.decode())
        self.assertEqual(rec['req_raw'], raw)
        self.assertNotIn('resp_raw', rec)        # plain text: no duplicate


if __name__ == '__main__':
    unittest.main()
