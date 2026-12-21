"""Exact bytes everywhere the user can read or re-send a body:

- SiteNode.req_raw / resp_raw hold the wire bytes of a proxied body when the
  text fields can't reproduce them (compressed / non-UTF-8), persist through
  to_dict/from_dict and the SQLite session store, and stay None for plain text.
- The proxy relays the server's response bytes unchanged, and History records
  and graph nodes keep those same ORIGINAL bytes.
"""
import gzip
import http.server
import os
import socket
import tempfile
import threading
import time
import types
import unittest

from _bootstrap import mitmagick as R
from _proxy_stub import bind_proxy_graph

try:
    import requests
except ImportError:            # pragma: no cover
    requests = None

GZ_JSON = gzip.compress(b'{"a": 1}')
PNG = b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR' + bytes(range(256))
HTML = b'<html><body><h1>server page</h1></body></html>'


def flow(url, req_body=b'', req_headers=None, resp_body=b'', resp_headers=None):
    p = R.urlparse(url)
    f = R.ProxyFlow('POST' if req_body else 'GET', p.scheme, p.hostname,
                    p.port or 443, p.path or '/', dict(req_headers or {}),
                    req_body)
    f.status, f.reason = 200, 'OK'
    f.resp_headers = dict(resp_headers or {})
    f.resp_body = resp_body
    return f


class FaithfulRawTest(unittest.TestCase):
    def test_rule(self):
        self.assertIsNone(R.faithful_raw(b'plain', 'plain'))
        self.assertIsNone(R.faithful_raw(b'', ''))
        self.assertIsNone(R.faithful_raw('text', 'text'))
        self.assertEqual(R.faithful_raw(GZ_JSON, '{"a": 1}'), GZ_JSON)
        self.assertEqual(R.faithful_raw(PNG, PNG.decode('utf-8', 'replace')), PNG)


class SiteNodeRawTest(unittest.TestCase):
    def node(self):
        n = R.SiteNode('https://h.test/x')
        n.req_raw, n.resp_raw = GZ_JSON, PNG
        return n

    def test_dict_roundtrip(self):
        back = R.SiteNode.from_dict(self.node().to_dict())
        self.assertEqual((back.req_raw, back.resp_raw), (GZ_JSON, PNG))
        plain = R.SiteNode.from_dict(R.SiteNode('https://h.test/').to_dict())
        self.assertEqual((plain.req_raw, plain.resp_raw), (None, None))

    def test_old_export_without_raw_loads(self):
        d = self.node().to_dict()
        d.pop('req_raw_b64')
        d.pop('resp_raw_b64')
        self.assertIsNone(R.SiteNode.from_dict(d).req_raw)

    def test_session_store_roundtrip(self):
        tmp = tempfile.mkdtemp()
        store = R.SessionStore(os.path.join(tmp, 'session.db'))
        try:
            store.put_node(self.node())
            back = store.load_nodes()[0]
            self.assertEqual((back.req_raw, back.resp_raw), (GZ_JSON, PNG))
        finally:
            store.close()

    def test_build_node_keeps_raw_and_response_headers(self):
        n = R.ProxyPanel.build_node(
            'POST', 'https://h.test/log', {'Content-Encoding': 'gzip'}, GZ_JSON,
            200, 'OK', {'Content-Type': 'image/png'}, PNG)
        self.assertEqual(n.req_body, '{"a": 1}')
        self.assertEqual((n.req_raw, n.resp_raw), (GZ_JSON, PNG))
        self.assertEqual(n.headers, {'Content-Type': 'image/png'})


class GraphNodeRawTest(unittest.TestCase):
    """app._proxy_graph_add on a stub graph panel (no Tk)."""

    def add(self, f):
        added = []
        gp = types.SimpleNamespace(graphs={}, nodes={}, active_host=None,
                                   _scanning=False, _host_of=lambda u: 'h.test',
                                   add_node=added.append,
                                   node_count=lambda: len(added),
                                   _activate=lambda h: None)
        app = types.SimpleNamespace(
            graph_panel=gp, proxy_panel=None, session=None,
            count_var=types.SimpleNamespace(set=lambda v: None),
            target_var=types.SimpleNamespace(get=lambda: 'https://h.test/'))
        bind_proxy_graph(app)
        app._proxy_graph_add(f)
        return added[0]

    def test_compressed_and_binary_bodies_kept_exact(self):
        n = self.add(flow('https://h.test/up', GZ_JSON,
                          {'Content-Encoding': 'gzip',
                           'Sec-Fetch-Dest': 'document'},
                          PNG, {'Content-Type': 'image/png'}))
        self.assertEqual(n.req_body, '{"a": 1}')
        self.assertEqual((n.req_raw, n.resp_raw), (GZ_JSON, PNG))

    def test_plain_text_not_duplicated(self):
        n = self.add(flow('https://h.test/', resp_body=HTML,
                          req_headers={'Sec-Fetch-Dest': 'document'},
                          resp_headers={'Content-Type': 'text/html'}))
        self.assertEqual((n.req_raw, n.resp_raw), (None, None))


class _Up(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(HTML)))
        self.end_headers()
        self.wfile.write(HTML)

    def log_message(self, *a):
        pass


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


@unittest.skipIf(requests is None, 'requests not installed')
class ServerBytesOnTheWireE2E(unittest.TestCase):
    def test_browser_and_records_get_server_bytes(self):
        up = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Up)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        nodes = []
        proxy = R.InterceptProxy(port=free_port(), on_node=nodes.append)
        self.assertTrue(proxy.start())
        try:
            s = requests.Session()
            s.trust_env = False
            r = s.get('http://127.0.0.1:%d/' % up.server_address[1], timeout=10,
                      proxies={'http': 'http://127.0.0.1:%d' % proxy.port})
            end = time.time() + 5
            while not nodes and time.time() < end:
                time.sleep(0.02)
        finally:
            proxy.stop()
            up.shutdown()
            up.server_close()
        self.assertEqual(r.content, HTML)                   # browser: untouched
        f = nodes[-1]
        self.assertEqual(f.resp_body, HTML)                 # server bytes
        panel = types.SimpleNamespace(history=[], _history_win=None)
        R.ProxyPanel.record_flow(panel, f)
        self.assertEqual(panel.history[0]['resp_body'], HTML.decode())


if __name__ == '__main__':
    unittest.main()
