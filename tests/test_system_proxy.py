"""'Use system proxy' (setting use_system_proxy, default OFF): ON → upstream sends
honour HTTP_PROXY/HTTPS_PROXY (requests trust_env); OFF → they connect directly,
ignoring the env. Covers the proxy relay (_send_upstream), Repeater/Fuzzer
(send_raw_request), the live toggle, persistence and the menu label.

A local fake proxy and a local upstream answer differently, with HTTP_PROXY
pointed at the fake proxy. The real settings file is never touched.
"""
import http.server
import os
import socket
import threading
import unittest
from unittest import mock

from _bootstrap import mitmagick as R

try:
    import requests
except ImportError:            # pragma: no cover
    requests = None


class _Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self._reply(b'direct')

    def _reply(self, body):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class _FakeProxy(_Upstream):
    """Answers every (absolute-form) request itself, so a body of 'via-proxy'
    proves the request went through it."""
    def do_GET(self):
        self._reply(b'via-proxy')


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


@unittest.skipIf(requests is None, 'requests not installed')
class SystemProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = _serve(_Upstream)
        cls.fake = _serve(_FakeProxy)
        cls.url = 'http://127.0.0.1:%d/x' % cls.up.server_address[1]
        fake = 'http://127.0.0.1:%d' % cls.fake.server_address[1]
        cls.env = mock.patch.dict(os.environ, {
            'HTTP_PROXY': fake, 'http_proxy': fake,
            'HTTPS_PROXY': fake, 'https_proxy': fake,
            'NO_PROXY': '', 'no_proxy': ''})
        cls.env.start()
        cls.proxy = R.InterceptProxy(port=free_port())
        assert cls.proxy.start()

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        cls.env.stop()
        for srv in (cls.up, cls.fake):
            srv.shutdown()
            srv.server_close()

    def setting(self, on):
        return mock.patch.object(R, 'use_system_proxy_enabled', lambda: on)

    def test_upstream_request_follows_setting(self):
        for on, want in ((True, 'via-proxy'), (False, 'direct')):
            with self.setting(on):
                r = R.upstream_request('GET', self.url, timeout=5)
            self.assertEqual(r.text, want, on)

    def test_off_ignores_netrc_and_no_proxy_too(self):
        # trust_env=False: requests never consults the env (no proxies, no
        # NO_PROXY, no .netrc) — checked on the session it would build.
        with self.setting(False), \
                mock.patch.object(R.requests.Session, 'request',
                                  autospec=True) as req:
            R.upstream_request('GET', self.url)
        self.assertIs(req.call_args[0][0].trust_env, False)

    def test_proxy_relay_follows_setting_live(self):
        client = requests.Session()
        client.trust_env = False            # the browser → our proxy leg
        px = {'http': 'http://127.0.0.1:%d' % self.proxy.port}
        for on, want in ((True, 'via-proxy'), (False, 'direct'),
                         (True, 'via-proxy')):     # flipped without restart
            with self.setting(on):
                r = client.get(self.url, proxies=px, timeout=10)
            self.assertTrue(r.text.startswith(want), (on, r.text[:40]))

    def test_repeater_send_follows_setting(self):
        raw = 'GET /x HTTP/1.1\nHost: 127.0.0.1:%d\n\n' % self.up.server_address[1]
        for on, want in ((True, 'via-proxy'), (False, 'direct')):
            with self.setting(on):
                r, _text = R.send_raw_request(raw, self.url)
            self.assertEqual(r.text, want, on)

    def test_label_shows_detected_proxy(self):
        self.assertEqual(R.system_proxy_label(),
                         '127.0.0.1:%d' % self.fake.server_address[1])


class SettingTest(unittest.TestCase):
    def test_default_off_and_persisted_toggle(self):
        store = {}
        with mock.patch.object(R, '_live_settings', lambda s=None: None), \
                mock.patch.object(R, 'load_settings', lambda: dict(store)), \
                mock.patch.object(R, 'save_settings', store.update):
            self.assertFalse(R.use_system_proxy_enabled())   # default OFF → direct
            R.set_use_system_proxy(True)
            self.assertEqual(store['use_system_proxy'], True)
            self.assertTrue(R.use_system_proxy_enabled())

    def test_live_settings_win_and_update(self):
        live = {'use_system_proxy': True}
        with mock.patch.object(R, '_live_settings', lambda s=None: live), \
                mock.patch.object(R, 'load_settings', lambda: {}), \
                mock.patch.object(R, 'save_settings', lambda st: None):
            R.set_use_system_proxy(False)
            self.assertIs(live['use_system_proxy'], False)
            self.assertFalse(R.use_system_proxy_enabled())

    def test_no_env_proxy_label_empty(self):
        clean = {k: v for k, v in os.environ.items()
                 if not k.lower().endswith('_proxy')}
        with mock.patch.dict(os.environ, clean, clear=True):
            self.assertEqual(R.system_proxy_label(), '')


if __name__ == '__main__':
    unittest.main()
