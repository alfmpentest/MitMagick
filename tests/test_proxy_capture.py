"""Proxy capture regressions ("proxy intercepts nothing, History empty").

End-to-end through the real InterceptProxy on 127.0.0.1 (no Tk): HTTP and
HTTPS (MITM with a TEMP CA — never ~/.mitmagick/ca) must reach on_node, and the
flow must become a History record via ProxyPanel.record_flow.

Port collisions (the WSL scenario: another MitMagick/tool already on 8080, or a
port forwarded between WSL and Windows) must never leave a silently dead proxy:
start() fails loudly with last_error, the self-probe rejects a foreign
answerer, start_any() moves to a free port and still captures, and the app
tells the user (_start_proxy) and refuses to open a browser on a dead proxy.
"""
import datetime
import http.server
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import mitmagick

R = mitmagick

try:
    import requests
except ImportError:            # pragma: no cover
    requests = None

HAVE_CRYPTO = bool(getattr(mitmagick, "CRYPTO_AVAILABLE", True))
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
except ImportError:            # pragma: no cover
    HAVE_CRYPTO = False


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class _Up(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"upstream:" + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n)
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def _self_signed(tmp):
    """A throwaway localhost cert for the HTTPS *upstream* (the proxy fetches
    upstream with verify=False, so only the client↔proxy leg is validated)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    cp, kp = os.path.join(tmp, "up.crt"), os.path.join(tmp, "up.key")
    Path(cp).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    Path(kp).write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cp, kp


@unittest.skipIf(requests is None, "requests not installed")
class ProxyCaptureE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mitmagick-proxy-test-")
        ca_dir = Path(cls.tmp) / "ca"
        cls._patches = [mock.patch.object(mitmagick, n, v) for n, v in (
            ("PROXY_CA_DIR", ca_dir),
            ("PROXY_CA_CERT", ca_dir / "mitmagick-ca.crt"),
            ("PROXY_CA_KEY", ca_dir / "mitmagick-ca.key"))]
        for p in cls._patches:
            p.start()
        cls.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Up)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.nodes, cls.status = [], []
        cls.proxy = mitmagick.InterceptProxy(
            port=free_port(), on_node=cls.nodes.append,
            on_status=cls.status.append)
        assert cls.proxy.start(), cls.status
        cls.sess = requests.Session()
        cls.sess.trust_env = False          # ignore HTTP_PROXY / system proxy
        cls.px = {"http": "http://127.0.0.1:%d" % cls.proxy.port,
                  "https": "http://127.0.0.1:%d" % cls.proxy.port}

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        cls.up.shutdown()
        cls.up.server_close()
        for p in cls._patches:
            p.stop()
        shutil.rmtree(cls.tmp, True)

    def _wait_node(self, n0, timeout=5):
        end = time.time() + timeout
        while len(self.nodes) <= n0 and time.time() < end:
            time.sleep(0.02)
        self.assertGreater(len(self.nodes), n0, "no flow reached on_node")
        return self.nodes[-1]

    def _record(self, flow):
        """The History row the panel would store (ProxyPanel.record_flow on a
        Tk-free stand-in)."""
        panel = types.SimpleNamespace(history=[], _history_win=None)
        mitmagick.ProxyPanel.record_flow(panel, flow)
        self.assertEqual(len(panel.history), 1)
        return panel.history[0]

    def test_http_get_reaches_history(self):
        n0 = len(self.nodes)
        url = "http://127.0.0.1:%d/a?b=1" % self.up.server_address[1]
        r = self.sess.get(url, proxies=self.px, timeout=10)
        self.assertEqual(r.text, "upstream:/a?b=1")
        rec = self._record(self._wait_node(n0))
        self.assertEqual((rec["method"], rec["url"], rec["status"], rec["source"]),
                         ("GET", url, 200, "proxy"))
        self.assertIn("upstream:/a?b=1", rec["resp_body"])
        self.assertTrue(rec["req_head"].startswith("GET /a?b=1 "))

    def test_http_post_body_captured(self):
        n0 = len(self.nodes)
        url = "http://127.0.0.1:%d/api" % self.up.server_address[1]
        r = self.sess.post(url, data=b'{"x": 1}', proxies=self.px, timeout=10,
                           headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 201)
        rec = self._record(self._wait_node(n0))
        self.assertEqual(rec["method"], "POST")
        self.assertEqual(rec["req_body"], '{"x": 1}')
        self.assertEqual(rec["status"], 201)

    def test_every_request_is_one_record(self):
        n0 = len(self.nodes)
        base = "http://127.0.0.1:%d/n" % self.up.server_address[1]
        for i in range(5):
            self.sess.get("%s%d" % (base, i), proxies=self.px, timeout=10)
        end = time.time() + 5
        while len(self.nodes) < n0 + 5 and time.time() < end:
            time.sleep(0.02)
        urls = sorted(f.url for f in self.nodes[n0:])
        self.assertEqual(urls, ["%s%d" % (base, i) for i in range(5)])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed (blind tunnel)")
    def test_https_mitm_reaches_history(self):
        self.assertTrue(mitmagick.ProxyCA().available())
        cp, kp = _self_signed(self.tmp)
        tls_up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Up)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        tls_up.socket = ctx.wrap_socket(tls_up.socket, server_side=True)
        threading.Thread(target=tls_up.serve_forever, daemon=True).start()
        try:
            n0 = len(self.nodes)
            url = "https://localhost:%d/secure" % tls_up.server_address[1]
            # Validate the proxy's minted leaf against the TEMP CA it generated.
            r = self.sess.get(url, proxies=self.px, timeout=15,
                              verify=str(mitmagick.PROXY_CA_CERT))
            self.assertEqual(r.text, "upstream:/secure")
            rec = self._record(self._wait_node(n0))
            self.assertEqual((rec["method"], rec["url"], rec["status"]),
                             ("GET", url, 200))
            self.assertTrue(str(mitmagick.PROXY_CA_CERT).startswith(self.tmp),
                            "must never touch the real ~/.mitmagick CA")
        finally:
            tls_up.shutdown()
            tls_up.server_close()


class PortCollision(unittest.TestCase):
    """Root cause of bug B: a proxy that 'starts' on a port someone else is
    already listening on silently loses every request to that listener."""

    def _hold(self, reuse):
        s = socket.socket()
        if reuse:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(5)
        self.addCleanup(s.close)
        return s.getsockname()[1]

    def _start_on(self, port):
        status = []
        p = mitmagick.InterceptProxy(port=port, on_status=status.append)
        ok = p.start()
        self.addCleanup(p.stop)
        return ok, p, status

    def test_held_port_start_fails(self):
        ok, p, status = self._start_on(self._hold(reuse=False))
        self.assertFalse(ok, status)
        self.assertFalse(p.running())

    def test_held_port_with_reuseaddr_start_fails(self):
        """The holder also set SO_REUSEADDR (as servers usually do, e.g. another
        MitMagick): the proxy must still not double-bind."""
        ok, p, status = self._start_on(self._hold(reuse=True))
        self.assertFalse(ok, "proxy double-bound a port already in use: %s" % status)
        self.assertFalse(p.running())

    def test_failure_is_reported(self):
        _ok, _p, status = self._start_on(self._hold(reuse=True))
        self.assertTrue(any("fail" in m.lower() or "in use" in m.lower()
                            for m in status), status)

    def test_restart_same_port_after_stop(self):
        """Exclusive binding must not break a quick stop→start on the same port."""
        port = free_port()
        ok, p, _ = self._start_on(port)
        self.assertTrue(ok)
        p.stop()
        ok2, _p2, status = self._start_on(port)
        self.assertTrue(ok2, status)


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mitmagick-winfix-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def patch(self, target, attr, value=None, **kw):
        p = (mock.patch.object(target, attr, value, **kw) if value is not None
             else mock.patch.object(target, attr, **kw))
        m = p.start()
        self.addCleanup(p.stop)
        return m


# ── self-probe / start_any (port held or hijacked) ─────────────────────────
class SelfProbeAndFallback(unittest.TestCase):
    """WSL scenario: the port is held or answered by someone else (the Linux
    MitMagick, another tool, or a Windows process forwarded into WSL)."""

    def proxy(self, port=0, **kw):
        nodes, status = [], []
        p = R.InterceptProxy(port=port, on_node=nodes.append,
                             on_status=status.append, on_show=lambda f: None, **kw)
        self.addCleanup(p.stop)
        return p, nodes, status

    def hold(self, reuse=True):
        s = socket.socket()
        if reuse:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(5)
        self.addCleanup(s.close)
        return s.getsockname()[1]

    def test_port_zero_binds_and_reports_real_port(self):
        p, _n, _s = self.proxy(0)
        self.assertTrue(p.start(), p.last_error)
        self.assertGreater(p.port, 0)
        self.assertEqual(p.last_error, "")
        self.assertTrue(p.probe())

    def test_probe_not_recorded_or_trapped(self):
        p, nodes, _s = self.proxy(0)
        p.set_intercept(True)
        p.set_scope("example.com")
        p.set_breakpoints([R.BreakpointRule(on="request", url_regex=".*",
                                            enabled=True)])
        self.assertTrue(p.start(), p.last_error)
        for _ in range(3):
            self.assertTrue(p.probe())
        time.sleep(0.2)
        self.assertEqual(nodes, [], "probe requests leaked into History")
        self.assertEqual(len(p._pending), 0, "probe got trapped by intercept")

    def test_probe_false_when_stopped(self):
        p, _n, _s = self.proxy(0)
        p.start()
        port = p.port
        p.stop()
        q, _n2, _s2 = self.proxy(port)
        self.assertFalse(q.probe())

    def test_probe_detects_foreign_answerer(self):
        """Someone else answering HTTP on our port → probe False → start False."""
        import http.server
        import threading

        class Other(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"no")

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Other)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        p, _n, _s = self.proxy(srv.server_address[1])
        # Bypass the bind (it would fail first on a held port) to exercise probe()
        self.assertFalse(p.probe())

    def test_start_any_moves_off_held_port(self):
        held = self.hold()
        p, _n, status = self.proxy(held)
        self.assertTrue(p.start_any(), p.last_error)
        self.assertNotEqual(p.port, held)
        self.assertTrue(p.running())
        self.assertIn(str(held), p.last_error, "original reason must be kept")

    def test_start_any_records_on_new_port(self):
        import http.server
        import threading
        import requests

        class Up(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        self.addCleanup(up.server_close)
        self.addCleanup(up.shutdown)
        p, nodes, _s = self.proxy(self.hold())
        self.assertTrue(p.start_any())
        sess = requests.Session()
        sess.trust_env = False
        url = "http://127.0.0.1:%d/z" % up.server_address[1]
        sess.get(url, proxies={"http": "http://127.0.0.1:%d" % p.port}, timeout=10)
        end = time.time() + 5
        while not nodes and time.time() < end:
            time.sleep(0.02)
        self.assertEqual([f.url for f in nodes], [url])

    def test_start_any_gives_up(self):
        p, _n, _s = self.proxy(self.hold())
        with mock.patch.object(R.InterceptProxy, "start", return_value=False):
            self.assertFalse(p.start_any(tries=3))


# ── app glue ────────────────────────────────────────────────────────────────
class AppGlue(Tmp):
    def setUp(self):
        super().setUp()
        self.app = R.app.__new__(R.app)
        self.status = []
        self.app._status = self.status.append
        self.app.root = mock.Mock()
        self.app.root.after.side_effect = lambda ms, fn: fn()
        self.warn = self.patch(R.messagebox, "showwarning")
        self.patch(R.messagebox, "showinfo")

    def fake_proxy(self, ok, port_after=8080, running=False, err="boom"):
        px = types.SimpleNamespace(port=8080, last_error=err)
        px.running = lambda: running

        def start_any():
            px.port = port_after
            return ok
        px.start_any = start_any
        self.app.proxy = px
        return px

    def test_start_proxy_ok_same_port_silent(self):
        self.fake_proxy(True)
        self.assertTrue(self.app._start_proxy())
        self.warn.assert_not_called()

    def test_start_proxy_already_running(self):
        self.fake_proxy(False, running=True)
        self.assertTrue(self.app._start_proxy())
        self.warn.assert_not_called()

    def test_start_proxy_port_changed_tells_user(self):
        self.fake_proxy(True, port_after=8081, err="port 8080 is already in use")
        self.assertTrue(self.app._start_proxy())
        self.warn.assert_called_once()
        title, msg = self.warn.call_args.args[:2]
        self.assertIn("8081", msg)
        self.assertIn("8080", msg)

    def test_start_proxy_failure_tells_user(self):
        self.fake_proxy(False, err="port 8080 is already in use")
        self.assertFalse(self.app._start_proxy())
        self.warn.assert_called_once()
        self.assertIn("already in use", self.warn.call_args.args[1])
        self.assertTrue(any("Proxy" in s for s in self.status))

    def test_start_proxy_startup_defers_dialog(self):
        self.fake_proxy(False)
        self.app.root.after.side_effect = None
        self.assertFalse(self.app._start_proxy(startup=True))
        self.app.root.after.assert_called_once()
        self.warn.assert_not_called()               # not until the window is up
        self.app.root.after.call_args.args[1]()
        self.warn.assert_called_once()

    def test_open_browser_refuses_dead_proxy(self):
        self.fake_proxy(False)
        popen = self.patch(R.subprocess, "Popen")
        self.app._launch_firefox = mock.Mock(return_value=True)
        self.app._launch_chromium = mock.Mock(return_value=True)
        self.app._open_browser()
        self.app._launch_firefox.assert_not_called()
        self.app._launch_chromium.assert_not_called()
        popen.assert_not_called()

    def test_open_browser_uses_bound_port(self):
        self.fake_proxy(True, port_after=8091)
        self.app.info_panel = types.SimpleNamespace(node=None)
        self.app.target_var = types.SimpleNamespace(get=lambda: "")
        self.app._launch_firefox = mock.Mock(return_value=True)
        self.app._launch_chromium = mock.Mock(return_value=False)
        self.app._open_browser()
        self.assertEqual(self.app._launch_firefox.call_args.args[1], 8091)

    def test_proxy_node_reports_record_failure(self):
        flow = types.SimpleNamespace(url="http://ex.com/x", req_headers={},
                                     method="GET", req_body=b"", status=200,
                                     reason="OK", resp_headers={}, resp_body=b"")
        panel = mock.Mock()
        panel.record_flow.side_effect = KeyError("boom")
        self.app.proxy_panel = panel
        self.app.graph_panel = mock.Mock(nodes={})
        self.app.count_var = mock.Mock()
        self.app.session = None
        self.app._proxy_node(flow)
        self.assertTrue(any("could not record" in s and "ex.com/x" in s
                            for s in self.status), self.status)


if __name__ == "__main__":
    unittest.main()
