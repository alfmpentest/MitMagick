"""Regression (plain-HTTP POST body loss): handle() parses the body via
Content-Length, so _serve_plain must receive and forward that already-parsed
body rather than re-reading an empty socket.

Full loopback integration: raw client → InterceptProxy (plain HTTP, absolute-form
request) → loopback echo origin. No external network. Skips cleanly if requests
is unavailable or a loopback socket can't bind.
"""
import http.server
import socket
import threading
import unittest

from _bootstrap import mitmagick


class _EchoHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):            # silence the server's stderr logging
        pass

    def _echo(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Echo-Len", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    do_POST = _echo
    do_GET = _echo


@unittest.skipUnless(mitmagick.REQUESTS_AVAILABLE, "requests not installed")
class PlainHttpPostBody(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = http.server.HTTPServer(("127.0.0.1", 0), _EchoHandler)
        cls.origin_port = cls.origin.server_address[1]
        cls.origin_thread = threading.Thread(
            target=cls.origin.serve_forever, daemon=True)
        cls.origin_thread.start()

        cls.px = mitmagick.InterceptProxy(port=0, on_status=lambda m: None)
        if not cls.px.start():
            cls.origin.shutdown()
            cls.origin.server_close()
            raise unittest.SkipTest("proxy could not bind")
        cls.proxy_port = cls.px._server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        try:
            cls.px.stop()
        finally:
            cls.origin.shutdown()
            cls.origin.server_close()

    def _through_proxy(self, method, body=b""):
        origin = f"127.0.0.1:{self.origin_port}"
        req = (f"{method} http://{origin}/echo HTTP/1.1\r\n"
               f"Host: {origin}\r\n"
               f"Content-Length: {len(body)}\r\n"
               f"Connection: close\r\n\r\n").encode("ascii") + body
        with socket.create_connection(("127.0.0.1", self.proxy_port),
                                      timeout=10) as s:
            s.sendall(req)
            chunks = []
            while True:
                d = s.recv(4096)
                if not d:
                    break
                chunks.append(d)
        return b"".join(chunks)

    def _resp_body(self, raw):
        return raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""

    def test_post_body_survives(self):
        raw = self._through_proxy("POST", b"hello world")
        self.assertIn(b"200", raw.split(b"\r\n", 1)[0])
        self.assertEqual(self._resp_body(raw), b"hello world")
        self.assertIn(b"X-Echo-Len: 11", raw)   # origin actually got 11 bytes

    def test_larger_post_body(self):
        payload = b"x=" + b"A" * 5000
        raw = self._through_proxy("POST", payload)
        self.assertEqual(self._resp_body(raw), payload)

    def test_json_post_body(self):
        payload = b'{"action":"flag","flow_id":7,"flag":"red"}'
        raw = self._through_proxy("POST", payload)
        self.assertEqual(self._resp_body(raw), payload)

    def test_get_without_body_still_ok(self):
        raw = self._through_proxy("GET", b"")
        self.assertIn(b"200", raw.split(b"\r\n", 1)[0])
        self.assertEqual(self._resp_body(raw), b"")


if __name__ == "__main__":
    unittest.main()
