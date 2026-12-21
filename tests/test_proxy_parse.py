"""Regression: the proxy's low-level HTTP message reader (_read_http_message).

This is the foundation the WS/SSE/HAR/Replacer/breakpoint work builds on, so it
must keep correctly framing bodies via Content-Length AND chunked
Transfer-Encoding. Feeds the reader a BytesIO (it only needs .readline/.read).
"""
import io
import unittest

from _bootstrap import mitmagick

read_msg = mitmagick._read_http_message


def rfile(raw_bytes):
    return io.BytesIO(raw_bytes)


class ReadHttpMessage(unittest.TestCase):
    def test_eof_returns_none(self):
        self.assertIsNone(read_msg(rfile(b"")))

    def test_blank_start_line_returns_none(self):
        self.assertIsNone(read_msg(rfile(b"\r\n")))

    def test_content_length_body(self):
        raw = (b"POST /x HTTP/1.1\r\n"
               b"Host: ex.com\r\n"
               b"Content-Length: 5\r\n"
               b"\r\n"
               b"hello")
        start, headers, body = read_msg(rfile(raw))
        self.assertEqual(start, "POST /x HTTP/1.1")
        self.assertEqual(headers["Host"], "ex.com")
        self.assertEqual(headers["Content-Length"], "5")
        self.assertEqual(body, b"hello")

    def test_no_body_when_no_length(self):
        raw = b"GET / HTTP/1.1\r\nHost: ex.com\r\n\r\n"
        start, headers, body = read_msg(rfile(raw))
        self.assertEqual(start, "GET / HTTP/1.1")
        self.assertEqual(body, b"")

    def test_chunked_body(self):
        raw = (b"POST /x HTTP/1.1\r\n"
               b"Transfer-Encoding: chunked\r\n"
               b"\r\n"
               b"5\r\nhello\r\n"
               b"6\r\n world\r\n"
               b"0\r\n\r\n")
        _start, _headers, body = read_msg(rfile(raw))
        self.assertEqual(body, b"hello world")

    def test_chunked_with_extension_on_size_line(self):
        raw = (b"POST /x HTTP/1.1\r\n"
               b"Transfer-Encoding: chunked\r\n"
               b"\r\n"
               b"5;ext=1\r\nhello\r\n"
               b"0\r\n\r\n")
        _s, _h, body = read_msg(rfile(raw))
        self.assertEqual(body, b"hello")

    def test_header_whitespace_trimmed(self):
        raw = b"GET / HTTP/1.1\r\nX-Foo:   bar  \r\n\r\n"
        _s, headers, _b = read_msg(rfile(raw))
        self.assertEqual(headers["X-Foo"], "bar")


if __name__ == "__main__":
    unittest.main()
