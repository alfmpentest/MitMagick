"""Regression: textual HTTP helpers used by Repeater/Fuzzer editors.

parse_raw_request / parse_raw_response / split_req_body / combine_req_body.
These underpin replay/fuzz (features #1, #13, #14) so their parsing contract is
pinned here before the anti-CSRF refresh and payload processors build on them.
"""
import unittest

from _bootstrap import mitmagick

h = mitmagick.helper


class ParseRawRequest(unittest.TestCase):
    def test_relative_path_uses_host_header(self):
        method, url, headers, body = h.parse_raw_request(
            "GET /a?x=1 HTTP/1.1\nHost: ex.com\n\n", "")
        self.assertEqual(method, "GET")
        self.assertEqual(url, "https://ex.com/a?x=1")
        self.assertEqual(headers["Host"], "ex.com")
        self.assertEqual(body, "")

    def test_absolute_url_in_request_line(self):
        _m, url, _h, _b = h.parse_raw_request(
            "GET http://ex.com/a HTTP/1.1\n\n", "https://other")
        self.assertEqual(url, "http://ex.com/a")

    def test_base_url_supplies_scheme_and_host(self):
        _m, url, _h, _b = h.parse_raw_request(
            "GET /p HTTP/1.1\n\n", "http://base.example")
        self.assertEqual(url, "http://base.example/p")

    def test_method_uppercased(self):
        method, *_ = h.parse_raw_request("post /x HTTP/1.1\nHost: e\n\n", "")
        self.assertEqual(method, "POST")

    def test_body_preserved(self):
        _m, _u, _h, body = h.parse_raw_request(
            "POST /x HTTP/1.1\nHost: e\n\n{\"k\":1}", "")
        self.assertEqual(body, '{"k":1}')

    def test_malformed_first_line_returns_none(self):
        self.assertIsNone(h.parse_raw_request("", "http://e"))
        self.assertIsNone(h.parse_raw_request("   \n\n", "http://e"))


class ParseRawResponse(unittest.TestCase):
    def test_basic(self):
        status, reason, headers, body = h.parse_raw_response(
            "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>hi</p>")
        self.assertEqual(status, 200)
        self.assertEqual(reason, "OK")
        self.assertEqual(headers["Content-Type"], "text/html")
        self.assertEqual(body, "<p>hi</p>")

    def test_malformed_returns_none(self):
        self.assertIsNone(h.parse_raw_response("not a response"))


class SplitCombineBody(unittest.TestCase):
    def test_split_at_blank_line(self):
        head, body = h.split_req_body("GET / HTTP/1.1\nHost: e\n\nbody")
        self.assertEqual(head, "GET / HTTP/1.1\nHost: e")
        self.assertEqual(body, "body")

    def test_split_no_blank_line(self):
        head, body = h.split_req_body("GET / HTTP/1.1\nHost: e")
        self.assertEqual(head, "GET / HTTP/1.1\nHost: e")
        self.assertEqual(body, "")

    def test_combine_body_is_authoritative(self):
        # An inline body in the request editor is dropped in favour of the Body box.
        out = h.combine_req_body("POST / HTTP/1.1\nHost: e\n\nOLD", "NEW")
        self.assertEqual(out, "POST / HTTP/1.1\nHost: e\n\nNEW")

    def test_combine_empty_body_keeps_request_unchanged(self):
        req = "POST / HTTP/1.1\nHost: e\n\ninline"
        self.assertEqual(h.combine_req_body(req, ""), req)


if __name__ == "__main__":
    unittest.main()
