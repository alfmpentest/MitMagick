"""Phase-1: BreakpointRule.matches (feature #2 matcher).

matches(phase, url, method, raw_headers, body) -> bool. Empty field = wildcard;
all non-empty fields must match (AND). The proxy-gate integration isn't landed
yet — this pins the pure matcher it will call.
"""
import unittest

from _bootstrap import mitmagick

BP = mitmagick.BreakpointRule


def flow(phase="request", url="https://ex.com/a", method="GET",
         raw_headers="Host: ex.com\nX-Token: abc", body=""):
    return (phase, url, method, raw_headers, body)


class BreakpointMatch(unittest.TestCase):
    def test_disabled_never_matches(self):
        r = BP(enabled=False)
        self.assertFalse(r.matches(*flow()))

    def test_all_wildcards_match_on_request_phase(self):
        self.assertTrue(BP().matches(*flow()))

    def test_phase_gate(self):
        r = BP(on="response")
        self.assertFalse(r.matches(*flow(phase="request")))
        self.assertTrue(r.matches(*flow(phase="response")))

    def test_both_phase(self):
        r = BP(on="both")
        self.assertTrue(r.matches(*flow(phase="request")))
        self.assertTrue(r.matches(*flow(phase="response")))

    def test_method_case_insensitive(self):
        r = BP(method="post")
        self.assertTrue(r.matches(*flow(method="POST")))
        self.assertFalse(r.matches(*flow(method="GET")))

    def test_url_regex(self):
        r = BP(url_regex=r"/api/")
        self.assertTrue(r.matches(*flow(url="https://ex.com/api/x")))
        self.assertFalse(r.matches(*flow(url="https://ex.com/page")))

    def test_header_regex(self):
        r = BP(header_regex=r"X-Token:\s*abc")
        self.assertTrue(r.matches(*flow()))
        self.assertFalse(r.matches(*flow(raw_headers="Host: ex.com")))

    def test_body_regex(self):
        r = BP(body_regex=r'"admin"\s*:\s*true')
        self.assertTrue(r.matches(*flow(body='{"admin": true}')))
        self.assertFalse(r.matches(*flow(body='{"admin": false}')))

    def test_and_semantics(self):
        r = BP(method="POST", url_regex=r"/login")
        self.assertTrue(r.matches(*flow(method="POST", url="https://ex.com/login")))
        self.assertFalse(r.matches(*flow(method="GET", url="https://ex.com/login")))
        self.assertFalse(r.matches(*flow(method="POST", url="https://ex.com/x")))

    def test_bad_regex_does_not_crash_and_fails_closed(self):
        r = BP(url_regex="(unclosed")
        self.assertFalse(r.matches(*flow()))

    def test_round_trip(self):
        r = BP(on="both", url_regex=r"/x", method="POST",
               header_regex="A", body_regex="B", enabled=False)
        m = BP.from_dict(r.to_dict())
        for a in ("id", "on", "url_regex", "method", "header_regex",
                  "body_regex", "enabled"):
            self.assertEqual(getattr(m, a), getattr(r, a))

    def test_invalid_on_defaults_to_request(self):
        self.assertEqual(BP(on="bogus").on, "request")


if __name__ == "__main__":
    unittest.main()
