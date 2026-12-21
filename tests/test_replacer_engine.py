"""Feature #3: Replacer apply-engine (apply_replacers) + _raw_header_block.

apply_replacers(rules, phase, url, firstline, headers, body)
    -> (firstline, headers, body, applied)   # copies; inputs not mutated
"""
import unittest

from _bootstrap import mitmagick

apply = mitmagick.apply_replacers
RR = mitmagick.ReplacerRule
raw_block = mitmagick._raw_header_block


def req(rules, url="https://ex.com/a", firstline="GET /a HTTP/1.1",
        headers=None, body=""):
    return apply(rules, "request", url, firstline,
                 headers if headers is not None else {"Host": "ex.com"}, body)


class HeaderRules(unittest.TestCase):
    def test_set_existing_case_insensitive(self):
        fl, h, b, n = req([RR(target="req_header", match="host",
                              replacement="evil.com")])
        self.assertEqual(h["Host"], "evil.com")  # original-case key kept
        self.assertEqual(n, 1)

    def test_add_when_absent(self):
        _fl, h, _b, n = req([RR(target="req_header", match="X-New",
                                replacement="1")])
        self.assertEqual(h["X-New"], "1")
        self.assertEqual(n, 1)

    def test_delete_with_empty_replacement(self):
        _fl, h, _b, n = req([RR(target="req_header", match="Host",
                                replacement="")],
                            headers={"Host": "ex.com", "Keep": "y"})
        self.assertNotIn("Host", h)
        self.assertIn("Keep", h)
        self.assertEqual(n, 1)

    def test_delete_absent_header_is_noop(self):
        _fl, _h, _b, n = req([RR(target="req_header", match="Nope",
                                 replacement="")])
        self.assertEqual(n, 0)

    def test_blank_match_skipped(self):
        _fl, _h, _b, n = req([RR(target="req_header", match="   ",
                                 replacement="x")])
        self.assertEqual(n, 0)


class BodyAndFirstline(unittest.TestCase):
    def test_literal_body(self):
        _fl, _h, b, n = req([RR(target="req_body", match="foo",
                                replacement="bar")], body="a foo b foo")
        self.assertEqual(b, "a bar b bar")
        self.assertEqual(n, 1)

    def test_regex_body(self):
        _fl, _h, b, n = req([RR(target="req_body", match=r"\d+",
                                replacement="N", is_regex=True)],
                            body="id=123&p=45")
        self.assertEqual(b, "id=N&p=N")
        self.assertEqual(n, 1)

    def test_bad_regex_fails_closed(self):
        _fl, _h, b, n = req([RR(target="req_body", match="(unclosed",
                                replacement="x", is_regex=True)], body="keep")
        self.assertEqual(b, "keep")
        self.assertEqual(n, 0)

    def test_firstline_rewrite(self):
        fl, _h, _b, n = req([RR(target="req_firstline", match="GET",
                                replacement="POST")],
                            firstline="GET /a HTTP/1.1")
        self.assertEqual(fl, "POST /a HTTP/1.1")
        self.assertEqual(n, 1)

    def test_body_noop_counts_zero(self):
        _fl, _h, _b, n = req([RR(target="req_body", match="absent",
                                 replacement="x")], body="hello")
        self.assertEqual(n, 0)


class PhaseAndScopeAndEnable(unittest.TestCase):
    def test_request_rule_ignored_in_response_phase(self):
        rules = [RR(target="req_header", match="Host", replacement="x")]
        _fl, h, _b, n = apply(rules, "response", "https://ex.com/a",
                              "HTTP/1.1 200 OK", {"Host": "ex.com"}, "")
        self.assertEqual(n, 0)
        self.assertEqual(h["Host"], "ex.com")

    def test_response_rule_applies_in_response_phase(self):
        rules = [RR(target="resp_header", match="Server", replacement="x")]
        _fl, h, _b, n = apply(rules, "response", "https://ex.com/a",
                              "HTTP/1.1 200 OK", {"Server": "nginx"}, "")
        self.assertEqual(h["Server"], "x")
        self.assertEqual(n, 1)

    def test_url_regex_gate(self):
        rule = RR(target="req_header", match="X", replacement="1",
                  url_regex=r"/api/")
        self.assertEqual(req([rule], url="https://ex.com/api/x")[3], 1)
        self.assertEqual(req([rule], url="https://ex.com/page")[3], 0)

    def test_bad_url_regex_skips_rule(self):
        rule = RR(target="req_header", match="X", replacement="1",
                  url_regex="(bad")
        self.assertEqual(req([rule])[3], 0)

    def test_disabled_rule_skipped(self):
        _fl, h, _b, n = req([RR(target="req_header", match="Host",
                                replacement="x", enabled=False)])
        self.assertEqual(n, 0)
        self.assertEqual(h["Host"], "ex.com")

    def test_inputs_not_mutated(self):
        headers = {"Host": "ex.com"}
        req([RR(target="req_header", match="Host", replacement="x")],
            headers=headers)
        self.assertEqual(headers, {"Host": "ex.com"})  # caller's dict untouched

    def test_multiple_rules_count(self):
        _fl, _h, _b, n = req(
            [RR(target="req_header", match="A", replacement="1"),
             RR(target="req_header", match="B", replacement="2")])
        self.assertEqual(n, 2)


class RawHeaderBlock(unittest.TestCase):
    def test_render(self):
        self.assertEqual(raw_block({"Host": "ex.com", "X-A": "1"}),
                         "Host: ex.com\nX-A: 1")

    def test_empty(self):
        self.assertEqual(raw_block({}), "")
        self.assertEqual(raw_block(None), "")


if __name__ == "__main__":
    unittest.main()
