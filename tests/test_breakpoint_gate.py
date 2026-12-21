"""Feature #2: breakpoint gate on the controller (InterceptProxy._should_break)
plus the in-place Replacer application (apply_replacer).

No network: InterceptProxy(port=0) creates the controller without starting the
listener. A ProxyFlow is built directly. The controller is created once per
class to avoid repeating ProxyCA setup.
"""
import unittest

from _bootstrap import mitmagick

InterceptProxy = mitmagick.InterceptProxy
ProxyFlow = mitmagick.ProxyFlow
BP = mitmagick.BreakpointRule
RR = mitmagick.ReplacerRule


def make_flow(method="GET", path="/a", headers=None, body=b""):
    return ProxyFlow(method, "https", "ex.com", 443, path,
                     headers if headers is not None else {"Host": "ex.com"},
                     body)


class GateBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.px = InterceptProxy(port=0, on_status=lambda m: None)

    def setUp(self):
        # Reset per-test controller state.
        self.px.intercept = False
        self.px.set_breakpoints([])
        self.px.set_replacer_rules([])


class ShouldBreak(GateBase):
    def test_intercept_off_never_breaks(self):
        self.px.intercept = False
        self.px.set_breakpoints([BP()])
        self.assertFalse(self.px._should_break(make_flow(), "request"))

    def test_on_with_no_rules_breaks_all_legacy(self):
        self.px.intercept = True
        self.px.set_breakpoints([])
        self.assertTrue(self.px._should_break(make_flow(), "request"))

    def test_on_with_only_disabled_rules_breaks_all(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(method="POST", enabled=False)])
        # No ENABLED rule => legacy break-all.
        self.assertTrue(self.px._should_break(make_flow(method="GET"),
                                              "request"))

    def test_on_with_rule_match(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(method="POST", url_regex="/login")])
        self.assertTrue(self.px._should_break(
            make_flow(method="POST", path="/login"), "request"))

    def test_on_with_rule_no_match(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(method="POST", url_regex="/login")])
        self.assertFalse(self.px._should_break(
            make_flow(method="GET", path="/login"), "request"))

    def test_header_rule_against_raw_block(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(header_regex=r"X-Token:\s*abc")])
        f = make_flow(headers={"Host": "ex.com", "X-Token": "abc"})
        self.assertTrue(self.px._should_break(f, "request"))

    def test_body_rule(self):
        self.px.intercept = True
        self.px.set_breakpoints([BP(body_regex=r"secret")])
        self.assertTrue(self.px._should_break(
            make_flow(method="POST", body=b"has secret here"), "request"))
        self.assertFalse(self.px._should_break(
            make_flow(method="POST", body=b"nothing"), "request"))


class ApplyReplacerInPlace(GateBase):
    def test_no_rules_is_noop(self):
        self.px.set_replacer_rules([])
        f = make_flow(headers={"Host": "ex.com"})
        self.px.apply_replacer(f, "request")
        self.assertEqual(f.req_headers, {"Host": "ex.com"})

    def test_header_rewrite_mutates_flow(self):
        self.px.set_replacer_rules(
            [RR(target="req_header", match="Host", replacement="evil.com")])
        f = make_flow(headers={"Host": "ex.com"})
        self.px.apply_replacer(f, "request")
        self.assertEqual(f.req_headers["Host"], "evil.com")

    def test_firstline_rewrite_changes_method(self):
        self.px.set_replacer_rules(
            [RR(target="req_firstline", match="GET", replacement="POST")])
        f = make_flow(method="GET", path="/a")
        self.px.apply_replacer(f, "request")
        self.assertEqual(f.method, "POST")

    def test_body_rewrite(self):
        self.px.set_replacer_rules(
            [RR(target="req_body", match="foo", replacement="bar")])
        f = make_flow(method="POST", body=b"foo")
        self.px.apply_replacer(f, "request")
        self.assertEqual(f.req_body, b"bar")


if __name__ == "__main__":
    unittest.main()
