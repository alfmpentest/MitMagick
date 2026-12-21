"""Regression: SiteNode.to_dict() / from_dict() JSON round-trip.

The new SQLite autosave/snapshot work (feature #10) must NOT break the existing
JSON export/load. This pins the round-trip so a reload reconstructs an identical
node, including the backward-compat paths (legacy 'api' type, probe_state
inference, missing-key tolerance).
"""
import unittest

from _bootstrap import mitmagick

SiteNode = mitmagick.SiteNode


class SiteNodeRoundTrip(unittest.TestCase):
    def _full_node(self):
        n = SiteNode("https://ex.com/a?x=1", "endpoint", parent_url="https://ex.com/")
        n.title = "A"
        n.status_code = 200
        n.content_type = "text/html"
        n.get_params = {"x": ["1"]}
        n.post_params = {"y": ["2"]}
        n.links = ["https://ex.com/b"]
        n.forms = [{"action": "/f", "method": "post", "inputs": ["u"]}]
        n.headers = {"Server": "nginx"}
        n.ai_insight = "insight"
        n.text_content = "hello"
        n.raw_html = "<html>hello</html>"
        n.req_method = "GET"
        n.req_url = "https://ex.com/a?x=1"
        n.req_headers = {"Accept": "*/*"}
        n.req_body = ""
        n.out_requests = [{"method": "POST", "url": "https://ex.com/api",
                           "params": {}, "via": "fetch"}]
        n.resp_status = 200
        n.resp_reason = "OK"
        n.resp_headers = {"Content-Type": "text/html"}
        n.resp_body = "hello"
        n.scanned = True
        n.edited = True
        n.probe_state = "ok"
        n.error_reason = ""
        n.locale_variants = ["pt", "ar"]
        n.shell_name = "shell.jpg"
        n.shell_param = "cmd"
        n.shell_method = "POST"
        return n

    def test_full_round_trip_preserves_fields(self):
        n = self._full_node()
        d = n.to_dict()
        m = SiteNode.from_dict(d)
        for attr in ("url", "node_type", "parent_url", "title", "status_code",
                     "content_type", "get_params", "post_params", "links",
                     "forms", "headers", "ai_insight", "text_content",
                     "raw_html", "req_method", "req_url", "req_headers",
                     "req_body", "out_requests", "resp_status", "resp_reason",
                     "resp_headers", "resp_body", "scanned", "edited",
                     "probe_state", "error_reason", "locale_variants",
                     "shell_name", "shell_param", "shell_method"):
            self.assertEqual(getattr(n, attr), getattr(m, attr),
                             msg=f"field {attr!r} did not survive round-trip")

    def test_double_round_trip_is_stable(self):
        n = self._full_node()
        self.assertEqual(n.to_dict(),
                         SiteNode.from_dict(SiteNode.from_dict(n.to_dict())
                                            .to_dict()).to_dict())

    def test_legacy_api_type_normalized_to_endpoint(self):
        self.assertEqual(SiteNode.from_dict({"url": "u", "node_type": "api"})
                         .node_type, "endpoint")

    def test_missing_keys_tolerated(self):
        m = SiteNode.from_dict({})
        self.assertEqual(m.url, "")
        self.assertEqual(m.node_type, "page")
        self.assertEqual(m.get_params, {})

    def test_probe_state_inferred_for_old_exports(self):
        # No probe_state key + a real status => 'ok'.
        self.assertEqual(
            SiteNode.from_dict({"url": "u", "status_code": 200}).probe_state,
            "ok")
        # No probe_state key + no status => 'error' (the probe never landed).
        self.assertEqual(
            SiteNode.from_dict({"url": "u"}).probe_state, "error")

    def test_shell_method_uppercased(self):
        self.assertEqual(
            SiteNode.from_dict({"url": "u", "shell_method": "post"})
            .shell_method, "POST")


if __name__ == "__main__":
    unittest.main()
