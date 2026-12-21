"""Feature #15: report builder + exporters (HTML / Markdown / XML / JSON).

Pure/import-safe. All anchors are deterministic given a fixed meta['generated'].
report_collect_from_app is IMPURE glue and is NOT tested here.
"""
import json
import unittest
import xml.etree.ElementTree as ET

from _bootstrap import mitmagick

build = mitmagick.report_build
to_html = mitmagick.report_to_html
to_md = mitmagick.report_to_markdown
to_xml = mitmagick.report_to_xml
to_json = mitmagick.report_to_json
render = mitmagick.render_report

SiteNode = mitmagick.SiteNode

FIXED_META = {"generated": "2026-01-01 00:00:00"}


def sample_report():
    n1 = SiteNode("http://x/a", node_type="endpoint")
    n1.status_code = 200
    n2 = {"url": "http://x/b", "node_type": "page",
          "response": {"status": 404}, "title": "NF"}
    history = [
        {"id": 1, "method": "GET", "url": "http://x/a", "status": 200,
         "flag": "red", "note": "n1", "tags": ["t1", "t2"]},
        {"id": 2, "method": "POST", "url": "http://x/<script>", "status": None},
    ]
    return build(meta=dict(FIXED_META), nodes=[n1, n2], history=history,
                 fingerprints={"http://x": {"fp": "nginx"}})


class Summary(unittest.TestCase):
    def test_summary_anchor(self):
        rep = sample_report()
        self.assertEqual(rep["summary"], {
            "node_count": 2, "history_count": 2, "fingerprint_count": 1,
            "flagged_count": 1,
            "by_type": {"endpoint": 1, "page": 1},
            "by_status": {"2xx": 1, "4xx": 1},
        })

    def test_report_keys(self):
        rep = sample_report()
        for k in ("meta", "summary", "nodes", "history", "fingerprints"):
            self.assertIn(k, rep)


class Determinism(unittest.TestCase):
    def test_all_formats_deterministic(self):
        rep = sample_report()
        for fmt in ("html", "markdown", "xml", "json"):
            self.assertEqual(render(rep, fmt), render(rep, fmt))

    def test_json_round_trips_summary(self):
        rep = sample_report()
        self.assertEqual(json.loads(to_json(rep))["summary"]["node_count"], 2)


class Escaping(unittest.TestCase):
    def _report_with_hostile_text(self):
        n = SiteNode("http://x/c", node_type="page")
        n.title = "Hi <b>"
        hist = [{"id": 1, "method": "GET", "url": "http://x/<script>",
                 "status": 200}]
        return build(meta=dict(FIXED_META), nodes=[n], history=hist)

    def test_html_escapes_and_no_breakout(self):
        html = to_html(self._report_with_hostile_text())
        self.assertIn("Hi &lt;b&gt;", html)
        self.assertIn("http://x/&lt;script&gt;", html)
        # the injected breakout must not survive verbatim
        self.assertNotIn("x/<script>", html)

    def test_xml_escapes_and_parses(self):
        xml = to_xml(self._report_with_hostile_text())
        self.assertIn("&lt;script&gt;", xml)
        self.assertNotIn("x/<script>", xml)
        ET.fromstring(xml)  # well-formed or raises


class FormatSelection(unittest.TestCase):
    def test_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(sample_report(), "pdf")

    def test_formats_table(self):
        keys = [k for k, _label in mitmagick.REPORT_FORMATS]
        self.assertEqual(keys, ["html", "markdown", "xml", "json"])
        self.assertEqual(mitmagick.REPORT_EXT["markdown"], ".md")


class EmptyReport(unittest.TestCase):
    def test_empty_renders_nonempty_everywhere(self):
        rep = build()
        for fmt in ("html", "markdown", "xml", "json"):
            out = render(rep, fmt)
            self.assertTrue(out and out.strip(), f"{fmt} empty")
        ET.fromstring(render(rep, "xml"))  # still well-formed
        json.loads(render(rep, "json"))    # still valid JSON


class FingerprintShapes(unittest.TestCase):
    def test_accepts_plain_string_map(self):
        rep = build(meta=dict(FIXED_META), fingerprints={"http://x": "nginx"})
        self.assertEqual(rep["summary"]["fingerprint_count"], 1)

    def test_accepts_list_of_dicts(self):
        rep = build(meta=dict(FIXED_META),
                    fingerprints=[{"target": "http://x", "text": "nginx"}])
        self.assertEqual(rep["summary"]["fingerprint_count"], 1)


if __name__ == "__main__":
    unittest.main()
