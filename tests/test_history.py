"""Feature #5: history backend — rich filter, full-text regex search, two-message
diff. Pure functions over plain record dicts.

Record fields used: method, status (int|None), url, tags, note, and the search
subjects req_head / req_body / resp_head / resp_body.
"""
import unittest

from _bootstrap import mitmagick

matches = mitmagick.history_matches_filter
hfilter = mitmagick.history_filter
hsearch = mitmagick.history_search
haystack = mitmagick.history_search_haystack
hdiff = mitmagick.history_diff


def rec(i=1, method="GET", status=200, url="https://ex.com/a", tags=None,
        note="", req_head="", req_body="", resp_head="", resp_body=""):
    return {"id": i, "method": method, "status": status, "url": url,
            "tags": tags or [], "note": note, "req_head": req_head,
            "req_body": req_body, "resp_head": resp_head, "resp_body": resp_body}


class MatchesFilter(unittest.TestCase):
    def test_blank_is_wildcard(self):
        self.assertTrue(matches(rec()))

    def test_method_comma_alts(self):
        self.assertTrue(matches(rec(method="POST"), method="GET,POST"))
        self.assertFalse(matches(rec(method="DELETE"), method="GET,POST"))

    def test_method_case_insensitive(self):
        self.assertTrue(matches(rec(method="get"), method="GET"))

    def test_status_exact(self):
        self.assertTrue(matches(rec(status=404), status="404"))
        self.assertFalse(matches(rec(status=200), status="404"))

    def test_status_class_wildcard(self):
        self.assertTrue(matches(rec(status=204), status="2xx"))
        self.assertTrue(matches(rec(status=418), status="4XX"))  # case-insensitive
        self.assertFalse(matches(rec(status=301), status="2xx"))

    def test_status_comma_alts(self):
        self.assertTrue(matches(rec(status=404), status="2xx,404"))
        self.assertTrue(matches(rec(status=200), status="2xx,404"))

    def test_status_none_never_matches_a_spec(self):
        self.assertFalse(matches(rec(status=None), status="2xx"))

    def test_tag_substring_case_insensitive(self):
        self.assertTrue(matches(rec(tags=["AuthBypass"]), tag="auth"))
        self.assertFalse(matches(rec(tags=["xss"]), tag="auth"))

    def test_note_substring(self):
        self.assertTrue(matches(rec(note="check this SQLi"), note="sqli"))
        self.assertFalse(matches(rec(note="nothing"), note="sqli"))

    def test_url_regex(self):
        self.assertTrue(matches(rec(url="https://ex.com/api/x"), url_regex=r"/api/"))
        self.assertFalse(matches(rec(url="https://ex.com/p"), url_regex=r"/api/"))

    def test_bad_url_regex_matches_nothing(self):
        self.assertFalse(matches(rec(), url_regex="(unclosed"))

    def test_and_semantics(self):
        r = rec(method="POST", status=200, tags=["auth"])
        self.assertTrue(matches(r, method="POST", status="2xx", tag="auth"))
        self.assertFalse(matches(r, method="POST", status="4xx", tag="auth"))


class Filter(unittest.TestCase):
    def test_filter_narrows(self):
        recs = [rec(1, method="GET"), rec(2, method="POST"),
                rec(3, method="POST", status=500)]
        out = hfilter(recs, method="POST", status="5xx")
        self.assertEqual([r["id"] for r in out], [3])

    def test_empty_filter_passes_all(self):
        recs = [rec(1), rec(2)]
        self.assertEqual(len(hfilter(recs)), 2)


class Search(unittest.TestCase):
    def test_haystack_spans_all_four(self):
        h = haystack(rec(req_head="A", req_body="B", resp_head="C", resp_body="D"))
        self.assertEqual(h, "A\nB\nC\nD")

    def test_match_in_request_header(self):
        r = rec(req_head="X-Secret: 1")
        self.assertEqual(len(hsearch([r], r"X-Secret")), 1)

    def test_match_in_response_body(self):
        r = rec(resp_body='{"flag":"FLAG{x}"}')
        self.assertEqual(len(hsearch([r], r"FLAG\{.*\}")), 1)

    def test_no_match(self):
        self.assertEqual(hsearch([rec(resp_body="nothing")], "absent"), [])

    def test_empty_query_returns_all(self):
        recs = [rec(1), rec(2)]
        self.assertEqual(len(hsearch(recs, "")), 2)

    def test_bad_regex_returns_empty(self):
        self.assertEqual(hsearch([rec(resp_body="x")], "(unclosed"), [])

    def test_substring_mode_case_insensitive(self):
        r = rec(resp_body="Hello World")
        self.assertEqual(len(hsearch([r], "hello world", is_regex=False)), 1)
        # as a regex the parens/space would be literal; substring mode ignores case
        self.assertEqual(len(hsearch([r], "HELLO", is_regex=False)), 1)


class Diff(unittest.TestCase):
    def test_identical_is_empty(self):
        a = rec(req_head="GET /a HTTP/1.1\nHost: ex.com", req_body="x")
        b = rec(req_head="GET /a HTTP/1.1\nHost: ex.com", req_body="x")
        self.assertEqual(hdiff(a, b, which="request"), [])

    def test_differing_request_shows_changes(self):
        a = rec(req_head="GET /a HTTP/1.1")
        b = rec(req_head="POST /a HTTP/1.1")
        lines = hdiff(a, b, which="request")
        self.assertTrue(lines)
        self.assertTrue(any(l.startswith("-GET") for l in lines))
        self.assertTrue(any(l.startswith("+POST") for l in lines))

    def test_response_side(self):
        a = rec(resp_body="v1")
        b = rec(resp_body="v2")
        lines = hdiff(a, b, which="response")
        self.assertTrue(any(l.startswith("-v1") for l in lines))
        self.assertTrue(any(l.startswith("+v2") for l in lines))


if __name__ == "__main__":
    unittest.main()
