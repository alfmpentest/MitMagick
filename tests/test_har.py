"""Feature #4: HAR import (parse_har) — pure HAR dict/JSON → proxy record dicts.

Uses the staged fixture tests/fixtures/sample.har plus inline edge cases.
"""
import json
import os
import unittest

from _bootstrap import mitmagick

parse_har = mitmagick.parse_har

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def har(*entries):
    return {"log": {"version": "1.2", "entries": list(entries)}}


def entry(url="https://ex.com/a", method="GET", req_headers=None,
          post_text=None, status=200, resp_headers=None, resp_text=""):
    e = {"request": {"method": method, "url": url,
                     "headers": req_headers or []},
         "response": {"status": status, "statusText": "OK",
                      "headers": resp_headers or [],
                      "content": {"text": resp_text}}}
    if post_text is not None:
        e["request"]["postData"] = {"text": post_text}
    return e


class FixtureFile(unittest.TestCase):
    def test_sample_har_three_records(self):
        with open(os.path.join(FIXTURES, "sample.har"), encoding="utf-8") as f:
            recs = parse_har(f.read())
        self.assertEqual(len(recs), 3)
        methods = [r["method"] for r in recs]
        self.assertEqual(methods, ["GET", "POST", "GET"])
        login = recs[1]
        self.assertEqual(login["url"], "https://example.com/api/login")
        self.assertEqual(login["status"], 302)
        self.assertEqual(login["req_body"], '{"user":"alice","pass":"s3cret"}')

    def test_malformed_har_raises_value_error(self):
        with open(os.path.join(FIXTURES, "malformed.har"), encoding="utf-8") as f:
            text = f.read()
        with self.assertRaises(json.JSONDecodeError):
            parse_har(text)


class InputForms(unittest.TestCase):
    def test_dict_input(self):
        self.assertEqual(len(parse_har(har(entry()))), 1)

    def test_json_string_input(self):
        self.assertEqual(len(parse_har(json.dumps(har(entry())))), 1)

    def test_json_bytes_input(self):
        self.assertEqual(
            len(parse_har(json.dumps(har(entry())).encode("utf-8"))), 1)


class RecordShape(unittest.TestCase):
    def test_method_uppercased(self):
        self.assertEqual(parse_har(har(entry(method="post")))[0]["method"],
                         "POST")

    def test_host_synthesized_when_absent(self):
        r = parse_har(har(entry(url="https://ex.com/p")))[0]
        self.assertIn("Host: ex.com", r["req_head"])

    def test_host_not_duplicated_when_present(self):
        r = parse_har(har(entry(
            url="https://ex.com/p",
            req_headers=[{"name": "Host", "value": "ex.com"}])))[0]
        self.assertEqual(r["req_head"].count("Host:"), 1)

    def test_postdata_to_body_and_size(self):
        r = parse_har(har(entry(method="POST", post_text="a=1&b=2")))[0]
        self.assertEqual(r["req_body"], "a=1&b=2")
        self.assertEqual(r["req_size"], len(b"a=1&b=2"))

    def test_annotation_keys_present(self):
        r = parse_har(har(entry()))[0]
        self.assertEqual((r["tags"], r["note"], r["flag"]), ([], "", ""))
        self.assertEqual(r["source"], "proxy")


class Tolerance(unittest.TestCase):
    def test_missing_response_status_none(self):
        e = {"request": {"method": "GET", "url": "https://ex.com/a"}}
        self.assertIsNone(parse_har(har(e))[0]["status"])

    def test_status_zero_normalized_to_none(self):
        self.assertIsNone(parse_har(har(entry(status=0)))[0]["status"])

    def test_entry_without_url_skipped(self):
        good = entry(url="https://ex.com/a")
        bad = {"request": {"method": "GET", "url": ""}}
        self.assertEqual(len(parse_har(har(bad, good))), 1)

    def test_empty_log(self):
        self.assertEqual(parse_har({"log": {}}), [])

    def test_empty_dict(self):
        self.assertEqual(parse_har({}), [])


class Ids(unittest.TestCase):
    def test_ids_unique_and_int(self):
        recs = parse_har(har(entry(), entry(url="https://ex.com/b"),
                             entry(url="https://ex.com/c")))
        ids = [r["id"] for r in recs]
        self.assertTrue(all(isinstance(i, int) for i in ids))
        self.assertEqual(len(set(ids)), len(ids))


if __name__ == "__main__":
    unittest.main()
