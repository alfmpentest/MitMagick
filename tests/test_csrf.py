"""Feature #7/#13: anti-CSRF token detection + refresh (pure).

find_csrf_tokens / csrf_body_has_token / csrf_refresh_body. The integration path
send_raw_request(..., csrf=...) + helper._fetch_csrf_tokens does live I/O and is
covered by the discovery manual checklist, not here.
"""
import unittest

from _bootstrap import mitmagick

find = mitmagick.find_csrf_tokens
body_has = mitmagick.csrf_body_has_token
refresh = mitmagick.csrf_refresh_body


class FindTokens(unittest.TestCase):
    def test_hidden_input_and_meta_mix(self):
        html = ('<input type="hidden" name="csrf_token" value="ABC">'
                '<meta name="csrf-token" content="MTOK">')
        self.assertEqual(find(html),
                         {"csrf_token": "ABC", "csrf-token": "MTOK"})

    def test_name_value_order_swap(self):
        self.assertEqual(
            find('<input value="XYZ" name="authenticity_token">'),
            {"authenticity_token": "XYZ"})

    def test_single_quotes(self):
        self.assertEqual(find("<input name='csrfmiddlewaretoken' value='Q'>"),
                         {"csrfmiddlewaretoken": "Q"})

    def test_non_heuristic_ignored_unless_listed(self):
        self.assertEqual(find('<input name="mytok" value="V">'), {})
        self.assertEqual(find('<input name="mytok" value="V">',
                              field_names=("mytok",)),
                         {"mytok": "V"})

    def test_heuristic_names(self):
        for n in ("csrf_token", "xsrf", "authenticity_token",
                  "__RequestVerificationToken", "csrfmiddlewaretoken",
                  "_token", "nonce"):
            self.assertIn(n, find(f'<input name="{n}" value="v">'))

    def test_first_seen_order(self):
        html = ('<input name="_token" value="1">'
                '<input name="csrf_token" value="2">')
        self.assertEqual(list(find(html).keys()), ["_token", "csrf_token"])

    def test_empty(self):
        self.assertEqual(find(""), {})


class BodyHasToken(unittest.TestCase):
    def test_urlencoded(self):
        self.assertTrue(body_has("a=1&csrf_token=X&b=2"))

    def test_json(self):
        self.assertTrue(body_has('{"csrf_token":"X"}'))

    def test_none(self):
        self.assertFalse(body_has("a=1&b=2"))
        self.assertFalse(body_has(""))

    def test_custom_field(self):
        self.assertFalse(body_has("mytok=1"))
        self.assertTrue(body_has("mytok=1", field_names=("mytok",)))


class RefreshBody(unittest.TestCase):
    def test_urlencoded_substitutes(self):
        self.assertEqual(refresh("csrf_token=OLD&b=2", {"csrf_token": "NEW"}),
                         "csrf_token=NEW&b=2")

    def test_urlencoded_url_encodes_value(self):
        self.assertEqual(refresh("csrf_token=OLD", {"csrf_token": "N E"}),
                         "csrf_token=N%20E")

    def test_json_substitutes(self):
        self.assertEqual(refresh('{"csrf_token":"OLD","b":2}',
                                 {"csrf_token": "NEW"}),
                         '{"csrf_token":"NEW","b":2}')

    def test_field_absent_is_noop(self):
        self.assertEqual(refresh("b=2", {"csrf_token": "N"}), "b=2")

    def test_other_body_fields_untouched(self):
        out = refresh("csrf_token=OLD&keep=ME", {"csrf_token": "NEW"})
        self.assertIn("keep=ME", out)

    def test_token_absent_from_tokens_untouched(self):
        # a body field not present in `tokens` is left alone
        self.assertEqual(refresh("csrf_token=OLD&x=1", {}),
                         "csrf_token=OLD&x=1")


if __name__ == "__main__":
    unittest.main()
