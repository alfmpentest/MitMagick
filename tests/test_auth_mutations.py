"""Regression baseline for the existing auth modes (scan._auth_mutations).

Backend is adding NTLM + client-cert/mTLS to the credential dict. These tests
pin the behavior of the SIX modes that already ship (Bearer / Basic / API-key /
header / Cookie / Form) so the new work can't silently change them. When the
unified credential-dict schema lands (Q-SCHEMA-3), extend this file with the
NTLM/mTLS descriptor shapes.

`_auth_mutations(cred) -> (headers_dict, cookie_str)`.
"""
import base64
import unittest

from _bootstrap import mitmagick

mut = mitmagick.scan._auth_mutations


class ExistingAuthModes(unittest.TestCase):
    def test_none_and_empty(self):
        self.assertEqual(mut(None), ({}, ""))
        self.assertEqual(mut({}), ({}, ""))
        self.assertEqual(mut({"type": "none"}), ({}, ""))

    def test_basic(self):
        headers, cookie = mut({"type": "basic", "username": "alice",
                               "password": "s3cret"})
        expected = "Basic " + base64.b64encode(b"alice:s3cret").decode("ascii")
        self.assertEqual(headers["Authorization"], expected)
        self.assertEqual(cookie, "")

    def test_basic_empty_credentials_still_encodes_colon(self):
        headers, _ = mut({"type": "basic"})
        self.assertEqual(headers["Authorization"],
                         "Basic " + base64.b64encode(b":").decode("ascii"))

    def test_bearer_adds_prefix(self):
        headers, _ = mut({"type": "bearer", "token": "abc.def.ghi"})
        self.assertEqual(headers["Authorization"], "Bearer abc.def.ghi")

    def test_bearer_keeps_existing_prefix(self):
        headers, _ = mut({"type": "bearer", "token": "Bearer abc.def"})
        self.assertEqual(headers["Authorization"], "Bearer abc.def")

    def test_bearer_empty_token_injects_nothing(self):
        headers, cookie = mut({"type": "bearer", "token": "   "})
        self.assertEqual(headers, {})
        self.assertEqual(cookie, "")

    def test_apikey_default_header(self):
        headers, _ = mut({"type": "apikey", "key": "K"})
        self.assertEqual(headers, {"X-API-Key": "K"})

    def test_apikey_custom_header(self):
        headers, _ = mut({"type": "apikey", "key": "K", "header": "X-Token"})
        self.assertEqual(headers, {"X-Token": "K"})

    def test_apikey_blank_header_falls_back_to_default(self):
        headers, _ = mut({"type": "apikey", "key": "K", "header": "   "})
        self.assertEqual(headers, {"X-API-Key": "K"})

    def test_header_mode(self):
        headers, _ = mut({"type": "header", "name": "X-Custom", "value": "v"})
        self.assertEqual(headers, {"X-Custom": "v"})

    def test_header_mode_blank_name_noop(self):
        headers, _ = mut({"type": "header", "name": "  ", "value": "v"})
        self.assertEqual(headers, {})

    def test_cookie_mode(self):
        headers, cookie = mut({"type": "cookie",
                               "cookie": "session=abc; theme=dark"})
        self.assertEqual(headers, {})
        self.assertEqual(cookie, "session=abc; theme=dark")

    def test_form_yields_nothing_here(self):
        # Form login is performed in the browser, not by header injection.
        self.assertEqual(mut({"type": "form", "username": "a",
                              "password": "b"}), ({}, ""))


if __name__ == "__main__":
    unittest.main()
