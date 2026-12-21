"""Feature #8: transport-level auth mapper auth_requests_kwargs (NTLM + mTLS).

NTLM/mTLS are requests transport knobs, NOT header mutations — they live here,
while the 6 original types stay in scan._auth_mutations (pinned in
test_auth_mutations.py). This closes the unit-test plan for the 8-feature batch.
"""
import unittest
from unittest import mock

from _bootstrap import mitmagick

kwargs = mitmagick.auth_requests_kwargs
clean = mitmagick._clean_auth_kwargs
bc = mitmagick.blank_credential


def cred(t, **fields):
    c = bc(t)
    c.update(fields)
    return c


class NtlmDegradation(unittest.TestCase):
    """requests_ntlm absent. Forced via the flag so the result doesn't depend on
    the interpreter (Windows Python has requests_ntlm installed)."""

    def setUp(self):
        p = mock.patch.object(mitmagick, "REQUESTS_NTLM_AVAILABLE", False)
        p.start()
        self.addCleanup(p.stop)

    def test_ntlm_graceful_when_lib_absent(self):
        # requests_ntlm absent: must NOT crash — returns an _auth_error the
        # caller logs, then sends unauthenticated.
        out = kwargs(cred("ntlm", domain="CORP", username="alice",
                          password="pw"))
        self.assertIn("_auth_error", out)
        self.assertIn("requests_ntlm", out["_auth_error"])
        self.assertNotIn("auth", out)  # no live auth object produced

    def test_ntlm_error_stripped_by_clean(self):
        out = kwargs(cred("ntlm", username="u", password="p"))
        self.assertEqual(clean(out), {})  # nothing splats into requests


class Mtls(unittest.TestCase):
    def test_cert_and_key(self):
        self.assertEqual(
            kwargs(cred("mtls", cert_path="/c.pem", key_path="/k.pem")),
            {"cert": ("/c.pem", "/k.pem")})

    def test_cert_only(self):
        self.assertEqual(kwargs(cred("mtls", cert_path="/c.pem")),
                         {"cert": "/c.pem"})

    def test_ca_bundle_adds_verify(self):
        out = kwargs(cred("mtls", cert_path="/c.pem", key_path="/k.pem",
                          ca_path="/ca.pem"))
        self.assertEqual(out["verify"], "/ca.pem")

    def test_encrypted_key_warns(self):
        out = kwargs(cred("mtls", cert_path="/c.pem", key_path="/k.pem",
                          key_password="secret"))
        self.assertIn("_auth_warn", out)
        self.assertEqual(out["cert"], ("/c.pem", "/k.pem"))

    def test_no_cert_is_error(self):
        out = kwargs(cred("mtls"))
        self.assertIn("_auth_error", out)
        self.assertNotIn("cert", out)

    def test_warn_stripped_but_cert_kept(self):
        out = kwargs(cred("mtls", cert_path="/c.pem", key_path="/k.pem",
                          key_password="secret"))
        self.assertEqual(clean(out), {"cert": ("/c.pem", "/k.pem")})


class SixHeaderTypesAreTransportless(unittest.TestCase):
    def test_header_types_yield_no_transport_kwargs(self):
        # The 6 original types authenticate via headers/cookie (_auth_mutations),
        # so the transport mapper returns nothing for them.
        for t, fields in (("bearer", {"token": "t"}),
                          ("basic", {"username": "u", "password": "p"}),
                          ("apikey", {"key": "k"}),
                          ("header", {"name": "X", "value": "v"}),
                          ("cookie", {"cookie": "s=1"}),
                          ("form", {"username": "u", "password": "p"})):
            self.assertEqual(kwargs(cred(t, **fields)), {}, msg=t)

    def test_none_and_empty(self):
        self.assertEqual(kwargs(None), {})
        self.assertEqual(kwargs({}), {})
        self.assertEqual(kwargs({"type": "none"}), {})


class CleanHelper(unittest.TestCase):
    def test_strips_private_keys(self):
        self.assertEqual(
            clean({"cert": "/c", "verify": "/ca", "_auth_error": "e",
                   "_auth_warn": "w"}),
            {"cert": "/c", "verify": "/ca"})

    def test_passthrough_when_clean(self):
        self.assertEqual(clean({"auth": "x"}), {"auth": "x"})


if __name__ == "__main__":
    unittest.main()
