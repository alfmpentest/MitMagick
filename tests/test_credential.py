"""Phase-1: credential dict (§1) — blank_credential / normalize_credential and
the CREDENTIAL_TYPES / CREDENTIAL_FIELDS tables, including the new ntlm/mtls.

Pairs with test_auth_mutations.py: that pins how the 6 existing types are applied
to a request; this pins the dict SHAPE the frontend renders and backend reads.
"""
import unittest

from _bootstrap import mitmagick

blank = mitmagick.blank_credential
norm = mitmagick.normalize_credential
TYPES = mitmagick.CREDENTIAL_TYPES
FIELDS = mitmagick.CREDENTIAL_FIELDS


class CredentialTables(unittest.TestCase):
    def test_six_existing_plus_two_new(self):
        self.assertEqual(
            set(TYPES),
            {"none", "bearer", "basic", "form", "apikey", "header", "cookie",
             "ntlm", "mtls"})

    def test_fields_cover_every_type(self):
        self.assertEqual(set(FIELDS), set(TYPES))

    def test_new_type_fields(self):
        self.assertEqual(FIELDS["ntlm"], ("domain", "username", "password"))
        self.assertEqual(FIELDS["mtls"],
                         ("cert_path", "key_path", "key_password", "ca_path"))


class BlankCredential(unittest.TestCase):
    def test_default_type_none(self):
        self.assertEqual(blank()["type"], "none")

    def test_unknown_type_falls_back_to_none(self):
        self.assertEqual(blank("bogus")["type"], "none")

    def test_every_field_present_and_empty(self):
        cred = blank("ntlm")
        self.assertEqual(cred["type"], "ntlm")
        # Every field any type may use must exist so callers never KeyError.
        for t in TYPES:
            for f in FIELDS[t]:
                self.assertIn(f, cred)
                self.assertEqual(cred[f], "")


class NormalizeCredential(unittest.TestCase):
    def test_none_and_empty(self):
        self.assertEqual(norm(None)["type"], "none")
        self.assertEqual(norm({})["type"], "none")

    def test_legacy_scheme_maps_to_type(self):
        cred = norm({"scheme": "bearer", "token": "t"})
        self.assertEqual(cred["type"], "bearer")
        self.assertEqual(cred["token"], "t")

    def test_type_wins_over_scheme_when_both_present(self):
        self.assertEqual(norm({"type": "basic", "scheme": "bearer"})["type"],
                         "basic")

    def test_partial_dict_filled_out(self):
        cred = norm({"type": "mtls", "cert_path": "/c.pem"})
        self.assertEqual(cred["cert_path"], "/c.pem")
        self.assertEqual(cred["key_path"], "")  # filled, not missing

    def test_unknown_keys_dropped(self):
        cred = norm({"type": "bearer", "token": "t", "junk": "x"})
        self.assertNotIn("junk", cred)


if __name__ == "__main__":
    unittest.main()
