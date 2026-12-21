"""Auth-scan credential fix (scan.py): _fill_and_submit must submit the USER's
real login creds when supplied (form auth-scan cred → self.username/password),
and fall back to the throwaway probe values ONLY when none are supplied — so the
hardcoded recon / ReconProbe!123 never leak when the user gave real creds.

_fill_and_submit is selenium-coupled, so we drive it with duck-typed fakes
(form/elements/driver). The submit tail is fully try/except-wrapped, so it runs
without a real browser. We assert the VALUES sent to each field.

The complementary rule — _probe_login_forms skips the form entirely (no probe
submit) when Auth Scan is ON and no creds are set — needs a live browser + auth
prompt, so it's a manual-verify step (checklist-auth.md).
"""
import unittest

from _bootstrap import mitmagick

scan = mitmagick.scan
fill_and_submit = scan._fill_and_submit
PROBE_USER = scan._PROBE_USER      # 'recon'
PROBE_PASS = scan._PROBE_PASS      # 'ReconProbe!123'
PROBE_EMAIL = scan._PROBE_EMAIL


class FakeEl:
    def __init__(self, type="text", name="", eid="", autocomplete="",
                 placeholder=""):
        self._attrs = {"type": type, "name": name, "id": eid,
                       "autocomplete": autocomplete, "placeholder": placeholder}
        self.sent = []

    def is_displayed(self):
        return True

    def is_enabled(self):
        return True

    def get_attribute(self, k):
        return self._attrs.get(k, "")

    def clear(self):
        pass

    def send_keys(self, v):
        self.sent.append(v)


class FakeForm:
    def __init__(self, fields):
        self._fields = fields

    def find_elements(self, by, sel):
        # text/textarea query returns the inputs; the submit-button query can
        # return the same list (the gate filters; the fake driver no-ops).
        return self._fields


class FakeDriver:
    def execute_script(self, *a):
        return None


class FakeScan:
    _PROBE_USER = PROBE_USER
    _PROBE_PASS = PROBE_PASS
    _PROBE_EMAIL = PROBE_EMAIL

    def __init__(self, username="", password=""):
        self.username = username
        self.password = password
        self.driver = FakeDriver()


def run(fake_scan, fields):
    pwd = next((f for f in fields if f.get_attribute("type") == "password"),
               fields[0])
    fill_and_submit(fake_scan, FakeForm(fields), pwd)
    return fields


class RealCredsUsed(unittest.TestCase):
    def test_password_field_gets_real_password(self):
        pwd = FakeEl(type="password", name="password")
        run(FakeScan(username="alice", password="S3cret!"), [pwd])
        self.assertIn("S3cret!", pwd.sent)
        self.assertNotIn(PROBE_PASS, pwd.sent)   # the fix: no leaked probe pass

    def test_email_field_gets_real_email(self):
        email = FakeEl(type="email", name="email")
        run(FakeScan(username="alice@corp.com", password="pw"), [email])
        self.assertIn("alice@corp.com", email.sent)

    def test_email_by_attrs_name(self):
        el = FakeEl(type="text", name="user_email")
        run(FakeScan(username="bob@x.io", password="pw"), [el])
        self.assertIn("bob@x.io", el.sent)

    def test_text_user_field_gets_username(self):
        el = FakeEl(type="text", name="username")
        run(FakeScan(username="alice", password="pw"), [el])
        self.assertIn("alice", el.sent)

    def test_non_email_username_not_put_in_email_field(self):
        # username without '@' shouldn't masquerade as an email value
        email = FakeEl(type="email", name="email")
        run(FakeScan(username="alice", password="pw"), [email])
        self.assertIn(PROBE_EMAIL, email.sent)   # falls back to probe email
        self.assertNotIn("alice", email.sent)


class ProbeFallbackWhenNoCreds(unittest.TestCase):
    def test_password_falls_back_to_probe(self):
        pwd = FakeEl(type="password", name="password")
        run(FakeScan(username="", password=""), [pwd])
        self.assertIn(PROBE_PASS, pwd.sent)

    def test_text_falls_back_to_probe_user(self):
        el = FakeEl(type="text", name="username")
        run(FakeScan(username="", password=""), [el])
        self.assertIn(PROBE_USER, el.sent)


class SkipFields(unittest.TestCase):
    def test_hidden_and_submit_not_filled(self):
        hidden = FakeEl(type="hidden", name="csrf")
        submit = FakeEl(type="submit", name="go")
        pwd = FakeEl(type="password", name="password")
        run(FakeScan(username="a", password="p"), [hidden, submit, pwd])
        self.assertEqual(hidden.sent, [])
        self.assertEqual(submit.sent, [])
        self.assertIn("p", pwd.sent)


if __name__ == "__main__":
    unittest.main()
