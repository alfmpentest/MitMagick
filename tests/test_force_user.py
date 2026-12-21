"""Feature #9 (credential injection): forced_auth_for + select_context_credential
+ apply_credential — the PURE decision for shaping outgoing traffic by the active
context / forced user. Closes the integration-pass gap (Force-User now shapes
traffic, not just state).

forced_auth_for(context, forced_user, url, host_cred=None) -> (headers, transport)
Precedence: host_cred > forced_user.credentials (enabled+real) > context.auth,
ALL gated by context.in_scope(url). Nothing applies → ({}, {}) byte-for-byte no-op.
"""
import base64
import unittest
from unittest import mock

from _bootstrap import mitmagick

forced_auth_for = mitmagick.forced_auth_for
select = mitmagick.select_context_credential
apply_credential = mitmagick.apply_credential
Context = mitmagick.Context
User = mitmagick.User

IN = "https://ex.com/a"
OUT = "https://other.com/a"
BASIC_HDR = "Basic " + base64.b64encode(b"u:p").decode()


def ctx(auth=None):
    return Context(name="p", include_regex=[r"ex\.com"], auth=auth)


def user(t, enabled=True, **fields):
    c = {"type": t}
    c.update(fields)
    return User(name="x", credentials=c, enabled=enabled)


class ForcedAuthFor(unittest.TestCase):
    def test_forced_basic_in_scope(self):
        h, t = forced_auth_for(ctx(), user("basic", username="u", password="p"),
                               IN)
        self.assertEqual(h, {"Authorization": BASIC_HDR})
        self.assertEqual(t, {})

    def test_out_of_scope_is_noop(self):
        self.assertEqual(
            forced_auth_for(ctx(), user("basic", username="u", password="p"),
                            OUT),
            ({}, {}))

    def test_no_context_is_noop(self):
        self.assertEqual(
            forced_auth_for(None, user("basic", username="u", password="p"),
                            IN),
            ({}, {}))

    def test_no_forced_user_uses_context_auth(self):
        h, t = forced_auth_for(ctx(auth={"type": "apikey", "key": "K"}), None, IN)
        self.assertEqual(h, {"X-API-Key": "K"})
        self.assertEqual(t, {})

    def test_disabled_user_falls_back_to_context_auth(self):
        c = ctx(auth={"type": "apikey", "key": "K"})
        h, _t = forced_auth_for(c, user("cookie", enabled=False, cookie="s=1"),
                                IN)
        self.assertEqual(h, {"X-API-Key": "K"})  # disabled user ignored

    def test_mtls_attaches_transport_not_header(self):
        h, t = forced_auth_for(
            ctx(), user("mtls", cert_path="/c.pem", key_path="/k.pem",
                        ca_path="/ca.pem"), IN)
        self.assertEqual(h, {})
        self.assertEqual(t, {"cert": ("/c.pem", "/k.pem"), "verify": "/ca.pem"})

    def test_ntlm_absent_is_noop(self):
        with mock.patch.object(mitmagick, "REQUESTS_NTLM_AVAILABLE", False):
            self.assertEqual(
                forced_auth_for(ctx(), user("ntlm", username="x", password="y"), IN),
                ({}, {}))

    def test_host_cred_wins_over_forced_user(self):
        h, _t = forced_auth_for(ctx(), user("basic", username="u", password="p"),
                                IN, host_cred={"type": "bearer", "token": "HOST"})
        self.assertEqual(h, {"Authorization": "Bearer HOST"})

    def test_cookie_folds_into_cookie_header(self):
        h, _t = forced_auth_for(ctx(), user("cookie", cookie="k=v"), IN)
        self.assertEqual(h, {"Cookie": "k=v"})

    def test_nothing_applies_is_noop(self):
        # no context auth, no forced user → no-op even in scope
        self.assertEqual(forced_auth_for(ctx(), None, IN), ({}, {}))


class RegressionNoOp(unittest.TestCase):
    """The default (no context / no force-user) path must not change today's
    traffic: it must produce the empty no-op so the relay/scanner send exactly
    what they sent before the feature."""

    def test_no_context_no_user_matches_baseline(self):
        baseline = ({}, {})
        self.assertEqual(forced_auth_for(None, None, IN), baseline)
        self.assertEqual(forced_auth_for(None, None, OUT), baseline)

    def test_context_without_auth_and_no_user_is_noop(self):
        self.assertEqual(forced_auth_for(ctx(), None, IN), ({}, {}))


class SelectionPolicy(unittest.TestCase):
    def test_select_prefers_host_cred(self):
        c = ctx(auth={"type": "apikey", "key": "K"})
        sel = select(c, user("basic", username="u", password="p"), IN,
                     host_cred={"type": "bearer", "token": "H"})
        self.assertEqual(sel["type"], "bearer")

    def test_select_out_of_scope_none(self):
        self.assertIsNone(
            select(ctx(auth={"type": "apikey", "key": "K"}), None, OUT))

    def test_select_disabled_user_uses_context(self):
        c = ctx(auth={"type": "apikey", "key": "K"})
        sel = select(c, user("basic", enabled=False, username="u", password="p"),
                     IN)
        self.assertEqual(sel["type"], "apikey")


class ApplyCredential(unittest.TestCase):
    def test_basic_header(self):
        out = apply_credential({"type": "basic", "username": "u", "password": "p"})
        self.assertEqual(out["headers"], {"Authorization": BASIC_HDR})

    def test_cookie(self):
        out = apply_credential({"type": "cookie", "cookie": "s=1"})
        self.assertEqual(out["cookie"], "s=1")

    def test_mtls_request_kwargs(self):
        out = apply_credential({"type": "mtls", "cert_path": "/c.pem",
                                "key_path": "/k.pem"})
        self.assertEqual(out["request_kwargs"], {"cert": ("/c.pem", "/k.pem")})

    def test_none_is_empty(self):
        out = apply_credential(None)
        self.assertEqual(out["headers"], {})
        self.assertEqual(out["cookie"], "")
        self.assertEqual(out["request_kwargs"], {})


if __name__ == "__main__":
    unittest.main()
