"""Phase-1: Context / User / session config (§2, §2a)."""
import unittest

from _bootstrap import mitmagick

Context = mitmagick.Context
User = mitmagick.User
blank_session = mitmagick.blank_session_config


class UserRoundTrip(unittest.TestCase):
    def test_defaults_and_id(self):
        u = User(name="alice")
        self.assertTrue(u.id)
        self.assertTrue(u.enabled)
        self.assertEqual(u.credentials["type"], "none")

    def test_round_trip(self):
        u = User(name="bob", credentials={"type": "bearer", "token": "t"},
                 enabled=False)
        v = User.from_dict(u.to_dict())
        self.assertEqual((v.id, v.name, v.enabled), (u.id, "bob", False))
        self.assertEqual(v.credentials["token"], "t")

    def test_credentials_normalized_on_construct(self):
        # legacy scheme -> type, all keys filled
        u = User(credentials={"scheme": "basic", "username": "x"})
        self.assertEqual(u.credentials["type"], "basic")
        self.assertIn("password", u.credentials)


class ContextScope(unittest.TestCase):
    def test_empty_include_is_everything(self):
        c = Context(name="c")
        self.assertTrue(c.in_scope("https://anything.example/x"))

    def test_include_whitelist(self):
        c = Context(include_regex=[r"^https://ex\.com/"])
        self.assertTrue(c.in_scope("https://ex.com/a"))
        self.assertFalse(c.in_scope("https://other.com/a"))

    def test_exclude_wins_over_include(self):
        c = Context(include_regex=[r"ex\.com"], exclude_regex=[r"/admin"])
        self.assertTrue(c.in_scope("https://ex.com/public"))
        self.assertFalse(c.in_scope("https://ex.com/admin/panel"))

    def test_bad_include_regex_ignored(self):
        # An invalid include regex is skipped; with no valid include matching,
        # the url is out of scope (not a crash).
        c = Context(include_regex=["(unclosed"])
        self.assertFalse(c.in_scope("https://ex.com/a"))

    def test_bad_exclude_regex_ignored(self):
        c = Context(exclude_regex=["(unclosed"])
        self.assertTrue(c.in_scope("https://ex.com/a"))


class ContextUsersAndRoundTrip(unittest.TestCase):
    def test_user_lookup(self):
        u = User(name="alice")
        c = Context(name="c", users=[u])
        self.assertIs(c.user(u.id), u)
        self.assertIsNone(c.user("nope"))

    def test_round_trip_preserves_everything(self):
        u = User(name="alice", credentials={"type": "cookie", "cookie": "s=1"})
        c = Context(name="prod", include_regex=[r"ex\.com"],
                    exclude_regex=[r"/logout"],
                    auth={"type": "bearer", "token": "T"},
                    session={"method": "header"}, users=[u])
        d = c.to_dict()
        m = Context.from_dict(d)
        self.assertEqual(m.name, "prod")
        self.assertEqual(m.id, c.id)
        self.assertEqual(m.include_regex, [r"ex\.com"])
        self.assertEqual(m.exclude_regex, [r"/logout"])
        self.assertEqual(m.auth["token"], "T")
        self.assertEqual(m.session["method"], "header")
        self.assertEqual(len(m.users), 1)
        self.assertEqual(m.users[0].credentials["cookie"], "s=1")


class SessionConfig(unittest.TestCase):
    def test_defaults(self):
        s = blank_session()
        self.assertEqual(s["method"], "cookie")
        self.assertEqual(s["csrf_in"], "body")
        self.assertIn("csrfmiddlewaretoken", s["csrf_fields"])
        self.assertEqual(s["session_tokens"], [])

    def test_context_merges_partial_session_over_defaults(self):
        c = Context(session={"method": "header"})
        self.assertEqual(c.session["method"], "header")
        # defaulted csrf fields are retained through the merge
        self.assertIn("csrf_token", c.session["csrf_fields"])


if __name__ == "__main__":
    unittest.main()
