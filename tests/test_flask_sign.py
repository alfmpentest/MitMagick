"""Flask / itsdangerous signed-cookie forging — the Sign dialog and the Fuzzer's
signing mode gain a 'Flask cookie' method. Pure core only (no Tk): building a
cookie, decoding one back, the category/spec/group wiring, and the shared
sign_build_artifact path the Sign popup and Fuzzer both use."""
import hashlib
import hmac
import json
import unittest

from _bootstrap import mitmagick as R

# The user's real example token (payload {"very_auth":"snickerdoodle"}).
EXAMPLE = 'eyJ2ZXJ5X2F1dGgiOiJzbmlja2VyZG9vZGxlIn0.auoQNg.VmHVsqkuXSvr6QKkBeV23bW4MOo'


def _b64d(s):
    s = s.encode()
    return R.base64.urlsafe_b64decode(s + b'=' * (-len(s) % 4))


class Peek(unittest.TestCase):
    def test_example_payload(self):
        obj, ts = R.flask_cookie_peek(EXAMPLE)
        self.assertEqual(obj, {'very_auth': 'snickerdoodle'})
        self.assertIsInstance(ts, int)

    def test_tolerates_set_cookie_wrapping(self):
        obj, _ = R.flask_cookie_peek('session=%s; Path=/; HttpOnly' % EXAMPLE)
        self.assertEqual(obj, {'very_auth': 'snickerdoodle'})

    def test_rejects_non_cookie(self):
        for bad in ('', 'not.a.cookie.at.all', 'onlyonepart', 'a.b'):
            self.assertEqual(R.flask_cookie_peek(bad), (None, None))


class Encode(unittest.TestCase):
    SECRET = 'super-secret-key'

    def _verify(self, cookie, secret, salt='cookie-session', digest='sha1',
                kd='hmac'):
        """Re-derive the key the itsdangerous way and check the HMAC ourselves."""
        value, _, sig_b64 = cookie.rpartition('.')
        dm = getattr(hashlib, digest)
        if kd == 'hmac':
            key = hmac.new(secret.encode(), salt.encode(), dm).digest()
        elif kd == 'django-concat':
            key = dm(salt.encode() + b'signer' + secret.encode()).digest()
        elif kd == 'concat':
            key = dm(salt.encode() + secret.encode()).digest()
        else:
            key = secret.encode()
        want = hmac.new(key, value.encode(), dm).digest()
        return _b64d(sig_b64) == want

    def test_roundtrip_decode(self):
        obj = {'very_auth': 'snickerdoodle', 'admin': True}
        cookie = R.flask_cookie_encode(obj, self.SECRET, ts=1700000000)
        got, ts = R.flask_cookie_peek(cookie)
        self.assertEqual(got, obj)
        self.assertEqual(ts, 1700000000)

    def test_signature_is_valid_hmac(self):
        cookie = R.flask_cookie_encode({'u': 1}, self.SECRET, ts=1700000000)
        self.assertTrue(self._verify(cookie, self.SECRET))

    def test_zlib_compressed_payload(self):
        # A large payload compresses: the cookie's payload segment gets a '.' prefix.
        cookie = R.flask_cookie_encode({'x': 'y' * 400}, self.SECRET, ts=1)
        self.assertTrue(cookie.startswith('.'))
        self.assertEqual(R.flask_cookie_peek(cookie)[0], {'x': 'y' * 400})
        self.assertTrue(self._verify(cookie, self.SECRET))

    def test_key_derivations_and_digests(self):
        for digest in ('sha1', 'sha256', 'sha512'):
            for kd in R._FLASK_KEY_DERIV:
                cookie = R.flask_cookie_encode(
                    {'k': 'v'}, self.SECRET, salt='s', digest=digest,
                    key_derivation=kd, ts=1)
                self.assertTrue(self._verify(cookie, self.SECRET, 's', digest,
                                             kd), '%s/%s' % (digest, kd))

    def test_wrong_secret_fails_verify(self):
        cookie = R.flask_cookie_encode({'u': 1}, self.SECRET, ts=1)
        self.assertFalse(self._verify(cookie, 'other-secret'))


class Wiring(unittest.TestCase):
    def test_category_present(self):
        self.assertIn('Flask cookie', dict(R._SIGN_CATEGORIES))

    def test_spec_and_groups(self):
        self.assertEqual(R._sign_spec('Flask cookie', 'sha256'),
                         ('flask', 'sha256'))
        g = R.sign_active_groups('Flask cookie', 'flask')
        self.assertTrue(g['payload'] and g['secret'] and g['flask'])
        self.assertFalse(g['pem'] or g['header'] or g['msg'])

    def test_resolve_cred_returns_secret_bytes(self):
        self.assertEqual(R.sign_resolve_cred('flask', secret='abc'), b'abc')

    def test_build_artifact_matches_encode(self):
        art = R.sign_build_artifact('Flask cookie', 'sha1', payload='{"u":1}',
                                    cred=b'key', ts='1700000000')
        direct = R.flask_cookie_encode({'u': 1}, b'key', ts=1700000000)
        self.assertEqual(art, direct)

    def test_blank_salt_is_literally_empty(self):
        # Both fields are blank by default. A blank salt is used literally (empty),
        # NOT Flask's default — the user types 'cookie-session' when they want it.
        empty = R.sign_build_artifact('Flask cookie', 'sha1', payload='{"a":1}',
                                      cred=b'k', salt='', ts='1')
        deflt = R.sign_build_artifact('Flask cookie', 'sha1', payload='{"a":1}',
                                      cred=b'k', salt='cookie-session', ts='1')
        omit = R.sign_build_artifact('Flask cookie', 'sha1', payload='{"a":1}',
                                     cred=b'k', ts='1')
        self.assertNotEqual(empty, deflt)
        self.assertEqual(omit, deflt)          # omitted arg still defaults
        # the empty-salt signature is a valid HMAC over an empty-salt key
        value, _, sig = empty.rpartition('.')
        key = hmac.new(b'k', b'', hashlib.sha1).digest()
        self.assertEqual(_b64d(sig), hmac.new(key, value.encode(),
                                              hashlib.sha1).digest())

    def test_blank_timestamp_is_now(self):
        import time
        _, ts = R.flask_cookie_peek(
            R.sign_build_artifact('Flask cookie', 'sha1', payload='{"a":1}',
                                  cred=b'k', salt='', ts=''))
        self.assertLess(abs(ts - int(time.time())), 5)

    def test_build_artifact_sig_override(self):
        art = R.sign_build_artifact('Flask cookie', 'sha1', payload='{}',
                                    cred=b'k', sig_override='x.y.z')
        self.assertEqual(art, 'x.y.z')

    def test_detect_still_flags_flask(self):
        self.assertIn('flask', R.codec_detect(EXAMPLE))


if __name__ == '__main__':
    unittest.main()
