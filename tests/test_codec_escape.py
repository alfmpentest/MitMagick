"""Encode/Decode: the Backslash-escape and Unicode-escape(special) codings, and
the Identify-Encoding fix for UNPADDED Base64.
"""
import base64
import unittest

from _bootstrap import mitmagick as R

enc = R.codec_encode
dec = R.codec_decode
detect = R.codec_detect


class Backslash(unittest.TestCase):
    def test_escapes_quotes_keeps_dollar(self):
        # The NoSQL trick: embed a JSON object as a JSON string, but keep $ne.
        src = '{"$ne": "x"}'
        self.assertEqual(enc(src, 'backslash'), '{\\"$ne\\": \\"x\\"}')

    def test_round_trip(self):
        for src in ('{"$ne": "x"}', "a'b\"c`d", 'plain text', 'back\\slash'):
            self.assertEqual(dec(enc(src, 'backslash'), 'backslash'), src)

    def test_leaves_normal_text_untouched(self):
        self.assertEqual(enc('hello world', 'backslash'), 'hello world')

    def test_in_kinds_both_directions(self):
        self.assertIn('backslash', {k for k, _l, _d in R._CODEC_KINDS})
        self.assertEqual(R._CODEC_DIR['backslash'], 'both')


class UnicodeSpecial(unittest.TestCase):
    def test_escapes_only_specials(self):
        self.assertEqual(enc('a$b"c', 'uniescape'), 'a\\u0024b\\u0022c')
        self.assertEqual(enc('abc 123', 'uniescape'), 'abc 123')   # safe kept

    def test_round_trip(self):
        for src in ('a$b"c', "{'$ne':null}", 'A<B>&C'):
            self.assertEqual(dec(enc(src, 'uniescape'), 'uniescape'), src)


class IdentifyUnpaddedBase64(unittest.TestCase):
    TOKEN = ('YWNhZGVteXtqQmhEMnk3WG9OelB2XzFZeFM5RXc1cUwwdUk2'
             'cGFzcWxfaW5qZWN0aW9uX2RjMWE5NThlfQ')

    def test_unpadded_base64_is_detected(self):
        self.assertEqual(len(self.TOKEN) % 4, 2)          # genuinely unpadded
        self.assertIn('base64', detect(self.TOKEN))

    def test_detected_decodes_cleanly(self):
        out = dec(self.TOKEN, 'base64')
        self.assertTrue(out.endswith('}'))
        self.assertIn('injection', out)

    def test_length_mod4_eq_1_still_rejected(self):
        # 1 (mod 4) is never valid Base64 — must NOT be offered.
        self.assertNotIn('base64', detect('abcdefghi'))   # len 9 -> 9%4==1

    def test_padded_still_works(self):
        s = base64.b64encode(b'hello world!!').decode()    # has '='
        self.assertIn('base64', detect(s))


if __name__ == '__main__':
    unittest.main()
