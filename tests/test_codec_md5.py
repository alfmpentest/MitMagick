"""The md5 codec function (one digest per input line).

MD5 was dropped from the Encode popup's Coding dropdown (use the Encrypt tool),
but the codec function itself remains \u2014 used programmatically / by tests.
"""
import unittest

from _bootstrap import mitmagick as R

HELLO = '5d41402abc4b2a76b9719d911017c592'
PASSWORD = '5f4dcc3b5aa765d61d8327deb882cf99'


class Md5(unittest.TestCase):
    def test_known_digests_one_per_line(self):
        self.assertEqual(R.codec_encode('hello', 'md5'), HELLO)
        self.assertEqual(R.codec_encode('hello\n\npassword', 'md5'),
                         HELLO + '\n\n' + PASSWORD)

    def test_non_ascii_is_utf8(self):
        self.assertEqual(R.codec_encode('\u00e9', 'md5'),
                         R.hashlib.md5(b'\xc3\xa9').hexdigest())

    def test_md5_is_not_a_dropdown_coding(self):
        self.assertNotIn('md5', [k for k, _l, _s in R._CODEC_KINDS])


if __name__ == '__main__':
    unittest.main()
