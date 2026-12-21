"""Encode/Decode: the Base62 coding (0-9 A-Z a-z)."""
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

enc = R.codec_encode
dec = R.codec_decode
detect = R.codec_detect
_root = _tk_root()


class Base62(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(enc('=', 'base62'), 'z')      # 61 -> last digit
        self.assertEqual(enc('>', 'base62'), '10')     # 62 -> carry
        self.assertEqual(dec('10', 'base62'), '>')

    def test_round_trip(self):
        for src in ('', 'hello world', 'açaí ✓', '\x00\x00abc', 'line\nline'):
            self.assertEqual(dec(enc(src, 'base62'), 'base62'), src)

    def test_whitespace_ignored_and_bad_char_reported(self):
        self.assertEqual(dec(' 1\n0 ', 'base62'), '>')
        self.assertTrue(dec('ab-cd', 'base62').startswith('[decode error'))

    def test_base58_unchanged(self):
        self.assertEqual(enc('Hello World!', 'base58'), '2NEpo7TZRRrLZSi2U')
        self.assertEqual(dec('2NEpo7TZRRrLZSi2U', 'base58'), 'Hello World!')

    def test_identify_lists_it_alongside_base64(self):
        hits = detect('SaRGFBvhMTnak8S8z7Uk2kg8zVregMWB')
        self.assertEqual(hits, ['base64', 'base58', 'base62'])
        self.assertEqual(detect(enc('hello world', 'base62'))[0], 'base62')


@unittest.skipIf(_root is None, 'no display')
class Popup(unittest.TestCase):
    def setUp(self):
        self.dlg = R._CodecDialog(_root, 'base64', False)
        self.addCleanup(settle)
        self.addCleanup(self.dlg.destroy)

    def test_listed_after_base58_and_runs_both_ways(self):
        labels = [l for _k, l, _d in R._CODEC_KINDS]
        self.assertEqual(labels[labels.index('Base58') + 1], 'Base62')
        self.dlg._kindlabel.set('Base62')
        self.dlg._on_kind()
        self.dlg.inp.set_content('hello world')
        self.dlg._run_btn.invoke()
        out = self.dlg.out.get('1.0', 'end-1c')
        self.assertEqual(out, enc('hello world', 'base62'))
        self.dlg._dir.set('decode')
        self.dlg._on_change()
        self.dlg.inp.set_content(out)
        self.dlg._run_btn.invoke()
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), 'hello world')


if __name__ == '__main__':
    unittest.main()
