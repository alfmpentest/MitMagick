"""Encode/Decode parameterised codings: XOR (with a repeating key) and Caesar /
ROT-N (a letter shift). The parameter is one text line under the Coding dropdown,
enabled only when such a coding is picked (the Sign-style enable/disable mechanic).
"""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

# " +ikilmeqs…" XOR 8 → "(#academy{…}" (the worked example).
CIPHER = " +ikilmeqs:9?n8jijlim<=?98981jj:m>ik9j9;<iu"
PLAIN = "(#academy{217f0babdae45710109bb2e6ac1b134a}"


class XorKeyParsing(unittest.TestCase):
    def test_single_number(self):
        self.assertEqual(R.parse_xor_key('8'), b'\x08')
        self.assertEqual(R.parse_xor_key('0x1f'), b'\x1f')

    def test_multiple_numbers_are_a_multibyte_key(self):
        self.assertEqual(R.parse_xor_key('8 2 255'), bytes([8, 2, 255]))
        self.assertEqual(R.parse_xor_key('0x08,0x02'), bytes([8, 2]))

    def test_big_number_is_its_bytes(self):
        self.assertEqual(R.parse_xor_key('0xdeadbeef'),
                         bytes([0xDE, 0xAD, 0xBE, 0xEF]))
        self.assertEqual(R.parse_xor_key('256'), bytes([1, 0]))

    def test_bare_hex_blob_is_bytes(self):
        self.assertEqual(R.parse_xor_key('deadbeef'),
                         bytes([0xDE, 0xAD, 0xBE, 0xEF]))     # no 0x needed
        self.assertEqual(R.parse_xor_key('de ad'), bytes([0xDE, 0xAD]))
        self.assertEqual(R.parse_xor_key('cafe babe'),
                         bytes([0xCA, 0xFE, 0xBA, 0xBE]))
        self.assertEqual(R.parse_xor_key('ED 07 F0 A7 F1'),
                         bytes([0xED, 0x07, 0xF0, 0xA7, 0xF1]))

    def test_text_key(self):
        self.assertEqual(R.parse_xor_key('secret'), b'secret')
        self.assertEqual(R.parse_xor_key('abc'), b'abc')     # odd-length → text

    def test_blank(self):
        self.assertEqual(R.parse_xor_key(''), b'')


class CodecXor(unittest.TestCase):
    def test_xor_decodes_the_example(self):
        self.assertEqual(R.codec_xor(CIPHER, R.parse_xor_key('8')), PLAIN)
        self.assertEqual(R.codec_xor(CIPHER, 8), PLAIN)          # int key still ok

    def test_multibyte_repeating_key_is_symmetric(self):
        text = 'Hello, World! 1234 ~`'
        for key in ('8', 'k3y', '1 2 3', '0xcafe', 'secret'):
            kb = R.parse_xor_key(key)
            self.assertEqual(R.codec_xor(R.codec_xor(text, kb), kb), text)

    def test_multibyte_key_actually_cycles(self):
        out = R.codec_xor('AAAA', bytes([1, 2]))
        self.assertEqual(out, ''.join(chr(0x41 ^ k) for k in (1, 2, 1, 2)))

    def test_in_coding_list(self):
        kinds = {k: d for k, _l, d in R._CODEC_KINDS}
        self.assertEqual(kinds.get('xor'), 'both')
        self.assertEqual(kinds.get('caesar'), 'both')

    def test_detect_finds_the_single_byte_key(self):
        self.assertIn(('xor', '8'), R.codec_candidates(CIPHER))
        self.assertNotIn('caesar', R.codec_detect(CIPHER))


class CodecCaesar(unittest.TestCase):
    def test_shift_and_reverse(self):
        self.assertEqual(R.codec_caesar('Hello, World!', 3), 'Khoor, Zruog!')
        self.assertEqual(R.codec_caesar('Khoor, Zruog!', 3, decode=True),
                         'Hello, World!')

    def test_rot13_equivalent_at_13(self):
        self.assertEqual(R.codec_caesar('The quick brown Fox', 13),
                         R.codec_decode('The quick brown Fox', 'rot13'))

    def test_negative_shift(self):
        self.assertEqual(R.codec_caesar('abc', -1), 'zab')


@unittest.skipIf(_root is None, 'no display for Tk')
class ParamRow(unittest.TestCase):
    def setUp(self):
        self.d = R._CodecDialog(_root, 'xor', False, initial='hello')
        self.d.update()

    def tearDown(self):
        self.d.destroy()
        settle()

    def _select(self, label):
        self.d._kindlabel.set(label)
        self.d._on_kind()
        self.d.update()

    def test_separate_field_per_coding_enabled_only_for_its_coding(self):
        self.assertEqual(set(self.d._param_entries), {'xor', 'caesar'})
        self._select('XOR (key)')
        self.assertEqual(str(self.d._param_entries['xor'].cget('state')), 'normal')
        self.assertEqual(str(self.d._param_entries['caesar'].cget('state')),
                         'disabled')
        self._select('Caesar / ROT-N')
        self.assertEqual(str(self.d._param_entries['xor'].cget('state')),
                         'disabled')
        self.assertEqual(str(self.d._param_entries['caesar'].cget('state')),
                         'normal')
        self._select('Base64')
        self.assertEqual(str(self.d._param_entries['xor'].cget('state')),
                         'disabled')
        self.assertEqual(str(self.d._param_entries['caesar'].cget('state')),
                         'disabled')

    def test_xor_fills_and_shift_is_narrow_on_the_right(self):
        import time
        end = time.time() + 0.4          # let the layout settle
        while time.time() < end:
            self.d.update()
            time.sleep(0.01)
        xor = self.d._param_entries['xor']
        shift = self.d._param_entries['caesar']
        # Shift box is the match/filter width (9) and sits to the RIGHT of the XOR.
        self.assertEqual(int(shift.cget('width')), 9)
        self.assertLess(xor.winfo_rootx(), shift.winfo_rootx())
        # XOR box fills the remaining width (much wider than the shift box).
        self.assertGreater(xor.winfo_width(), shift.winfo_width() * 2)
        # Shift box is pinned to the far right of the row.
        row = shift.master.master
        self.assertLess(abs((shift.winfo_rootx() + shift.winfo_width())
                            - (row.winfo_rootx() + row.winfo_width())), 6)

    def test_repeating_hex_byte_key_decodes(self):
        # The picoCTF "Some Assembly Required" 5-byte repeating XOR key.
        enc = bytes([0x8c, 0x64, 0x91, 0xc3, 0x94, 0x80, 0x7e, 0x8b, 0x97, 0xc2,
                     0xde, 0x61, 0xc7, 0x90, 0x94, 0x89, 0x3f, 0xc7, 0xc3, 0x92,
                     0x89, 0x65, 0x93, 0xc1, 0xc3, 0xdc, 0x35, 0x95, 0x94, 0xc4,
                     0xdf, 0x65, 0x94, 0xc2, 0xc0, 0xdc, 0x30, 0x94, 0x93, 0xc5,
                     0x90]).decode('latin-1')
        self._select('XOR (key)')
        self.d.inp.set_content(enc)
        self.d._param_vars['xor'].set('ED 07 F0 A7 F1')
        self.d._run_codec()
        self.d.update()
        self.assertEqual(self.d.out.get('1.0', 'end-1c'),
                         'academy{033f77ed87dcdbcf212e352bde117d44}')

    def test_fields_hold_values_independently(self):
        self._select('XOR (key)')
        self.d._param_vars['xor'].set('8')
        self._select('Caesar / ROT-N')
        self.d._param_vars['caesar'].set('3')
        self.assertEqual(self.d._param_vars['xor'].get(), '8')   # XOR key kept
        self.assertEqual(self.d._param_vars['caesar'].get(), '3')

    def test_run_xor_with_field_key(self):
        self._select('XOR (key)')
        self.d.inp.set_content(CIPHER)
        self.d._param_vars['xor'].set('8')
        self.d._run_codec()
        self.d.update()
        self.assertEqual(self.d.out.get('1.0', 'end-1c'), PLAIN)

    def test_run_xor_multibyte_field_key(self):
        self._select('XOR (key)')
        self.d.inp.set_content('AAAA')
        self.d._param_vars['xor'].set('1 2')
        self.d._run_codec()
        self.d.update()
        self.assertEqual(self.d.out.get('1.0', 'end-1c'),
                         R.codec_xor('AAAA', bytes([1, 2])))

    def test_run_caesar_with_field_shift(self):
        self._select('Caesar / ROT-N')
        self.d.inp.set_content('Hello')
        self.d._param_vars['caesar'].set('3')
        self.d._dir.set('encode')
        self.d._run_codec()
        self.d.update()
        self.assertEqual(self.d.out.get('1.0', 'end-1c'), 'Khoor')
        self.d._dir.set('decode')
        self.d.inp.set_content('Khoor')
        self.d._run_codec()
        self.d.update()
        self.assertEqual(self.d.out.get('1.0', 'end-1c'), 'Hello')

    def test_empty_xor_key_warns(self):
        self._select('XOR (key)')
        self.d._param_vars['xor'].set('')
        with mock.patch.object(R, 'warn_unavailable') as warn:
            self.d._run_codec()
        self.assertEqual(warn.call_count, 1)

    def test_bad_caesar_shift_warns(self):
        self._select('Caesar / ROT-N')
        self.d._param_vars['caesar'].set('abc')
        with mock.patch.object(R, 'warn_unavailable') as warn:
            self.d._run_codec()
        self.assertEqual(warn.call_count, 1)


if __name__ == '__main__':
    unittest.main()
