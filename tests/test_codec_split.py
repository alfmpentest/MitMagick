"""Options ▾ Tools: Encoder / Decoder split into two popups.

The single 'Encode / Decode' row is now two rows, 'Encoder' and 'Decoder', each
opening _CodecDialog in a fixed direction with NO Direction checkboxes. The
Encoder popup drops the decode-only codings and the Identify button; the Decoder
popup keeps Identify and drops the encode-only codings. (The run button inside
each popup still reads 'Encode' / 'Decode' — that names the action, not the tool.)
"""
import base64
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


class ToolsRows(unittest.TestCase):
    def test_two_rows_replace_the_combined_one(self):
        labels = [l for l, _c in R.tools_rows([], None)]
        self.assertIn('Encoder', labels)
        self.assertIn('Decoder', labels)
        self.assertNotIn('Encode / Decode', labels)
        # Encoder sits immediately before Decoder, both before Signer.
        self.assertEqual(labels[labels.index('Encoder') + 1], 'Decoder')
        self.assertLess(labels.index('Decoder'), labels.index('Signer'))


@unittest.skipIf(_root is None, 'no display')
class SplitPopups(unittest.TestCase):
    def _codings(self, dlg):
        return [l for l in dlg._coding_dd._dd_options if not l.startswith('—')]

    def _mk(self, mode):
        dlg = R._CodecDialog(_root, 'base64', mode=mode)
        dlg.update()
        self.addCleanup(settle)
        self.addCleanup(dlg.destroy)
        return dlg

    def test_encode_popup_has_no_direction_and_no_identify(self):
        e = self._mk('encode')
        self.assertEqual(e._dir.get(), 'encode')
        self.assertFalse(hasattr(e, '_dir_cbs'))      # no Direction checkboxes
        self.assertFalse(hasattr(e, '_det_box'))      # no Identify Encoding
        self.assertEqual(str(e._run_btn.cget('text')), 'Encode')

    def test_encode_popup_drops_decode_only_codings(self):
        codings = self._codings(self._mk('encode'))
        for decode_only in ('JWT', 'Flask cookie', 'Unix timestamp'):
            self.assertNotIn(decode_only, codings)
        self.assertIn('Base64', codings)
        self.assertNotIn('MD5 (one per line)', codings)  # md5 removed (use Encrypt)

    def test_split_popups_have_no_section_headers(self):
        # Owner's ask: Decode roots its decode-only codings (no 'Decode only'
        # section); Encode has no 'Encode only' section (md5 gone).
        for mode in ('encode', 'decode'):
            dd = self._mk(mode)._coding_dd
            self.assertEqual(dd._dd_dividers, set(), mode)
            self.assertFalse(any(o.startswith('—') for o in dd._dd_options), mode)
        # the decode-only codings sit at the dropdown root
        self.assertIn('JWT', self._codings(self._mk('decode')))

    def test_coding_dropdown_width_matches_the_xor_key(self):
        # Owner's ask: the Coding dropdown is the same width as the XOR key box.
        for mode in ('encode', 'decode'):
            d = self._mk(mode)
            d.update_idletasks()
            self.assertEqual(d._coding_dd.winfo_width(),
                             d._param_entries['xor'].winfo_width(), mode)

    def test_decode_popup_keeps_identify_no_direction(self):
        d = self._mk('decode')
        self.assertEqual(d._dir.get(), 'decode')
        self.assertFalse(hasattr(d, '_dir_cbs'))
        self.assertTrue(hasattr(d, '_det_box'))         # Identify kept
        self.assertEqual(str(d._run_btn.cget('text')), 'Decode')

    def test_decode_popup_drops_encode_only_codings(self):
        codings = self._codings(self._mk('decode'))
        self.assertNotIn('MD5 (one per line)', codings)  # encode-only gone
        self.assertIn('JWT', codings)
        self.assertIn('Base64', codings)

    def test_coding_dropdown_sits_at_the_left_border(self):
        # Owner's ask: the Coding dropdown moved to the left border (just right of
        # its short 'Coding:' label), not pinned to the right edge.
        for mode in ('encode', 'decode'):
            d = self._mk(mode)
            top = d._coding_dd.master
            gap = d._coding_dd.winfo_rootx() - top.winfo_rootx()
            self.assertLess(gap, 120, (mode, gap))        # near the left edge
            # and well to the LEFT of the frame's right border
            self.assertLess(d._coding_dd.winfo_rootx(),
                            top.winfo_rootx() + top.winfo_width() // 2)

    def test_encode_popup_runs(self):
        e = self._mk('encode')
        e.inp.set_content('hi')
        e._run_btn.invoke()
        e.update()
        self.assertEqual(e.out.get('1.0', 'end-1c'),
                         base64.b64encode(b'hi').decode())

    def test_decode_popup_runs(self):
        d = self._mk('decode')
        d.inp.set_content(base64.b64encode(b'hi').decode())
        d._run_btn.invoke()
        d.update()
        self.assertEqual(d.out.get('1.0', 'end-1c'), 'hi')


if __name__ == '__main__':
    unittest.main()
