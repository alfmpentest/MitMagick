"""Fuzzer: a §FUZZn§ marker typed or pasted into the Headers or Body input
updates the position dropdown on its own, with no button press — the positions
become selectable so a wordlist can be loaded / payloads edited for each."""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class FuzzLivePositions(unittest.TestCase):
    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        self.d.update()

    def tearDown(self):
        self.d.destroy()
        settle()

    def _flush(self):
        # Force the debounced rescan to run now instead of waiting on the timer.
        self.d._do_pos_refresh()
        self.d.update()

    def test_starts_with_no_positions(self):
        self.assertEqual(self.d._detected_positions(self.d._marker_scan_text()),
                         [])
        self.assertEqual(str(self.d.pos_btn.cget('state')), 'disabled')

    def test_typing_marker_in_headers_enables_dropdown(self):
        self.d.req_txt.insert('end', '\nX-Test: §FUZZ1§\n')
        self._flush()
        self.assertEqual(
            self.d._detected_positions(self.d._marker_scan_text()), [1])
        self.assertEqual(str(self.d.pos_btn.cget('state')), 'normal')
        self.assertEqual(self.d.active_pos, 1)
        self.assertIn(1, self.d.pos_payloads)
        # The dropdown's rows reflect the detected position.
        self.assertEqual([lbl for lbl, _cmd in self.d._pos_items()], ['FUZZ1'])

    def test_pasting_multi_marker_payload_in_body(self):
        # Mimic a paste of a whole payload across the Body box.
        self.d.body_txt.insert('end', "' UNION SELECT §FUZZ1§,§FUZZ2§ -- ")
        self._flush()
        self.assertEqual(
            self.d._detected_positions(self.d._marker_scan_text()), [1, 2])
        self.assertEqual([lbl for lbl, _cmd in self.d._pos_items()],
                         ['FUZZ1', 'FUZZ2'])
        # Each position is now loadable/editable (has its own payload slot).
        self.assertIn(1, self.d.pos_payloads)
        self.assertIn(2, self.d.pos_payloads)

    def test_removing_marker_drops_the_position(self):
        self.d.req_txt.insert('end', ' §FUZZ1§ §FUZZ2§ ')
        self._flush()
        self.assertEqual(
            self.d._detected_positions(self.d._marker_scan_text()), [1, 2])
        # Wipe the request: no markers left → dropdown disables again.
        self.d.req_txt.delete('1.0', 'end')
        self.d.body_txt.delete('1.0', 'end')
        self._flush()
        self.assertEqual(
            self.d._detected_positions(self.d._marker_scan_text()), [])
        self.assertIsNone(self.d.active_pos)
        self.assertEqual(str(self.d.pos_btn.cget('state')), 'disabled')

    def test_bare_fuzz_marker_is_ignored(self):
        # A bare §FUZZ§ is no longer a position — only numbered markers count.
        self.d.req_txt.insert('end', ' §FUZZ§ ')
        self._flush()
        self.assertEqual(
            self.d._detected_positions(self.d._marker_scan_text()), [])
        self.assertEqual(str(self.d.pos_btn.cget('state')), 'disabled')

    def test_insert_marker_is_numbered(self):
        self.d._insert_marker()
        self._flush()
        tpl = self.d._template()
        self.assertIn('§FUZZ1§', tpl)
        self.assertNotIn('§FUZZ§', tpl.replace('§FUZZ1§', ''))
        self.d._insert_marker()
        tpl = self.d._template()
        self.assertIn('§FUZZ2§', tpl)

    def test_insert_sign_marker_is_numbered(self):
        self.d._insert_sign_marker()
        tpl = self.d._template()
        self.assertIn('§SIGN1§', tpl)
        # Bare §SIGN§ must never be produced.
        self.assertNotIn('§SIGN§', tpl.replace('§SIGN1§', ''))
        self.assertEqual(self.d._sign_positions(), [1])
        self.d._insert_sign_marker()
        self.assertEqual(self.d._sign_positions(), [1, 2])

    def test_numbered_sign_markers_all_sign(self):
        # Every §SIGNn§ resolves to the signed artifact (one signer). The
        # signer itself is stubbed — the change under test is the substitution.
        raw = 'POST / HTTP/1.1\nA: §SIGN1§\nB: §SIGN2§\n\nx'
        fv = {'category': 'c', 'alg': 'a', 'kind': 'hmac'}
        orig_cred, orig_art = R.sign_resolve_cred, R.sign_build_artifact
        R.sign_resolve_cred = lambda *a, **k: 'CRED'
        R.sign_build_artifact = lambda *a, **k: 'ARTIFACT'
        try:
            out = R._sign_request(raw, (), fv, [], [], {}, {})
        finally:
            R.sign_resolve_cred, R.sign_build_artifact = orig_cred, orig_art
        self.assertNotIn('§SIGN', out)       # both markers gone
        self.assertEqual(out,
                         'POST / HTTP/1.1\nA: ARTIFACT\nB: ARTIFACT\n\nx')

    def test_keeps_typed_payloads_when_new_position_appears(self):
        self.d.req_txt.insert('end', ' §FUZZ1§ ')
        self._flush()
        self.d.payloads_txt.set_content('alpha\nbeta')
        # Add a second position; the first position's payloads must survive.
        self.d.req_txt.insert('end', ' §FUZZ2§ ')
        self._flush()
        self.assertEqual(self.d.active_pos, 1)
        self.d._save_active()
        self.assertEqual(self.d.pos_payloads[1], 'alpha\nbeta')
        self.assertEqual(sorted(self.d.pos_payloads), [1, 2])


if __name__ == '__main__':
    unittest.main()
