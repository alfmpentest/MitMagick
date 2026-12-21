"""Fuzzer Processors ▾ — Encoder / Encrypter add popups and the Chain manager.

The Processors menu has Encoder, Encrypter and Replacer as root options (each
opens its own popup), and a Manage section with the Chain manager plus the
Clear … rows. Encoder / Encrypter (_FuzzTransformDialog) add ONE transform
(position + mode + prefix/suffix); the Chain manager (_FuzzChainDialog) reorders
/ edits / removes the transforms on a position.
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class ProcMenu(unittest.TestCase):
    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        self.d.update()

    def tearDown(self):
        self.d.destroy()
        settle()

    def _labels(self):
        return [lbl for lbl, _c in self.d._proc_items()]

    def test_root_options_then_manage_section(self):
        self.assertEqual(self._labels(), [
            'Encode', 'Encrypt', 'Replace',
            '—  Manage  —', 'Chain manager',
            'Clear encodes', 'Clear encrypts', 'Clear replaces'])

    def test_no_processor_checkboxes_or_sections_left(self):
        labels = self._labels()
        self.assertFalse(any(l.startswith(('☑', '☐')) for l in labels))
        # Only Manage is a section now; Encoder/Encrypter/Replacer are root rows.
        self.assertNotIn('—  Encoder  —', labels)
        self.assertNotIn('—  Encrypter  —', labels)
        self.assertNotIn('—  Replacer  —', labels)
        self.assertNotIn('Clear processors', labels)

    def test_clear_handlers_warn_when_empty(self):
        calls = []
        orig = R.warn_unavailable
        R.warn_unavailable = lambda *a, **k: calls.append(a)
        try:
            self.d._clear_encoders()
            self.d._clear_encrypters()
        finally:
            R.warn_unavailable = orig
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.d.pos_chain, {})


@unittest.skipIf(_root is None, 'no display for Tk')
class TransformAddPopup(unittest.TestCase):
    """_FuzzTransformDialog: Encoder / Encrypter add ONE transform."""
    def _open(self, kind='encoder', cur=None, default_pos=1):
        self.captured = None
        dlg = R._FuzzTransformDialog(
            _root, kind, [1, 2], cur or {},
            lambda c: setattr(self, 'captured', c), default_pos=default_pos)
        dlg.update()
        self.addCleanup(settle)
        self.addCleanup(dlg.destroy)
        return dlg

    def test_mode_list_matches_kind(self):
        enc = self._open('encoder')
        self.assertEqual([lbl for lbl, _c in enc._mode_items()],
                         [l for _k, l in R.FUZZ_ENCODERS])
        cry = self._open('encrypter')
        labels = [lbl for lbl, _c in cry._mode_items()]
        self.assertEqual(labels, [l for _k, l in R.FUZZ_ENCRYPTERS])
        # the '(hex)' suffix is gone from the encrypter hash labels
        self.assertEqual(labels, ['MD5', 'SHA-1', 'SHA-256', 'SHA-512'])
        self.assertFalse(any('(hex)' in l for l in labels))

    def test_set_appends_transform_with_prefix_suffix(self):
        d = self._open('encoder')
        d._pick_mode('base64', 'Base64')
        d._prefix_var.set('prefix:')
        d._suffix_var.set(':suffix')
        d._apply()
        self.assertEqual(self.captured[1], [
            {'kind': 'encoder', 'mode': 'base64',
             'prefix': 'prefix:', 'suffix': ':suffix'}])

    def test_set_appends_onto_existing_chain(self):
        cur = {1: [{'kind': 'encrypter', 'mode': 'md5',
                    'prefix': '', 'suffix': ''}]}
        d = self._open('encoder', cur=cur, default_pos=1)
        d._pick_mode('base64', 'Base64')
        d._apply()
        kinds = [(t['kind'], t['mode']) for t in self.captured[1]]
        self.assertEqual(kinds, [('encrypter', 'md5'), ('encoder', 'base64')])

    def test_adds_to_the_chosen_position(self):
        d = self._open('encoder', default_pos=1)
        d._select_pos(2)
        d._apply()
        self.assertNotIn(1, self.captured)
        self.assertIn(2, self.captured)


@unittest.skipIf(_root is None, 'no display for Tk')
class ChainManager(unittest.TestCase):
    """_FuzzChainDialog: reorder (▲/▼) and remove existing transforms only —
    no inline Mode/Order/Prefix/Suffix editing."""
    def _open(self, cur=None, default_pos=1):
        self.captured = None
        dlg = R._FuzzChainDialog(
            _root, [1, 2], cur or {},
            lambda c: setattr(self, 'captured', c), default_pos=default_pos)
        dlg.update()
        self.addCleanup(settle)
        self.addCleanup(dlg.destroy)
        return dlg

    CUR = {1: [{'kind': 'encrypter', 'mode': 'sha256', 'prefix': '', 'suffix': ''},
               {'kind': 'encoder', 'mode': 'base64', 'prefix': 'p', 'suffix': 's'}]}

    def test_edit_widgets_are_gone(self):
        d = self._open(cur=self.CUR)
        for attr in ('_mode_btn', '_order_var', '_order_e', '_prefix_var',
                     '_suffix_var', '_update_btn'):
            self.assertFalse(hasattr(d, attr), attr)

    def test_remove_button_is_bottom_left(self):
        d = self._open(cur=self.CUR)
        self.assertEqual(d._remove_btn.pack_info()['side'], 'left')

    def test_list_has_no_focus_ring(self):
        d = self._open(cur=self.CUR)
        self.assertEqual(int(d._list.cget('highlightthickness')), 0)

    def test_escape_clears_the_selection(self):
        d = self._open(cur=self.CUR)
        d._list.selection_set(0)
        d._list.focus_force()
        d._list.event_generate('<Escape>', when='now')
        d.update()
        self.assertEqual(d._list.curselection(), ())

    def test_arrows_vertically_centred_beside_the_list(self):
        d = self._open(cur=self.CUR)
        d.update_idletasks()
        lb = d._list
        mid_lb = lb.winfo_rooty() + lb.winfo_height() // 2
        mid_pair = (d._up_btn.winfo_rooty()
                    + d._dn_btn.winfo_rooty() + d._dn_btn.winfo_height()) // 2
        self.assertLess(abs(mid_lb - mid_pair), 12)

    def test_move_and_remove_buttons_disabled_until_selection(self):
        d = self._open(cur=self.CUR)
        for b in (d._remove_btn, d._up_btn, d._dn_btn):
            self.assertEqual(str(b.cget('state')), 'disabled')
        d._list.selection_set(0)          # first row: up stays disabled
        d._sync_buttons()
        self.assertEqual(str(d._remove_btn.cget('state')), 'normal')
        self.assertEqual(str(d._up_btn.cget('state')), 'disabled')   # at top
        self.assertEqual(str(d._dn_btn.cget('state')), 'normal')

    def test_down_arrow_moves_selected_row(self):
        d = self._open(cur=self.CUR)
        d._list.selection_set(0)          # the encrypter (slot 1)
        d._sync_buttons()
        d._move(1)                        # move it down
        self.assertEqual(d._list.curselection(), (1,))   # selection follows it
        d._apply()
        kinds = [(t['kind'], t['mode']) for t in self.captured[1]]
        self.assertEqual(kinds, [('encoder', 'base64'), ('encrypter', 'sha256')])

    def test_up_arrow_moves_selected_row(self):
        d = self._open(cur=self.CUR)
        d._list.selection_set(1)          # the encoder (slot 2)
        d._sync_buttons()
        d._move(-1)
        d._apply()
        self.assertEqual([t['kind'] for t in self.captured[1]],
                         ['encoder', 'encrypter'])

    def test_remove_deletes_the_selected_transform(self):
        d = self._open(cur=self.CUR)
        d._list.selection_set(0)
        d._sync_buttons()
        d._remove()
        d._apply()
        self.assertEqual([t['kind'] for t in self.captured[1]], ['encoder'])

    def test_switching_position_reloads_the_list(self):
        cur = {1: self.CUR[1]}
        d = self._open(cur=cur, default_pos=1)
        self.assertEqual(d._list.size(), 2)
        d._select_pos(2)
        self.assertEqual(d._list.size(), 0)


if __name__ == '__main__':
    unittest.main()
