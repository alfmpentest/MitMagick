"""Crack's Identify Hash: it reads each line of the Hash(es) box (one hash per
instance) and makes every type of every hash one ▲/▼ step (1.1, 1.2, 2.1, 2.2,
2.3, …). The read-only textline shows the current hash, the box beside it the one
type. The status box is green when every hash has one type, orange ? when a single
hash has several; cracking then warns before it runs."""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


def _descend(w):
    """Every widget under `w` (depth-first)."""
    for c in w.winfo_children():
        yield c
        yield from _descend(c)


@unittest.skipIf(_root is None, 'no display')
class IdentifyHash(unittest.TestCase):
    def setUp(self):
        self.dlg = R._CrackDialog(_root)
        self.addCleanup(settle)
        self.addCleanup(self.dlg.destroy)

    def _identify(self, mapping):
        """Run Identify Hash with hashid stubbed by `mapping` (hash → [types])."""
        with mock.patch.object(type(self.dlg), '_hashid_types',
                               staticmethod(lambda h: mapping.get(h, []))):
            self.dlg._identify_hash()

    # ── layout ──
    def test_no_editable_identify_textline(self):
        self.assertFalse(hasattr(self.dlg, 'one_hash'))
        self.assertEqual(str(self.dlg._cur_hash.cget('state')), 'readonly')

    def test_arrows_sit_right_of_the_checkbox_with_equal_gaps(self):
        self.dlg.update()
        box, up, dn = self.dlg._type_box, self.dlg._hash_up, self.dlg._hash_dn
        btn = [w for w in box.master.winfo_children()
               if isinstance(w, R.Btn) and 'Identify' in str(w.cget('text'))][0]
        xs = [box.winfo_x(), up.winfo_x(), dn.winfo_x(), btn.winfo_x()]
        self.assertEqual(xs, sorted(xs))              # checkbox, ▲, ▼, Identify
        gap_box_up = up.winfo_x() - (box.winfo_x() + box.winfo_width())
        gap_dn_btn = btn.winfo_x() - (dn.winfo_x() + dn.winfo_width())
        self.assertEqual(gap_box_up, gap_dn_btn)

    # ── navigation through (hash, type) pairs ──
    def test_steps_through_every_type_of_every_hash(self):
        self.dlg.hashes.set_content('aaa\nbbb')
        self._identify({'aaa': ['MD5', 'NTLM'], 'bbb': ['SHA-1', 'SHA-256', 'MD4']})
        self.assertEqual(self.dlg._hash_cands,
                         [('aaa', 'MD5'), ('aaa', 'NTLM'), ('bbb', 'SHA-1'),
                          ('bbb', 'SHA-256'), ('bbb', 'MD4')])
        seen = []
        for _ in range(4):
            seen.append((self.dlg._cur_hash.get(),
                         self.dlg._type_result.get().split('  ')[0]))
            self.dlg._hash_step(1)
        seen.append((self.dlg._cur_hash.get(),
                     self.dlg._type_result.get().split('  ')[0]))
        self.assertEqual(seen, [('aaa', 'MD5'), ('aaa', 'NTLM'), ('bbb', 'SHA-1'),
                                ('bbb', 'SHA-256'), ('bbb', 'MD4')])
        self.dlg._hash_step(-1)
        self.assertEqual(self.dlg._cur_hash.get(), 'bbb')
        self.assertIn('SHA-256', self.dlg._type_result.get())

    def test_counter_spans_all_pairs(self):
        self.dlg.hashes.set_content('aaa\nbbb')
        self._identify({'aaa': ['MD5', 'NTLM'], 'bbb': ['SHA-1']})
        self.assertIn('(1/3)', self.dlg._type_result.get())

    # ── status ──
    def test_several_hashes_each_one_type_stay_green(self):
        self.dlg.hashes.set_content('aaa\nbbb\nccc')
        self._identify({'aaa': ['MD5'], 'bbb': ['SHA-1'], 'ccc': ['NTLM']})
        self.assertEqual(self.dlg._type_box.state, 'success')
        self.assertFalse(self.dlg._identify_ambiguous)

    def test_one_hash_with_several_types_is_the_question_status(self):
        self.dlg.hashes.set_content('aaa\nbbb')
        self._identify({'aaa': ['MD5', 'NTLM', 'MD4'], 'bbb': ['SHA-1']})
        self.assertEqual(self.dlg._type_box.state, 'question')
        self.assertTrue(self.dlg._identify_ambiguous)

    def test_single_result_locks_both_arrows(self):
        self.dlg.hashes.set_content('aaa')
        self._identify({'aaa': ['MD5']})
        self.assertEqual(str(self.dlg._hash_up.cget('state')), 'disabled')
        self.assertEqual(str(self.dlg._hash_dn.cget('state')), 'disabled')

    def test_unidentified_hashes_are_skipped(self):
        self.dlg.hashes.set_content('aaa\nzzz\nbbb')
        self._identify({'aaa': ['MD5'], 'bbb': ['SHA-1']})
        self.assertEqual([h for h, _t in self.dlg._hash_cands], ['aaa', 'bbb'])

    def test_nothing_identified_is_red(self):
        self.dlg.hashes.set_content('zzz')
        self._identify({})
        self.assertEqual(self.dlg._type_box.state, 'fail')
        self.assertEqual(self.dlg._cur_hash.get(), '')
        self.assertFalse(self.dlg._identify_ambiguous)

    def test_empty_box_is_red(self):
        self._identify({})
        self.assertEqual(self.dlg._type_box.state, 'fail')
        self.assertIn('enter a hash', self.dlg._type_result.get())

    def test_missing_hashid_is_reported(self):
        self.dlg.hashes.set_content('aaa')
        with mock.patch.object(type(self.dlg), '_hashid_types',
                               staticmethod(mock.Mock(side_effect=FileNotFoundError))):
            self.dlg._identify_hash()
        self.assertEqual(self.dlg._type_box.state, 'fail')
        self.assertIn('not installed', self.dlg._type_result.get())

    def test_selection_prefills_the_hash_box(self):
        dlg = R._CrackDialog(_root, 'deadbeef')
        self.addCleanup(dlg.destroy)
        self.assertIn('deadbeef', dlg.hashes.get('1.0', 'end'))

    # ── warning before cracking ──
    def test_no_warning_without_identifying(self):
        self.dlg.hashes.set_content('5f4dcc3b5aa765d61d8327deb882cf99')
        self.dlg.wordlist_txt.set_content('password')
        with mock.patch.object(R.messagebox, 'askyesno') as ask, \
                mock.patch.object(R.messagebox, 'showerror'), \
                mock.patch.object(self.dlg, '_collect', return_value=(None, 'x')):
            self.dlg._start_crack()
        ask.assert_not_called()

    def test_warning_when_identify_was_ambiguous(self):
        self.dlg.hashes.set_content('aaa')
        self._identify({'aaa': ['MD5', 'NTLM']})
        with mock.patch.object(R.messagebox, 'askyesno', return_value=False) as ask, \
                mock.patch.object(self.dlg, '_collect') as collect:
            self.dlg._start_crack()
        ask.assert_called_once()
        collect.assert_not_called()               # cancelled before collecting

    def test_warning_accepted_proceeds(self):
        self.dlg.hashes.set_content('aaa')
        self._identify({'aaa': ['MD5', 'NTLM']})
        with mock.patch.object(R.messagebox, 'askyesno', return_value=True), \
                mock.patch.object(self.dlg, '_collect',
                                  return_value=(None, 'stop here')) as collect, \
                mock.patch.object(R.messagebox, 'showerror'):
            self.dlg._start_crack()
        collect.assert_called_once()


@unittest.skipIf(_root is None, 'no display')
class ResultLayout(unittest.TestCase):
    """Owner's ask: Hash(es) (left half) and Wordlist (right half) side by side,
    each a half-width box with a Load button under it; loading bar + ✓/✗ square on
    the Wordlist header; Result is a textbox; Copy output bottom-right."""
    def setUp(self):
        self.dlg = R._CrackDialog(_root)
        self.dlg.update()
        self.addCleanup(settle)
        self.addCleanup(self.dlg.destroy)

    def test_loading_bar_and_square_on_the_wordlist_header(self):
        self.assertIsInstance(self.dlg.progress, R.Chicago95Progress)
        self.assertEqual(self.dlg.progress.height, 16)
        row = self.dlg.progress.master
        self.assertIs(self.dlg._result_box.master, row)
        self.assertTrue(any(isinstance(w, R.tk.Label)
                            and 'Wordlist' in str(w.cget('text'))
                            for w in row.winfo_children()))

    def test_two_half_width_boxes_side_by_side(self):
        d = self.dlg
        self.assertFalse(hasattr(d, 'wordlist'))          # old entry+Browse gone
        self.assertEqual(int(d.hashes.cget('width')), 36)
        self.assertEqual(int(d.wordlist_txt.cget('width')), 36)
        d.update_idletasks()
        # the wordlist box sits to the RIGHT of the hash box
        self.assertGreater(d.wordlist_txt.winfo_rootx(), d.hashes.winfo_rootx())

    def test_load_buttons_under_each_box(self):
        labels = {str(w.cget('text')) for w in _descend(self.dlg)
                  if isinstance(w, R.Btn)}
        self.assertIn(' Load hash(es)… ', labels)
        self.assertIn(' Load wordlist… ', labels)

    def test_load_fills_the_boxes_from_a_file(self):
        import tempfile, os
        fd, p = tempfile.mkstemp(suffix='.txt')
        os.write(fd, b'alpha\nbeta\n'); os.close(fd)
        self.addCleanup(os.remove, p)
        with mock.patch.object(R.filedialog, 'askopenfilename', return_value=p):
            self.dlg._load_wordlist()
            self.dlg._load_hashes()
        self.assertEqual(self.dlg.wordlist_txt.get('1.0', 'end-1c'), 'alpha\nbeta')
        self.assertEqual(self.dlg.hashes.get('1.0', 'end-1c'), 'alpha\nbeta')

    def test_dictionary_attack_needs_words_in_the_box(self):
        self.dlg.hashes.set_content('5f4dcc3b5aa765d61d8327deb882cf99')
        self.dlg.wordlist_txt.set_content('')
        spec, err = self.dlg._collect()
        self.assertIsNone(spec)
        self.assertIn('wordlist', err.lower())

    def test_result_is_a_textbox_not_a_one_line_entry(self):
        # a Text under the Result box (dual_scrollbars exposes the Text API):
        # several cracked lines each land on their own row
        self.dlg._set_result(['a:1', 'b:2'], True)
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), 'a:1\nb:2')

    def test_no_status_square_beside_the_result(self):
        # the only StatusBox in the Result area is gone; it lives on Hash(es)
        self.assertIsNot(self.dlg._result_box.master, self.dlg.out.master)

    def test_copy_output_button_is_bottom_right(self):
        btns = [w for w in self.dlg.run_btn.master.winfo_children()
                if isinstance(w, R.Btn)]
        copy = [b for b in btns if 'Copy output' in str(b.cget('text'))]
        self.assertTrue(copy, 'Copy output button missing')
        self.assertEqual(copy[0].pack_info()['side'], 'right')

    def test_loading_bar_animates_while_running(self):
        self.dlg._set_running(True)
        self.assertIsNotNone(self.dlg.progress._anim)
        self.dlg._set_running(False)
        self.assertIsNone(self.dlg.progress._anim)

    def test_gap_under_bar_matches_gap_above_bar(self):
        d = self.dlg
        d.update_idletasks()
        idb = [w for w in _descend(d)
               if isinstance(w, R.Btn) and 'Identify' in str(w.cget('text'))][0]
        bar, box = d.progress, d.hashes.master
        above = bar.winfo_rooty() - (idb.winfo_rooty() + idb.winfo_height())
        below = box.winfo_rooty() - (bar.winfo_rooty() + bar.winfo_height())
        self.assertLessEqual(abs(above - below), 1)      # same gap X

    # ── hash:password / password format radios ──
    CRACKED = ['26323c16d5f4dabff3bb136f2460a943:onceuponatime']

    def test_format_radios_on_the_result_line(self):
        labels = {str(w.cget('text')) for w in _descend(self.dlg)
                  if isinstance(w, R.tk.Radiobutton)}
        self.assertTrue({'hash:password', 'password'} <= labels)

    def test_pair_is_the_default_format(self):
        self.dlg._set_result(self.CRACKED, True)
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), self.CRACKED[0])

    def test_password_only_format(self):
        self.dlg._set_result(self.CRACKED, True)
        self.dlg._fmt.set('plain')
        self.dlg._on_fmt_change()
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), 'onceuponatime')

    def test_toggle_does_not_wipe_an_error_message(self):
        self.dlg._set_result('hashcat aborted', False)
        self.dlg._fmt.set('plain')
        self.dlg._on_fmt_change()
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), 'hashcat aborted')


class ExtractError(unittest.TestCase):
    """_extract_error turns a hashcat abort dump into a useful one-liner and
    never leaves just the 'Stopped: <date>' footer in the Result box."""
    err = staticmethod(R._CrackDialog._extract_error)

    # hashcat's status block as printed on a no-device abort (VM with no GPU).
    ABORT = [
        'hashcat (v6.2.6) starting',
        '* Device #1: Not enough allocatable device memory for this attack.',
        'Started: Mon Nov 30 13:41:50 2026',
        'Stopped: Mon Nov 30 13:41:56 2026',
    ]
    STATUS_ONLY = [
        'Session..........: hashcat',
        'Status...........: Aborted',
        'Hash.Mode........: 0 (MD5)',
        'Started: Mon Nov 30 13:41:50 2026',
        'Stopped: Mon Nov 30 13:41:56 2026',
    ]

    def test_device_line_wins_over_the_footer(self):
        self.assertIn('allocatable device memory', self.err(self.ABORT))

    def test_status_verdict_when_no_error_keyword(self):
        self.assertEqual(self.err(self.STATUS_ONLY), 'hashcat Aborted')

    def test_never_returns_the_stopped_footer(self):
        for lines in (self.ABORT, self.STATUS_ONLY,
                      ['Started: x', 'Stopped: Mon Nov 30 13:41:56 2026']):
            self.assertNotIn('Stopped:', self.err(lines))

    def test_real_parse_error_still_wins(self):
        out = self.err(['Token length exception', 'Stopped: whenever'])
        self.assertEqual(out, 'Token length exception')

    def test_empty_falls_back_to_generic(self):
        self.assertEqual(self.err([]), 'hashcat error')


if __name__ == '__main__':
    unittest.main()
