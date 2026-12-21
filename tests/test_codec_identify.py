"""Encode/Decode: Identify Encoding reads each line of the Input box (one entry per
line) and steps through every coding of every line; the green Encode/Decode button
runs the transform (no live auto-update) and warns when identify was ambiguous."""
import base64
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display')
class IdentifyAndRun(unittest.TestCase):
    def setUp(self):
        self.dlg = R._CodecDialog(_root, 'base64', True)
        self.addCleanup(settle)
        self.addCleanup(self.dlg.destroy)

    # ── layout ──
    def test_no_identify_textline(self):
        self.assertFalse(hasattr(self.dlg, '_det_input'))

    def test_arrows_sit_right_of_the_checkbox_with_equal_gaps(self):
        self.dlg.update()
        box = self.dlg._det_box
        up, dn = self.dlg._up_btn, self.dlg._dn_btn
        btn = [w for w in box.master.winfo_children()
               if isinstance(w, R.Btn) and 'Identify' in str(w.cget('text'))][0]
        xs = [box.winfo_x(), up.winfo_x(), dn.winfo_x(), btn.winfo_x()]
        self.assertEqual(xs, sorted(xs))              # box, ▲, ▼, Identify
        gap_box_up = up.winfo_x() - (box.winfo_x() + box.winfo_width())
        gap_dn_btn = btn.winfo_x() - (dn.winfo_x() + dn.winfo_width())
        self.assertEqual(gap_box_up, gap_dn_btn)

    def test_run_button_is_bottom_left_and_sized_to_the_wider_label(self):
        self.assertEqual(int(self.dlg._run_btn.cget('width')),
                         max(len('Encode'), len('Decode')))
        self.dlg.update()
        self.assertLess(self.dlg._run_btn.winfo_rootx(),
                        self.dlg.out.winfo_rootx() + self.dlg.out.winfo_width())

    def test_run_button_label_follows_direction(self):
        self.dlg._dir.set('decode'); self.dlg._on_change()
        self.assertEqual(str(self.dlg._run_btn.cget('text')), 'Decode')
        self.dlg._dir.set('encode'); self.dlg._on_change()
        self.assertEqual(str(self.dlg._run_btn.cget('text')), 'Encode')

    # ── no live auto-update ──
    def test_typing_does_not_change_the_output(self):
        self.dlg.inp.set_content(base64.b64encode(b'hello there friend').decode())
        self.dlg.inp.event_generate('<KeyRelease>')
        self.dlg.update()
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), '')

    def test_button_runs_the_transform(self):
        self.dlg.inp.set_content(base64.b64encode(b'hello there friend').decode())
        self.dlg._dir.set('decode')
        self.dlg._run_btn.invoke()
        self.assertIn('hello there friend', self.dlg.out.get('1.0', 'end'))

    # ── multi-line identify ──
    def test_each_line_and_each_coding_is_a_step(self):
        self.dlg.inp.set_content('6162636465\n' +
                                 base64.b64encode(b'second line, longer').decode())
        self.dlg._detect()
        self.assertTrue(self.dlg._cand_multi)
        self.assertEqual({c[0] for c in self.dlg._cands}, {1, 2})
        self.assertIn('Line 1:', self.dlg._det_result.get())
        # step to a line-2 candidate
        while self.dlg._cands[self.dlg._cand_i][0] == 1:
            self.dlg._cand_step(1)
        self.assertIn('Line 2:', self.dlg._det_result.get())

    def test_single_line_single_coding_is_green(self):
        self.dlg.inp.set_content(base64.b64encode(b'hello world, friend').decode())
        self.dlg._detect()
        self.assertFalse(self.dlg._cand_multi)
        self.assertEqual(self.dlg._det_box.state, 'success')
        self.assertFalse(self.dlg._identify_ambiguous)

    def test_a_line_with_several_codings_is_the_question_status(self):
        self.dlg.inp.set_content('6162636465')
        self.dlg._detect()
        if len(self.dlg._cands) > 1:
            self.assertTrue(self.dlg._identify_ambiguous)
            self.assertEqual(self.dlg._det_box.state, 'question')

    def test_input_is_left_as_typed(self):
        self.dlg.inp.set_content('aGVsbG8gd29ybGQ=\n')
        self.dlg._detect()
        self.assertEqual(self.dlg.inp.get('1.0', 'end-1c'), 'aGVsbG8gd29ybGQ=\n')

    def test_empty_stays_idle(self):
        self.dlg._detect()
        self.assertEqual(self.dlg._cands, [])
        self.assertEqual(self.dlg._det_result.get(), '')

    # ── warning (only after an ambiguous identify) ──
    def test_no_warning_without_identifying(self):
        self.dlg.inp.set_content(base64.b64encode(b'hello world here').decode())
        with mock.patch.object(R.messagebox, 'askyesno') as ask:
            self.dlg._run_btn.invoke()
        ask.assert_not_called()
        self.assertTrue(self.dlg.out.get('1.0', 'end-1c'))

    def test_warning_when_identify_was_ambiguous(self):
        self.dlg._identify_ambiguous = True
        self.dlg.inp.set_content('6162636465')
        with mock.patch.object(R.messagebox, 'askyesno', return_value=False) as ask:
            self.dlg._run_btn.invoke()
        ask.assert_called_once()
        self.assertEqual(self.dlg.out.get('1.0', 'end-1c'), '')   # cancelled

    def test_warning_accepted_proceeds(self):
        self.dlg._identify_ambiguous = True
        self.dlg.inp.set_content(base64.b64encode(b'hello world here').decode())
        self.dlg._dir.set('decode')
        with mock.patch.object(R.messagebox, 'askyesno', return_value=True):
            self.dlg._run_btn.invoke()
        self.assertIn('hello world here', self.dlg.out.get('1.0', 'end'))


if __name__ == '__main__':
    unittest.main()
