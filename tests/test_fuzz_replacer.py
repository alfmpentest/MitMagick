"""Fuzzer replacer (Processors ▾ → Replacer): slip a fixed "replacer" request
in between the fuzzing payloads every N requests, with chosen §FUZZn§ positions
filled with set values. Defeats flawed brute-force protection that resets the
failed-attempt / IP-block counter on a successful login — seed your own valid
credentials at intervals so the limit is never reached.

Covers the Processors menu (Replacer as a root option, Clear replacers under
Manage), the Set-replacer popup's apply/validation, and the FuzzerDialog config
round-trip + clear.
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class FuzzReplacerMenu(unittest.TestCase):
    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        self.d.update()

    def tearDown(self):
        self.d.destroy()
        settle()

    def _labels(self):
        return [lbl for lbl, _cmd in self.d._proc_items()]

    def test_replacer_is_a_root_option_clear_under_manage(self):
        labels = self._labels()
        # 'Replace' is now a root option (opens the Set-replacer popup); it is no
        # longer its own section, and 'Clear replaces' lives under Manage.
        self.assertIn('Replace', labels)
        self.assertNotIn('—  Replacer  —', labels)
        self.assertNotIn('Set replacer', labels)
        self.assertIn('—  Manage  —', labels)
        self.assertIn('Clear replaces', labels)
        self.assertLess(labels.index('—  Manage  —'),
                        labels.index('Clear replaces'))
        # The root 'Replace' row sits before the Manage section.
        self.assertLess(labels.index('Replace'), labels.index('—  Manage  —'))

    def test_replacer_label_has_no_ellipsis(self):
        self.assertIn('Replace', self._labels())
        self.assertNotIn('Replace…', self._labels())

    def test_apply_and_clear_config(self):
        self.d._apply_replacer({1: 'admin', 2: 'hunter2'}, 7)
        self.assertEqual(self.d.replacer_vals, {1: 'admin', 2: 'hunter2'})
        self.assertEqual(self.d.replacer_interval, 7)
        self.d._clear_replacers()
        self.assertEqual(self.d.replacer_vals, {})
        self.assertEqual(self.d.replacer_interval, 0)

    def test_open_without_positions_warns_and_leaves_config_empty(self):
        # No §FUZZn§ markers in the request → Set replacer warns, no popup, no
        # config change (warn_unavailable is non-blocking so this returns at once).
        calls = []
        orig = R.warn_unavailable
        R.warn_unavailable = lambda *a, **k: calls.append(a)
        try:
            self.d._open_replacer()
        finally:
            R.warn_unavailable = orig
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.d.replacer_vals, {})
        self.assertEqual(self.d.replacer_interval, 0)


@unittest.skipIf(_root is None, 'no display for Tk')
class SetReplacerPopup(unittest.TestCase):
    def setUp(self):
        self.result = None

    def _open(self, cur_vals=None, cur_interval=0):
        dlg = R._FuzzReplacerDialog(
            _root, [1, 2], cur_vals or {}, cur_interval,
            lambda vals, interval: setattr(self, 'result', (vals, interval)))
        dlg.update()
        return dlg

    @staticmethod
    def _walk(w):
        out = [w]
        for c in w.winfo_children():
            out += SetReplacerPopup._walk(c)
        return out

    def test_positions_use_single_dropdown_not_checkboxes(self):
        # The owner's ask: ONE Wizard-style position dropdown (like the main
        # Fuzzer's §FUZZ§ menu), not one Checkbutton per position.
        dlg = self._open()
        widgets = self._walk(dlg)
        checks = [w for w in widgets if w.winfo_class() == 'Checkbutton']
        self.assertEqual(checks, [])                    # no per-position ticks
        self.assertTrue(hasattr(dlg._pos_btn, 'open_menu'))  # a scroll_menu btn
        self.assertEqual([lbl for lbl, _c in dlg._pos_items()],
                         ['FUZZ1', 'FUZZ2'])            # all positions offered
        dlg.destroy()
        settle()

    def test_descriptive_label_removed(self):
        # The "Slip one fixed replacer request…" blurb is gone from the popup.
        dlg = self._open()
        texts = [w.cget('text') for w in self._walk(dlg)
                 if w.winfo_class() == 'Label']
        self.assertFalse(any('Slip one fixed' in t for t in texts), texts)
        dlg.destroy()
        settle()

    def test_apply_returns_filled_positions_and_interval(self):
        dlg = self._open()
        dlg._select_pos(1)
        dlg._val_var.set('admin')
        dlg._select_pos(2)
        dlg._val_var.set('')            # no value → excluded
        dlg._interval_var.set('5')
        dlg._apply()
        self.assertEqual(self.result, ({1: 'admin'}, 5))
        self.assertFalse(dlg.winfo_exists())    # applied → closed
        settle()

    def test_prefills_from_current_config(self):
        dlg = self._open({2: 'pw'}, 9)
        self.assertEqual(dlg._active, 2)        # dropdown starts on the set one
        self.assertEqual(dlg._val_var.get(), 'pw')
        self.assertEqual(dlg._vals.get(2), 'pw')
        self.assertEqual(dlg._vals.get(1), '')
        self.assertEqual(dlg._interval_var.get(), '9')
        dlg.destroy()
        settle()

    def test_rejects_no_filled_position(self):
        dlg = self._open()
        dlg._interval_var.set('5')
        dlg._apply()
        self.assertIsNone(self.result)          # no callback
        self.assertTrue(dlg.winfo_exists())     # stays open with a message
        self.assertTrue(dlg.msg_lbl.cget('text'))
        dlg.destroy()
        settle()

    def test_rejects_bad_interval(self):
        dlg = self._open()
        dlg._select_pos(1)
        dlg._val_var.set('x')
        dlg._interval_var.set('0')
        dlg._apply()
        self.assertIsNone(self.result)
        self.assertTrue(dlg.winfo_exists())
        self.assertTrue(dlg.msg_lbl.cget('text'))
        dlg.destroy()
        settle()


if __name__ == '__main__':
    unittest.main()
