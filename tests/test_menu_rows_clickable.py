"""Options ▾ rows are never greyed out. A `None` command is what makes scroll_menu
grey a row, so only divider rows may have one; a row clicked in a state where it
can't work opens a warning popup instead.
"""
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

H = 'http://t.example'
_root = _tk_root()


def grey_rows(items):
    """Labels of the rows scroll_menu would grey that aren't group separators."""
    return [t for t, c in items
            if c is None and not t.startswith(('—', '–'))]


def row(items, label):
    return next(c for t, c in items if t == label or t.endswith(' ' + label))


class Warns:
    """Assert running `cmd` shows exactly one warning popup."""
    def assert_warns(self, cmd):
        with mock.patch.object(R.messagebox, 'showwarning') as warn:
            cmd()
        self.assertEqual(warn.call_count, 1, 'expected one warning popup')


@unittest.skipIf(_root is None, 'no display')
class GraphAndInspector(Warns, unittest.TestCase):
    def setUp(self):
        self.gp = R.GraphPanel(_root)
        self.gp.pack()
        self.gp.set_root_host(H) if hasattr(self.gp, 'set_root_host') else None
        self.ip = R.InfoPanel(_root, None)
        self.ip.graph_panel = self.gp

    def tearDown(self):
        self.gp.destroy()
        self.ip.destroy()
        settle()

    def test_no_grey_rows_when_empty(self):
        self.assertEqual(grey_rows(self.gp._options_items()), [])
        self.assertEqual(grey_rows(self.ip._opt_items()), [])

    def test_empty_graph_rows_warn(self):
        for items in (self.gp._options_items(), self.ip._opt_items()):
            for label in ('Delete selected', 'Delete all', 'Delete all domains',
                          'Undo delete'):
                self.assert_warns(row(items, label))
        for label in ('Compare Requests', 'Compare Responses'):
            self.assert_warns(row(self.gp._options_items(), label))
        # Send to Repeater/Fuzzer/Deobfuscator stay shown with nothing selected
        # and warn when clicked (0 nodes selected).
        for label in ('Send to Repeater', 'Send to Fuzzer',
                      'Send to Deobfuscator'):
            items = self.gp._options_items()
            self.assertIn(label, [t for t, _c in items])
            self.assert_warns(row(items, label))

    def test_rows_still_act_when_they_can(self):
        self.gp.add_node(R.SiteNode(H + '/a', 'page', None))
        self.gp._rebuild_tree()
        self.gp.tree.selection_set(H + '/a')
        # 'Delete all' asks for confirmation (askyesno) — answer Yes, or the
        # modal dialog waits forever on the headless display.
        with mock.patch.object(R.messagebox, 'showwarning') as warn, \
                mock.patch.object(R.messagebox, 'askyesno', return_value=True):
            row(self.ip._opt_items(), 'Delete selected')()
            self.assertNotIn(H + '/a', self.gp.nodes)
            row(self.ip._opt_items(), 'Undo delete')()
            self.assertIn(H + '/a', self.gp.nodes)
            row(self.gp._options_items(), 'Delete all')()
            self.assertEqual(self.gp.nodes, {})
        warn.assert_not_called()


@unittest.skipIf(_root is None, 'no display')
class Fuzzer(Warns, unittest.TestCase):
    def setUp(self):
        self.dlg = R.FuzzerDialog(_root, R.SiteNode(H + '/a', 'page', None))
        self.dlg.update_idletasks()
        self.dlg.active_pos = None

    def tearDown(self):
        self.dlg.destroy()
        settle()

    def test_no_grey_rows(self):
        for items in (self.dlg._fuzz_options_extra(), self.dlg._gen_items(),
                      self.dlg._proc_items()):
            self.assertEqual(grey_rows(items), [])

    def test_compare_warns_unless_two_results_selected(self):
        extra = self.dlg._fuzz_options_extra()
        self.assert_warns(row(extra, 'Compare Requests'))
        self.assert_warns(row(extra, 'Compare Responses'))

    def test_generators_and_processors_warn_without_a_position(self):
        with mock.patch.object(R.messagebox, 'showinfo') as info:
            row(self.dlg._gen_items(), 'Number range')()
        self.assertEqual(info.call_count, 1)
        procs = self.dlg._proc_items()
        # Nothing set and (in setUp) no §FUZZ§ position in the request, so every
        # action row warns instead of acting, and the chain stays empty.
        self.assert_warns(row(procs, 'Clear encodes'))
        self.assert_warns(row(procs, 'Encode'))
        self.assert_warns(row(procs, 'Encrypt'))
        self.assert_warns(row(procs, 'Chain manager'))
        self.assertEqual(self.dlg.pos_chain, {})


@unittest.skipIf(_root is None, 'no display')
class Clipboard(Warns, unittest.TestCase):
    def test_paste_on_a_read_only_box_warns_and_leaves_it_alone(self):
        box = tk.Text(_root)
        self.addCleanup(box.destroy)
        box._readonly = True
        items = R.clipboard_items(box)
        self.assertEqual(grey_rows(items), [])
        self.assert_warns(row(items, 'Paste'))
        self.assertEqual(box.get('1.0', 'end-1c'), '')


@unittest.skipIf(_root is None, 'no display')
class HistoryRows(Warns, unittest.TestCase):
    """These were never grey, but clicked with no selection they did nothing."""
    def setUp(self):
        panel = types.SimpleNamespace(
            history=[], _history_win=None, on_save_node=None, on_repeat_node=None,
            on_fuzz_node=None, _import_har=lambda: None, _export_har=lambda: None)
        self.win = R.ProxyHistoryDialog(_root, panel)

    def tearDown(self):
        self.win.destroy()
        settle()

    def test_empty_history_rows_warn(self):
        items = self.win._history_options()
        self.assertEqual(grey_rows(items), [])
        for label in ('Delete selected', 'Delete all', 'Send to Repeater',
                      'Send to Fuzzer', 'Save in Site Structure', 'Compare Requests',
                      'Compare Responses'):
            self.assert_warns(row(items, label))


if __name__ == '__main__':
    unittest.main()
