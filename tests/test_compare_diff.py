"""Compare in the Site Structure + Fuzzer, and the tail-follow helper.

Compare mirrors the History popup: select two rows/nodes (Ctrl-click the
second), then diff their requests or responses in HistoryDiffDialog. The menu
rows stay clickable and warn unless exactly two are selected. tree_at_bottom()
backs the pause-on-scroll tail-follow.
"""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

H = 'http://t.example'
_root = _tk_root()


class MakeDiffRecord(unittest.TestCase):
    def test_splits_head_and_body(self):
        rec = R.make_diff_record(
            'x', 'GET /a HTTP/1.1\nHost: h\n\nreqbody',
            'HTTP/1.1 200 OK\nX: 1\n\nrespbody', H)
        self.assertEqual(rec['method'], 'GET')
        self.assertEqual(rec['req_body'], 'reqbody')
        self.assertEqual(rec['resp_body'], 'respbody')
        self.assertIn('Host: h', rec['req_head'])

    def test_feeds_history_diff(self):
        a = R.make_diff_record('A', 'GET /a HTTP/1.1\n\nfoo',
                               'HTTP/1.1 200 OK\n\nhello')
        b = R.make_diff_record('B', 'GET /b HTTP/1.1\n\nbar',
                               'HTTP/1.1 200 OK\n\nworld')
        d = R.history_diff(a, b, 'response')
        self.assertTrue(any('hello' in l for l in d))
        self.assertTrue(any('world' in l for l in d))


class TreeAtBottom(unittest.TestCase):
    def test_empty_or_error_is_true(self):
        # A fits-on-screen / empty tree reports bottom (so follow stays on).
        class _Fits:
            def yview(self):
                return (0.0, 1.0)
        self.assertTrue(R.tree_at_bottom(_Fits()))

        class _Scrolled:
            def yview(self):
                return (0.3, 0.6)          # user scrolled up
        self.assertFalse(R.tree_at_bottom(_Scrolled()))

        class _Broken:
            def yview(self):
                raise RuntimeError('gone')
        self.assertTrue(R.tree_at_bottom(_Broken()))   # safe default


@unittest.skipIf(_root is None, 'no display for Tk')
class GraphCompare(unittest.TestCase):
    def setUp(self):
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)

    def tearDown(self):
        self.frame.destroy()
        settle()

    def _add(self, path, parent=None):
        self.gp.add_node(R.SiteNode(H + path, 'page',
                                    H + parent if parent else None))

    def test_tree_is_multiselect(self):
        self.assertEqual(str(self.gp.tree['selectmode']), 'extended')

    def test_compare_warns_unless_two_selected(self):
        self._add('/a')
        self._add('/b', '/a')
        self.gp._rebuild_tree()

        def click(label):
            """Run the row's command; returns (warnings shown, diffs opened)."""
            cmd = next(c for lbl, c in self.gp._options_items() if lbl == label)
            with mock.patch.object(R.messagebox, 'showwarning') as warn, \
                    mock.patch.object(R, 'HistoryDiffDialog') as diff:
                cmd()
            return warn.call_count, diff.call_count

        for label in ('Compare Requests', 'Compare Responses'):
            self.gp.tree.selection_set(())          # none selected
            self.assertEqual(click(label), (1, 0))
            self.gp.tree.selection_set(H + '/a')    # one selected
            self.assertEqual(click(label), (1, 0))
            self.gp.tree.selection_add(H + '/b')    # two selected
            self.assertEqual(click(label), (0, 1))

    def test_selected_nodes_resolve_to_sitenodes(self):
        self._add('/x')
        self._add('/y', '/x')
        self.gp._rebuild_tree()
        self.gp.tree.selection_set(H + '/x', H + '/y')
        nodes = self.gp._selected_nodes()
        self.assertEqual({n.url for n in nodes}, {H + '/x', H + '/y'})

    def test_inspector_menu_has_compare_section(self):
        """The Site Structure right-click posts the inspector's Options menu, so
        the Compare rows must live there too and drive the graph's compare."""
        ip = R.InfoPanel(self.frame, ai=None)
        ip.graph_panel = self.gp
        self.gp.info_panel = ip
        labels = [lbl for lbl, _cb in ip._opt_items()]
        self.assertIn('Compare Requests', labels)
        self.assertIn('Compare Responses', labels)

        self._add('/a')
        self._add('/b', '/a')
        self.gp._rebuild_tree()
        self.gp.tree.selection_set(H + '/a', H + '/b')
        cb = {lbl: c for lbl, c in ip._opt_items()}
        with mock.patch.object(R, 'HistoryDiffDialog') as diff:
            cb['Compare Responses']()
        self.assertEqual(diff.call_count, 1)


if __name__ == '__main__':
    unittest.main()
