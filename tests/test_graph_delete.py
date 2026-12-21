"""Site Structure delete / undo, right-click selection preservation, and the
single-node-only guards.

- Any node is deletable; deleting a node takes its whole subtree.
- Delete selected (multi), Delete all, and Undo (all the way back).
- A deleted node is gone from GraphPanel.nodes, which is what Export JSON
  serialises, so the export can't carry it.
- Right-click never collapses an existing multi-selection.
- Single-node actions warn when 2+ nodes are selected.
"""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

H = 'http://t.example'
_root = _tk_root()


@unittest.skipIf(_root is None, 'no display for Tk')
class GraphDelete(unittest.TestCase):
    def setUp(self):
        self.changed = []
        self.gp = R.GraphPanel(_root, on_select=lambda n: None,
                               on_deleted=lambda: self.changed.append(1))
        for p, par in (('/a', None), ('/b', '/a'), ('/c', '/b'), ('/d', None)):
            self.gp.add_node(R.SiteNode(H + p, 'page',
                                        H + par if par else None))
        self.gp._rebuild_tree()

    def tearDown(self):
        self.gp.destroy()
        settle()

    def _urls(self):
        return set(self.gp.nodes.keys())

    def test_delete_cascades_subtree(self):
        # /a -> /b -> /c is a chain; deleting /a removes all three, /d stays.
        n = self.gp._delete_urls([H + '/a'])
        self.assertEqual(n, 3)
        self.assertEqual(self._urls(), {H + '/d'})
        self.assertTrue(self.changed)             # on_deleted fired

    def test_undo_restores_last_delete(self):
        self.gp._delete_urls([H + '/a'])
        self.assertTrue(self.gp.can_undo())
        self.assertEqual(self.gp.undo_delete(), 3)
        self.assertEqual(self._urls(),
                         {H + '/a', H + '/b', H + '/c', H + '/d'})

    def test_delete_selected_multiple(self):
        self.gp.tree.selection_set(H + '/c', H + '/d')   # leaf + root
        self.assertEqual(self.gp.delete_selected(), 2)
        self.assertEqual(self._urls(), {H + '/a', H + '/b'})

    def test_delete_all_then_undo(self):
        self.assertEqual(self.gp.delete_all_nodes(), 4)
        self.assertEqual(self._urls(), set())
        self.gp.undo_delete()
        self.assertEqual(len(self._urls()), 4)

    def test_undo_stack_goes_all_the_way_back(self):
        self.gp._delete_urls([H + '/c'])          # 1
        self.gp._delete_urls([H + '/d'])          # 1
        self.gp.undo_delete()                      # restore /d
        self.gp.undo_delete()                      # restore /c
        self.assertFalse(self.gp.can_undo())
        self.assertEqual(len(self._urls()), 4)

    def test_export_source_excludes_deleted(self):
        # _save_json serialises list(graph_panel.nodes.values()); a deleted node
        # is popped from that dict, so it can't be exported.
        self.gp._delete_urls([H + '/d'])
        exported = [n.url for n in self.gp.nodes.values()]
        self.assertNotIn(H + '/d', exported)

    def test_undo_row_warns_until_something_was_deleted(self):
        items = dict(self.gp._options_items())
        self.assertIn('Delete all', items)
        with mock.patch.object(R.messagebox, 'showwarning') as warn:
            items['Undo delete']()
        self.assertEqual(warn.call_count, 1)
        self.gp._delete_urls([H + '/d'])
        with mock.patch.object(R.messagebox, 'showwarning') as warn:
            dict(self.gp._options_items())['Undo delete']()
        warn.assert_not_called()
        self.assertIn(H + '/d', self.gp.nodes)


@unittest.skipIf(_root is None, 'no display for Tk')
class RightClickAndGuards(unittest.TestCase):
    def setUp(self):
        self.gp = R.GraphPanel(_root, on_select=lambda n: None)
        self.ip = R.InfoPanel(_root, None)
        self.ip.graph_panel = self.gp
        self.gp.info_panel = self.ip
        for p in ('/a', '/b'):
            self.gp.add_node(R.SiteNode(H + p, 'page', None))
        self.gp._rebuild_tree()

    def tearDown(self):
        self.ip.destroy()
        self.gp.destroy()
        settle()

    def test_single_only_allows_one(self):
        self.gp.tree.selection_set(H + '/a')
        self.assertTrue(self.ip._single_only('Send to Repeater'))

    def test_single_only_blocks_two(self):
        import tkinter.messagebox as mb
        orig = mb.showinfo
        mb.showinfo = lambda *a, **k: None
        try:
            self.gp.tree.selection_set(H + '/a', H + '/b')
            self.assertFalse(self.ip._single_only('Send to Repeater'))
        finally:
            mb.showinfo = orig

    def test_right_click_keeps_multiselection(self):
        self.gp.tree.selection_set(H + '/a', H + '/b')
        self.gp._options_btn = type('X', (), {'open_menu': lambda *a, **k: None})()
        self.ip._opt_btn = type('X', (), {'open_menu': lambda *a, **k: None})()
        self.gp.tree.identify_row = lambda y: H + '/a'

        class Ev:
            x_root = y_root = y = 0
        before = set(self.gp.tree.selection())
        self.gp._on_right_click(Ev())
        self.assertEqual(set(self.gp.tree.selection()), before)
        self.assertEqual(len(before), 2)


if __name__ == '__main__':
    unittest.main()


@unittest.skipIf(_root is None, 'no display for Tk')
class DeleteAllDomains(unittest.TestCase):
    """Delete all = the old Clear limited to what is SHOWN: every ticked domain
    loses its nodes and leaves the Domains dropdown; unticked ones stay."""
    HOSTS = ['d1.example', 'd2.example', 'd3.example', 'd4.example']

    def setUp(self):
        self.gp = R.GraphPanel(_root, on_select=lambda n: None)
        for h in self.HOSTS:
            for p in ('/', '/x'):
                self.gp.add_node(R.SiteNode(f'http://{h}{p}', 'page'))
        self.gp._rebuild_tree()

    def tearDown(self):
        self.gp.destroy()
        settle()

    def _dropdown(self):
        return list(self.gp._subdomain_hosts)

    def test_deletes_only_shown_domains(self):
        # domains 1 and 3 unticked (hidden), 2 and 4 shown
        self.gp._visible_hosts = {'d2.example', 'd4.example'}
        self.gp._rebuild_tree()
        self.assertEqual(self.gp.delete_all_nodes(), 4)
        self.assertEqual(self._dropdown(), ['d1.example', 'd3.example'])
        self.assertEqual(sorted(self.gp.graphs), ['d1.example', 'd3.example'])
        for h in ('d1.example', 'd3.example'):
            self.assertEqual(len(self.gp.graphs[h]['nodes']), 2)
        self.assertIn(self.gp.active_host, ('d1.example', 'd3.example'))
        # undo brings both domains back, ticked as before, with their nodes
        self.assertEqual(self.gp.undo_delete(), 4)
        self.assertEqual(sorted(self._dropdown()), self.HOSTS)
        self.assertEqual(set(self.gp._render_hosts()) & {'d2.example', 'd4.example'},
                         {'d2.example', 'd4.example'})
        for h in ('d2.example', 'd4.example'):
            self.assertEqual(len(self.gp.graphs[h]['nodes']), 2)

    def test_delete_all_domains_removes_every_domain(self):
        # only d2 shown, but 'Delete all domains' clears the hidden ones too
        self.gp._visible_hosts = {'d2.example'}
        self.gp._rebuild_tree()
        self.assertEqual(self.gp.delete_all_domains(), 8)   # 4 domains x 2 nodes
        self.assertEqual(self.gp.graphs, {})
        self.assertEqual(self._dropdown(), [])
        self.assertIsNone(self.gp.active_host)
        # one undo batch restores all four domains and their nodes
        self.assertEqual(self.gp.undo_delete(), 8)
        self.assertEqual(sorted(self.gp.graphs), self.HOSTS)
        for h in self.HOSTS:
            self.assertEqual(len(self.gp.graphs[h]['nodes']), 2)

    def test_none_ticked_deletes_the_active_domain(self):
        active = self.gp.active_host
        self.assertEqual(self.gp.delete_all_nodes(), 2)
        self.assertNotIn(active, self._dropdown())
        self.assertEqual(len(self._dropdown()), 3)
        self.assertIsNotNone(self.gp.active_host)
        self.assertEqual(len(self.gp.nodes), 2)       # next domain now shown
        self.gp.undo_delete()
        self.assertEqual(self.gp.active_host, active)
        self.assertEqual(len(self.gp.nodes), 2)

    def test_all_shown_empties_panel_and_dropdown(self):
        self.gp._visible_hosts = set(self.HOSTS)
        self.assertEqual(self.gp.delete_all_nodes(), 8)
        self.assertEqual(self._dropdown(), [])
        self.assertEqual(self.gp.graphs, {})
        self.assertIsNone(self.gp.active_host)
        self.assertEqual(str(self.gp.subdomain_btn.cget('state')), 'disabled')
        self.assertEqual(self.gp.tree.get_children(), ())
        # a new node afterwards starts a fresh domain normally
        self.gp.add_node(R.SiteNode('http://new.example/', 'page'))
        self.assertEqual(self._dropdown(), ['new.example'])
        self.assertEqual(self.gp.active_host, 'new.example')
