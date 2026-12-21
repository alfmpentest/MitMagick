"""Domain dropdown as radio buttons: one host tree at a time. The render code
still draws a forest (each tree rooted at its own first node, duplicates kept
per host) when several hosts are pinned, as undo of a multi-domain delete does.
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()
A = 'https://a.test'
B = 'https://b.test'


@unittest.skipIf(_root is None, 'no display for Tk')
class MultiDomainTest(unittest.TestCase):
    def setUp(self):
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = None
        settle()

    def add(self, url, parent=None, ntype='page'):
        self.gp.add_node(R.SiteNode(url, ntype, parent_url=parent))

    def build_two(self):
        self.add(A + '/')                       # a.test is created first = active
        self.add(A + '/x', parent=A + '/')
        self.add(A + '/x/deep', parent=A + '/x')
        self.add(B + '/')                       # second host
        self.add(B + '/y', parent=B + '/')
        self.gp._rebuild_tree()

    def roots(self):
        return list(self.gp.tree.get_children(''))

    def kids(self, iid):
        return list(self.gp.tree.get_children(iid))

    def test_radio_rows_no_show_all(self):
        self.build_two()
        items = self.gp._subdomain_items()
        self.assertEqual([t for t, _c in items], ['● a.test', '○ b.test'])

    def test_picking_a_domain_shows_only_it(self):
        self.build_two()
        self.gp.subdomain_btn.open_menu = lambda *a, **k: None
        self.gp._subdomain_items()[1][1]()             # pick b.test
        self.assertEqual(self.roots(), [B + '/'])
        self.assertEqual(self.gp.active_host, 'b.test')
        self.assertEqual([t for t, _c in self.gp._subdomain_items()],
                         ['○ a.test', '● b.test'])
        self.gp._pick_subdomain('b.test')              # re-pick: still just b
        self.assertEqual(self.roots(), [B + '/'])
        self.gp._pick_subdomain('a.test')
        self.assertEqual(self.roots(), [A + '/'])

    def test_new_domain_is_not_shown_until_picked(self):
        self.build_two()
        self.add('https://c.test/')
        self.gp._rebuild_tree()
        self.assertEqual(self.roots(), [A + '/'])

    def test_default_shows_only_active_host(self):
        self.build_two()
        self.assertEqual(self.gp.active_host, 'a.test')
        self.assertEqual(self.roots(), [A + '/'])      # single-tree default

    def test_pinned_set_shows_both_forests(self):
        # (undo of a multi-domain delete pins several hosts at once)
        self.build_two()
        self.gp._visible_hosts = {'a.test', 'b.test'}
        self.gp._rebuild_tree()
        self.assertEqual(set(self.roots()), {A + '/', B + '/'})
        self.assertEqual(self.kids(A + '/'), [A + '/x'])
        self.assertEqual(self.kids(A + '/x'), [A + '/x/deep'])
        self.assertEqual(self.kids(B + '/'), [B + '/y'])

    def test_selecting_node_in_non_active_host(self):
        self.build_two()
        self.gp._visible_hosts = {'a.test', 'b.test'}
        self.gp._rebuild_tree()
        got = {}
        self.gp.on_select = lambda n: got.update(url=n.url)
        self.gp.tree.selection_set(B + '/y')
        self.gp._on_tree_select()
        self.assertEqual(got.get('url'), B + '/y')     # resolved via render union

    def test_dups_preserved_per_host_in_forest(self):
        self.add(A + '/')
        self.add(A + '/p', parent=A + '/')
        # a duplicate of /p on a.test (add_dup numbers it; caller inserts it)
        nodes = self.gp.graphs['a.test']['nodes']
        dup = R.add_dup(nodes, A + '/p', R.SiteNode(A + '/p', 'page'))
        nodes[dup.url] = dup
        self.add(B + '/')
        self.gp._visible_hosts = {'a.test', 'b.test'}
        self.gp._rebuild_tree()
        self.assertIn(A + '/p#dup-2', self.gp.graphs['a.test']['nodes'])
        self.assertEqual(set(self.roots()), {A + '/', B + '/'})


if __name__ == '__main__':
    unittest.main()
