"""Site Structure tree keeps arrival (navigation) order — roots and siblings —
instead of sorting URLs alphabetically, and nests every node under its parent.

Regression for two GraphPanel._rebuild_tree bugs that broke the user's report
(first URL → login → pages, in the order browsed) while every parent_url was
right: siblings sorted by URL, and a parent-cycle guard that never dropped
finished nodes (so a node whose parent was already inserted became a root).
Covers add_node directly and both real feeds: the proxy
(app._proxy_graph_add, Referer-driven) and the scanner (nodes in crawl order).
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

import test_proxy_graph_qa as Q

_root = _tk_root()

H = 'http://t.example'


@unittest.skipIf(_root is None, 'no display for Tk')
class TreeOrderTest(unittest.TestCase):
    def setUp(self):
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = None
        settle()

    def _add(self, path, parent=None):
        self.gp.add_node(R.SiteNode(H + path, 'page',
                                    H + parent if parent else None))

    def test_navigation_order_is_kept(self):
        # Deliberately anti-alphabetical arrival order.
        self._add('/zstart')
        self._add('/login', '/zstart')
        self._add('/zdash', '/login')
        self._add('/profile', '/zdash')
        self._add('/billing', '/zdash')
        self._add('/admin', '/login')
        self._add('/orphan')                 # second root, arrived later
        self.gp._rebuild_tree()
        t = self.gp.tree
        self.assertEqual(t.get_children(''), (H + '/zstart', H + '/orphan'))
        self.assertEqual(t.get_children(H + '/zstart'), (H + '/login',))
        self.assertEqual(t.get_children(H + '/login'),
                         (H + '/zdash', H + '/admin'))
        self.assertEqual(t.get_children(H + '/zdash'),
                         (H + '/profile', H + '/billing'))

    def test_qa_login_scenario(self):
        # / -> /login -> /dashboard -> /zeta/orders, /about
        #   -> /zeta/orders/1 (from orders), /contact (from about)
        self._add('/')
        self._add('/login', '/')
        self._add('/dashboard', '/login')
        self._add('/zeta/orders', '/dashboard')
        self._add('/about', '/dashboard')
        self._add('/zeta/orders/1', '/zeta/orders')
        self._add('/contact', '/about')
        self.gp._rebuild_tree()
        t = self.gp.tree
        self.assertEqual(t.get_children(''), (H + '/',))
        self.assertEqual(t.get_children(H + '/'), (H + '/login',))
        self.assertEqual(t.get_children(H + '/login'), (H + '/dashboard',))
        self.assertEqual(t.get_children(H + '/dashboard'),
                         (H + '/zeta/orders', H + '/about'))
        self.assertEqual(t.get_children(H + '/zeta/orders'),
                         (H + '/zeta/orders/1',))
        self.assertEqual(t.get_children(H + '/about'), (H + '/contact',))

    def test_child_before_parent_still_nests(self):
        self._add('/child', '/parent')
        self._add('/parent')
        self.gp._rebuild_tree()
        t = self.gp.tree
        self.assertEqual(t.get_children(''), (H + '/parent',))
        self.assertEqual(t.get_children(H + '/parent'), (H + '/child',))

    def test_parent_cycle_is_broken(self):
        self._add('/a', '/b')
        self._add('/b', '/a')
        self.gp._rebuild_tree()
        t = self.gp.tree
        self.assertEqual(t.get_children(''), (H + '/b',))
        self.assertEqual(t.get_children(H + '/b'), (H + '/a',))


def _tree(gp, base, iid=''):
    """The rendered tree as nested [(path, children), ...] in display order."""
    return [(c[len(base):] or '/', _tree(gp, base, c))
            for c in gp.tree.get_children(iid)]


S = 'https://shop.test'


@unittest.skipIf(_root is None, 'no display for Tk')
class ProxyFeedOrderTest(Q.Base):
    """Browsing through the proxy: login and the pages after it nest in the
    order visited."""

    def browse(self):
        self.send(S + '/', dest='document')
        self.send(S + '/login', ref=S + '/', dest='document')
        post = Q.flow(S + '/login', ref=S + '/login', dest='document',
                      status=302, loc='/dashboard')
        post.method = 'POST'
        self.app._proxy_node(post)
        self.send(S + '/dashboard', ref=S + '/login', dest='document')
        self.send(S + '/zeta/orders', ref=S + '/dashboard', dest='document')
        self.send(S + '/about', ref=S + '/dashboard', dest='document')
        self.send(S + '/zeta/orders/1', ref=S + '/zeta/orders', dest='document')
        self.send(S + '/contact', ref=S + '/about', dest='document')
        self.gp._rebuild_tree()

    EXPECTED = [
        ('/', [
            ('/login', [
                # the form POST is its own leaf; its redirect target nests
                # under the form page, not under the POST
                ('/login [POST]', []),
                ('/dashboard', [
                    ('/zeta/orders', [('/zeta/orders/1', [])]),
                    ('/about', [('/contact', [])]),
                ]),
            ]),
        ]),
    ]

    def test_tree_follows_navigation(self):
        self.browse()
        self.assertEqual(_tree(self.gp, S), self.EXPECTED)

    def test_post_leaf_label_and_url(self):
        """The POST node is keyed `url [POST]` (iid) but shown as 'POST <path>';
        its req_url stays the real URL. GET rows keep the plain label."""
        self.browse()
        key = S + '/login [POST]'
        self.assertEqual(self.gp.tree.item(key, 'text'), ' POST login')
        self.assertEqual(self.gp.tree.item(S + '/login', 'text'), ' login')
        node = self.gp.nodes[key]
        self.assertEqual((node.req_method, node.req_url), ('POST', S + '/login'))

    def test_revisit_adds_numbered_sibling_in_place(self):
        """A revisit (dup feature) adds '#dup-2' right after the first node,
        under the same parent; the original keeps its place and its captured
        response. A cluster's shared children hang off its LAST variant, so they
        render at the bottom of the group (below every variant row)."""
        self.browse()
        home = self.gp.nodes[S + '/'].resp_body
        about = self.gp.nodes[S + '/about'].resp_body
        self.send(S + '/about', ref=S + '/contact', dest='document')
        self.send(S + '/', ref=S + '/about', dest='document')
        self.gp._rebuild_tree()
        self.assertEqual(_tree(self.gp, S), [
            ('/', []),
            ('/#dup-2', [
                ('/login', [
                    ('/login [POST]', []),
                    ('/dashboard', [
                        ('/zeta/orders', [('/zeta/orders/1', [])]),
                        ('/about', []),
                        ('/about#dup-2', [('/contact', [])]),
                    ]),
                ]),
            ]),
        ])
        self.assertEqual(self.gp.nodes[S + '/'].resp_body, home)
        self.assertEqual(self.gp.nodes[S + '/about'].resp_body, about)
        self.assertEqual(self.gp.tree.item(S + '/about#dup-2', 'text'),
                         ' about (2)')

    def test_rebuild_is_stable(self):
        self.browse()
        first = _tree(self.gp, S)
        self.gp._rebuild_tree()
        self.assertEqual(_tree(self.gp, S), first)


@unittest.skipIf(_root is None, 'no display for Tk')
class ScanFeedOrderTest(unittest.TestCase):
    """Scanner feed: entrance (redirect) → landing → pages in crawl order."""

    def setUp(self):
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = None
        settle()

    def test_crawl_order_and_nesting(self):
        for url, typ, parent in [
                (S + '/', 'redirect', None),
                (S + '/home', 'page', S + '/'),
                (S + '/zeta', 'page', S + '/home'),
                (S + '/beta', 'page', S + '/home'),
                (S + '/zeta/x', 'page', S + '/zeta'),
                (S + '/alpha', 'page', S + '/beta')]:
            self.gp.add_node(R.SiteNode(url, typ, parent_url=parent))
        self.gp._rebuild_tree()
        self.assertEqual(_tree(self.gp, S), [
            ('/', [
                ('/home', [
                    ('/zeta', [('/zeta/x', [])]),
                    ('/beta', [('/alpha', [])]),
                ]),
            ]),
        ])


if __name__ == '__main__':
    unittest.main()
