"""Redirect duplicates + the Options "hide duplicates" toggle.

Contract (backend-developer, app.py; frontend-developer, panels.py/gui.py):
- A repeated redirect (3xx) request is numbered like any other repeat:
  `<first_key>#dup-N`, dup_of = first key, dup_index 1..N, labels
  "POST <label> (1)".."(N)" — including a host-root POST ("POST host (N)").
- The redirect target keeps nesting under the group's FIRST node.
- Hide duplicates: each duplicate group draws exactly ONE row, its LAST
  member (highest dup_index); ungrouped nodes are untouched. Toggling back
  restores every member, adjacent, under the same parent.

Harness: the real GraphPanel via tests/test_dup_nodes.Base (needs a display).
"""
import os
import shutil
import tempfile
import unittest

from test_dup_nodes import (Base, R, flow, _root, _har_entry,
                            HarImportDupTest)
from _tk import tk, settle

C = 'https://chatelaine.cylab.test'
HOST = 'chatelaine.cylab.test'


def set_hide_dups(gp, hidden):
    """Flip the hide-duplicates option the way the Options toggle does, then
    redraw. Single adapter point for the frontend API."""
    gp.show_dups_var.set(not hidden)
    gp._rebuild_tree()


class _C(Base):
    def go(self, url, **kw):
        self.app._proxy_node(flow(url, **kw))

    @property
    def cn(self):
        return self.gp.graphs[HOST]['nodes']

    def lab(self, key):
        return R.GraphPanel._node_label(self.cn[key])


class RedirectDupTest(_C):
    def test_host_root_post_redirect_numbered(self):
        self.go(C + '/', body=b'home')
        for i in range(3):
            self.go(C + '/', method='POST', ref=C + '/', status=302, loc='/',
                    req_body=b'x=%d' % i)
        k = C + '/ [POST]'
        keys = [k, k + '#dup-2', k + '#dup-3']
        for i, key in enumerate(keys, 1):
            n = self.cn[key]
            self.assertEqual(n.node_type, 'redirect')
            self.assertEqual(n.dup_index, i)
            self.assertEqual(n.dup_of, None if i == 1 else k)
            self.assertEqual(self.lab(key), f'POST {HOST} ({i})')
            self.assertEqual(n.req_body, 'x=%d' % (i - 1))
            self.assert_no_leak(n)

    def test_post_redirect_and_target_numbered(self):
        self.go(C + '/login', body=b'form')
        for i in range(3):
            self.go(C + '/login', method='POST', ref=C + '/login', status=302,
                    loc='/home', req_body=b'u=%d' % i)
            self.go(C + '/home', ref=C + '/login')
        k, h = C + '/login [POST]', C + '/home'
        for i in (1, 2, 3):
            suf = '' if i == 1 else f'#dup-{i}'
            self.assertEqual(self.lab(k + suf), f'POST login ({i})')
            self.assertEqual(self.lab(h + suf), f'home ({i})')
            self.assertEqual(self.cn[k + suf].dup_index, i)
            self.assertEqual(self.cn[h + suf].dup_index, i)
            self.assertEqual(self.cn[h + suf].parent_url, C + '/login')

    def test_get_redirect_chain_repeated(self):
        self.go(C + '/', body=b'home')
        for _ in range(3):
            self.go(C + '/old', ref=C + '/', status=301, ctype=None, body=b'',
                    loc='/new')
            self.go(C + '/new', ref=C + '/')
        o = C + '/old'
        self.assertEqual([n.url for n in R.dup_group(self.cn, o)],
                         [o, o + '#dup-2', o + '#dup-3'])
        for i, n in enumerate(R.dup_group(self.cn, o), 1):
            self.assertEqual(n.dup_index, i)
            self.assertEqual(n.node_type, 'redirect')
            self.assertEqual(n.resp_status, 301)
            self.assertEqual(R.GraphPanel._node_label(n), f'old ({i})')
        # The target always nests under the FIRST redirect node.
        for n in R.dup_group(self.cn, C + '/new'):
            self.assertEqual(n.parent_url, o)

    def test_redirect_without_location_numbered(self):
        self.go(C + '/', body=b'home')          # seed the host graph
        for _ in range(2):
            self.go(C + '/x', method='POST', status=302, dest=None)
        k = C + '/x [POST]'
        self.assertEqual(self.cn[k].dup_index, 1)
        self.assertEqual(self.cn[k + '#dup-2'].dup_index, 2)

    def test_tree_rows_numbered(self):
        self.go(C + '/', body=b'home')
        for _ in range(3):
            self.go(C + '/', method='POST', ref=C + '/', status=302, loc='/')
        self.gp._rebuild_tree()
        k = C + '/ [POST]'
        t = self.gp.tree
        for i, key in enumerate((k, k + '#dup-2', k + '#dup-3'), 1):
            self.assertTrue(t.exists(key))
            self.assertEqual(t.item(key, 'text').strip(), f'POST {HOST} ({i})')


class HideDupsTest(_C):
    def setUp(self):
        self.master = tk.Toplevel(_root)
        self.master.geometry('500x600')
        super().setUp()

    def tearDown(self):
        super().tearDown()
        self.master.destroy()
        self.master = None
        settle()

    def build(self):
        self.go(C + '/', body=b'home')
        self.go(C + '/login', ref=C + '/')
        for i in range(3):
            self.go(C + '/login', method='POST', ref=C + '/login', status=302,
                    loc='/home', req_body=b'u=%d' % i)
        self.go(C + '/home', ref=C + '/login')                # single
        self.go(C + '/page', ref=C + '/')
        self.go(C + '/page', ref=C + '/', status=304, ctype=None, body=b'')
        self.go(C + '/other', ref=C + '/')                    # single
        self.k = C + '/login [POST]'
        self.groups = {
            self.k: [self.k, self.k + '#dup-2', self.k + '#dup-3'],
            C + '/page': [C + '/page', C + '/page#dup-2'],
        }
        self.gp._rebuild_tree()
        _root.update()

    def rows(self):
        out = []

        def walk(p):
            for iid in self.gp.tree.get_children(p):
                out.append(iid)
                walk(iid)
        walk('')
        return out

    def test_default_shows_all(self):
        self.build()
        rows = self.rows()
        for members in self.groups.values():
            for m in members:
                self.assertIn(m, rows)

    def test_hidden_one_row_per_group_last_dup(self):
        self.build()
        set_hide_dups(self.gp, True)
        rows = self.rows()
        for head, members in self.groups.items():
            shown = [r for r in rows if r in members]
            self.assertEqual(shown, [members[-1]], head)
            last = self.cn[members[-1]]
            self.assertEqual(last.dup_index, len(members))
            self.assertEqual(self.gp.tree.item(members[-1], 'text').strip(),
                             R.GraphPanel._node_label(last))
        # Ungrouped nodes untouched.
        for u in (C + '/', C + '/login', C + '/home', C + '/other'):
            self.assertIn(u, rows)
        self.assertEqual(len(rows), len(set(rows)))

    def test_hidden_keeps_parent_and_children(self):
        self.build()
        set_hide_dups(self.gp, True)
        t = self.gp.tree
        last = self.k + '#dup-3'
        self.assertEqual(t.parent(last), C + '/login')
        # /home nests under the login page (form-submit redirect rule).
        self.assertTrue(t.exists(C + '/home'))
        self.assertEqual(t.parent(C + '/home'), C + '/login')

    def test_hidden_children_of_head_still_visible(self):
        self.build()
        self.gp.add_node(R.SiteNode(C + '/welcome', 'page', parent_url=self.k))
        set_hide_dups(self.gp, True)
        self.assertTrue(self.gp.tree.exists(C + '/welcome'))
        self.assertFalse(self.gp.tree.exists(self.k))

    def test_toggle_back_restores_all(self):
        self.build()
        before = self.rows()
        set_hide_dups(self.gp, True)
        set_hide_dups(self.gp, False)
        after = self.rows()
        self.assertEqual(after, before)
        t = self.gp.tree
        kids = list(t.get_children(C + '/login'))
        i = kids.index(self.k)
        self.assertEqual(kids[i:i + 3], self.groups[self.k])

    def test_new_dup_while_hidden_shows_newest(self):
        self.build()
        set_hide_dups(self.gp, True)
        self.go(C + '/login', method='POST', ref=C + '/login', status=302,
                loc='/home')
        self.gp._rebuild_tree()
        members = self.groups[self.k] + [self.k + '#dup-4']
        shown = [r for r in self.rows() if r in members]
        self.assertEqual(shown, [self.k + '#dup-4'])

    def test_hidden_nodes_kept_in_model(self):
        self.build()
        set_hide_dups(self.gp, True)
        for members in self.groups.values():
            for m in members:
                self.assertIn(m, self.cn)


LONG = 'https://chatelaine.cylab.very-long-subdomain-name.example-university.edu'
LHOST = R.urlparse(LONG).hostname


class _Mapped(_C):
    def setUp(self):
        self.master = tk.Toplevel(_root)
        self.master.geometry('300x400')
        super().setUp()

    def tearDown(self):
        super().tearDown()
        self.master.destroy()
        self.master = None
        settle()

    def metrics(self):
        from tkinter import font as tkfont
        st = R.ttk.Style(self.gp.tree)
        f = tkfont.Font(font=st.lookup('Treeview', 'font') or R.C['font'])
        return f, int(st.lookup('Treeview', 'indent') or 20)

    def depth(self, iid):
        d, p = 0, self.gp.tree.parent(iid)
        while p:
            d, p = d + 1, self.gp.tree.parent(p)
        return d

    def col_w(self):
        self.gp._fit_column()
        return int(self.gp.tree.column('#0', 'width'))


class LongLabelSuffixTest(_Mapped):
    """The user's case: (N) on a long-host root POST fell off the column."""
    def build(self):
        self.go(LONG + '/', body=b'home')
        for i in range(3):
            self.go(LONG + '/', method='POST', ref=LONG + '/', status=302,
                    loc='/', req_body=b'x=%d' % i)
        self.gp._rebuild_tree()
        _root.update()
        self.k = LONG + '/ [POST]'
        self.keys = [self.k, self.k + '#dup-2', self.k + '#dup-3']
        return self.gp.graphs[LHOST]['nodes']

    def test_every_row_ends_with_index(self):
        nodes = self.build()
        t = self.gp.tree
        for i, key in enumerate(self.keys, 1):
            self.assertEqual(nodes[key].dup_index, i)
            txt = t.item(key, 'text').strip()
            self.assertTrue(txt.startswith('POST '), txt)
            self.assertTrue(txt.endswith(f' ({i})'), txt)
            self.assertNotIn('#dup', txt)

    def test_column_wide_enough_for_suffix(self):
        self.build()
        f, ind = self.metrics()
        w = self.col_w()
        for key in self.keys:
            need = f.measure(self.gp.tree.item(key, 'text')) \
                + self.depth(key) * ind
            self.assertGreaterEqual(w, need, key)
        self.assertFalse(self.gp.tree.column('#0', 'stretch') in
                         (True, 1, '1', 'true'))

    def test_xview_scrolls_to_end(self):
        self.build()
        self.col_w()
        _root.update()
        t = self.gp.tree
        lo, hi = t.xview()
        self.assertLess(hi - lo, 1.0, 'no horizontal overflow for long label')
        t.xview_moveto(1.0)
        _root.update()
        self.assertAlmostEqual(t.xview()[1], 1.0, places=3)

    def test_query_differing_posts_cluster(self):
        """User decision: POSTs differing only in query are ONE dup group."""
        self.go(LONG + '/', body=b'home')
        for q in ('t=1', 't=2'):
            self.go(LONG + '/?' + q, method='POST', ref=LONG + '/',
                    status=302, loc='/')
        nodes = self.gp.graphs[LHOST]['nodes']
        posts = [n for n in nodes.values()
                 if (n.req_method or '').upper() == 'POST']
        self.assertEqual(len(posts), 2)
        group = R.dup_group(nodes, posts[0].url)
        self.assertEqual(len(group), 2)
        self.assertEqual([n.dup_index for n in group], [1, 2])
        self.assertEqual([n.wire_url for n in group],
                         [LONG + '/?t=1', LONG + '/?t=2'])
        for i, n in enumerate(group, 1):
            self.assertTrue(R.GraphPanel._node_label(n).endswith(f' ({i})'))
            self.assert_no_leak(n)


class HostCapLabelTest(unittest.TestCase):
    """Site-root labels cap the host at 32 chars (host[:31] + '…'); the
    'METHOD ' prefix and ' (N)' suffix sit outside the cap."""
    def node(self, url, method='POST', dup=None):
        n = R.SiteNode(f'{url} [{method}]' if method != 'GET' else url)
        n.req_method, n.req_url, n.dup_index = method, url, dup
        return n

    def test_long_host_capped_with_suffix(self):
        u = 'https://chatelaine.cylab.some-very-long-subdomain.example.test/'
        lab = R.GraphPanel._node_label(self.node(u, dup=2))
        self.assertEqual(lab, 'POST chatelaine.cylab.some-very-long\u2026 (2)')
        host = lab[len('POST '):-len(' (2)')]
        self.assertLessEqual(len(host), 32)
        self.assertTrue(lab.endswith(' (2)'))

    def test_long_host_get_and_no_dup(self):
        u = LONG + '/'
        cap = LHOST[:31] + '\u2026'
        self.assertEqual(R.GraphPanel._node_label(self.node(u, 'GET', 3)),
                         cap + ' (3)')
        self.assertEqual(R.GraphPanel._node_label(self.node(u)), 'POST ' + cap)

    def test_short_host_unchanged(self):
        for h in ('a' * 32, HOST):        # exactly 32 → not capped
            u = f'https://{h}/'
            self.assertEqual(R.GraphPanel._node_label(self.node(u, dup=1)),
                             f'POST {h} (1)')

    def test_short_path_unchanged(self):
        self.assertEqual(
            R.GraphPanel._node_label(self.node(C + '/login', dup=2)),
            'POST login (2)')


class FitColumnTest(_Mapped):
    def build(self):
        self.go(C + '/', body=b'home')
        self.go(C + '/a', ref=C + '/')
        self.deep = C + '/a/' + 'x' * 120
        self.go(self.deep, ref=C + '/a')
        self.gp._rebuild_tree()
        _root.update()

    def test_width_covers_longest_visible(self):
        self.build()
        f, ind = self.metrics()
        need = f.measure(self.gp.tree.item(self.deep, 'text')) \
            + self.depth(self.deep) * ind
        self.assertGreaterEqual(self.col_w(), need)

    def test_shrinks_after_collapse_and_floors_at_viewport(self):
        self.build()
        wide = self.col_w()
        self.gp.tree.item(C + '/a', open=False)
        narrow = self.col_w()
        self.assertLess(narrow, wide)
        self.assertGreaterEqual(narrow, self.gp.tree.winfo_width() - 4)
        self.gp.tree.item(C + '/a', open=True)
        self.assertEqual(self.col_w(), wide)


class HideDupsStateTest(HideDupsTest):
    """Selection alias, Options toggle, per-graph config and clear()."""
    test_default_shows_all = None
    test_hidden_one_row_per_group_last_dup = None
    test_hidden_keeps_parent_and_children = None
    test_hidden_children_of_head_still_visible = None
    test_toggle_back_restores_all = None
    test_new_dup_while_hidden_shows_newest = None
    test_hidden_nodes_kept_in_model = None

    def test_selected_hidden_member_moves_to_row(self):
        self.build()
        self.gp.tree.selection_set(self.k + '#dup-2')
        self.gp._on_tree_select()
        set_hide_dups(self.gp, True)
        self.assertEqual(self.gp.tree.selection(), (self.k + '#dup-3',))

    def test_select_and_center_hidden_goes_to_row(self):
        self.build()
        set_hide_dups(self.gp, True)
        self.selected.clear()
        self.gp._select_and_center(self.k)
        self.assertEqual(self.gp.tree.selection(), (self.k + '#dup-3',))
        self.assertEqual(self.selected[-1].url, self.k + '#dup-3')

    def test_row_alias_maps_hidden_members(self):
        self.build()
        set_hide_dups(self.gp, True)
        self.assertEqual(self.gp._row_alias.get(self.k), self.k + '#dup-3')
        self.assertEqual(self.gp._row_alias.get(self.k + '#dup-2'),
                         self.k + '#dup-3')
        self.assertEqual(self.gp._row_alias.get(C + '/page'),
                         C + '/page#dup-2')
        set_hide_dups(self.gp, False)
        # Shown: every variant has its own row, so nothing is aliased away
        # (children hang off the last variant via the rebuild's internal map).
        self.assertEqual(self.gp._row_alias, {})

    def test_options_toggle(self):
        self.build()
        self.gp._options_btn.open_menu = lambda *a, **k: None
        self.gp._toggle_dups()
        self.gp._rebuild_tree()
        self.assertFalse(self.gp.show_dups_var.get())
        self.assertFalse(self.gp.tree.exists(self.k))
        self.gp._toggle_dups()
        self.gp._rebuild_tree()
        self.assertTrue(self.gp.tree.exists(self.k))

    def test_config_roundtrip_and_clear_resets(self):
        self.build()
        set_hide_dups(self.gp, True)
        self.assertFalse(self.gp._read_config()['show_dups'])
        self.gp._apply_config(self.gp._default_config())
        self.assertTrue(self.gp.show_dups_var.get())
        self.gp._apply_config({'show_dups': False})
        self.assertFalse(self.gp.show_dups_var.get())
        self.gp.clear()
        self.assertTrue(self.gp.show_dups_var.get())


class QueryVariantClusterTest(_Mapped):
    """POST <path>?<q1>, ?<q2>… → one duplicate cluster: labelled (1)..(N),
    shared children, clicking any member toggles all, each member keeps its
    own req_url/body/response in the inspector, hide-dups shows the last."""
    def build(self):
        self.go(C + '/', body=b'home')
        self.go(C + '/form', ref=C + '/')
        for i, q in enumerate(('t=1', 't=2', 't=3'), 1):
            self.go(C + '/submit?' + q, method='POST', ref=C + '/form',
                    dest=None, req_body=b'v=%d' % i,
                    body=b'<html>r%d</html>' % i, status=200 + i)
        posts = [n for n in self.cn.values()
                 if (n.req_method or '').upper() == 'POST']
        self.group = R.dup_group(self.cn, posts[0].url)
        self.keys = [n.url for n in self.group]
        self.head = self.keys[0]
        self.gp._rebuild_tree()
        _root.update()

    def test_clustered_and_numbered(self):
        self.build()
        self.assertEqual(len(self.group), 3)
        self.assertEqual(sum(1 for n in self.cn.values()
                             if (n.req_method or '').upper() == 'POST'), 3)
        self.assertIsNone(self.group[0].dup_of)
        for i, n in enumerate(self.group, 1):
            self.assertEqual(n.dup_index, i)
            if i > 1:
                self.assertEqual(n.dup_of, self.head)
            self.assertEqual(n.parent_url, self.group[0].parent_url)
            txt = self.gp.tree.item(n.url, 'text').strip()
            self.assertTrue(txt.endswith(f' ({i})'), txt)
            self.assertNotIn('#dup', txt)
        kids = list(self.gp.tree.get_children(self.gp.tree.parent(self.head)))
        j = kids.index(self.head)
        self.assertEqual(kids[j:j + 3], self.keys)

    def test_inspector_data_per_member(self):
        self.build()
        for i, key in enumerate(self.keys, 1):
            self.selected.clear()
            self.gp.tree.selection_set(key)
            self.gp._on_tree_select()
            self.assertEqual(len(self.selected), 1)
            n = self.selected[0]
            self.assertEqual(n.url, key)
            self.assertEqual(n.req_url, C + f'/submit?t={i}')
            self.assertEqual(n.wire_url, C + f'/submit?t={i}')
            self.assertEqual(n.req_body, f'v={i}')
            self.assertEqual(n.resp_body, f'<html>r{i}</html>')
            self.assertEqual(n.resp_status, 200 + i)
            req = R.InfoPanel._fmt_request(n)
            self.assertIn(f'/submit?t={i}', req)
            self.assertNotIn('#dup', req)

    def test_shared_children_and_toggle_from_any(self):
        self.build()
        for i, k in enumerate(self.keys):   # a child recorded under each
            self.gp.add_node(R.SiteNode(C + f'/child{i}', 'page',
                                        parent_url=k))
        self.gp._rebuild_tree()
        t = self.gp.tree
        holder = self.keys[-1]                  # children hang off the last variant
        kids = set(t.get_children(holder))
        self.assertEqual(len(kids), 3, kids)   # all drawn under the last variant
        for k in self.keys[:-1]:
            self.assertEqual(t.get_children(k), ())
        t.item(holder, open=True)
        for k in reversed(self.keys):
            before = t.item(holder, 'open')
            self.gp._toggle_group(k)
            self.assertNotEqual(t.item(holder, 'open'), before, k)

    def test_redirect_target_from_variant_nests_under_head(self):
        self.go(C + '/', body=b'home')
        self.go(C + '/form', ref=C + '/')
        self.go(C + '/submit?t=1', method='POST', ref=C + '/form', dest=None)
        self.go(C + '/submit?t=2', method='POST', ref=C + '/form', dest=None,
                status=302, loc='/done')
        self.go(C + '/done', ref=C + '/form')
        # Form-submit rule: a POST's redirect target nests under the form page.
        self.assertEqual(self.cn[C + '/done'].parent_url, C + '/form')

    def test_hide_dups_shows_last_variant(self):
        self.build()
        set_hide_dups(self.gp, True)
        t = self.gp.tree
        shown = [k for k in self.keys if t.exists(k)]
        self.assertEqual(shown, [self.keys[-1]])
        self.assertTrue(t.item(self.keys[-1], 'text').strip().endswith(' (3)'))
        self.selected.clear()
        t.selection_set(self.keys[-1])
        self.gp._on_tree_select()
        self.assertEqual(self.selected[0].req_url, C + '/submit?t=3')
        set_hide_dups(self.gp, False)
        self.assertEqual([k for k in self.keys if t.exists(k)], self.keys)

    def test_different_path_not_clustered(self):
        self.go(C + '/', body=b'home')
        self.go(C + '/a?t=1', method='POST', dest=None, ref=C + '/')
        self.go(C + '/b?t=1', method='POST', dest=None, ref=C + '/')
        self.assertFalse(any('#dup' in k for k in self.cn))
        for n in self.cn.values():
            self.assertIsNone(n.dup_index)


class QueryVariantExtraTest(_C):
    """Gaps not covered by backend's test_dup_query.py."""
    import_entries = HarImportDupTest.import_entries

    def test_bare_after_query_joins_cluster(self):
        self.go(C + '/', body=b'home')
        self.go(C + '/x?t=1', ref=C + '/')
        self.go(C + '/x', ref=C + '/')
        self.go(C + '/x?t=2', ref=C + '/')
        g = R.dup_group(self.cn, C + '/x?t=1')
        self.assertEqual([n.wire_url for n in g],
                         [C + '/x?t=1', C + '/x', C + '/x?t=2'])
        self.assertEqual([n.dup_index for n in g], [1, 2, 3])
        self.assertIsNone(g[0].dup_of)

    def test_referer_with_unseen_query_nests_under_head(self):
        self.go(C + '/', body=b'home')
        self.go(C + '/list?p=1', ref=C + '/')
        self.go(C + '/list?p=2', ref=C + '/')
        self.go(C + '/item', ref=C + '/list?p=9')
        self.assertEqual(self.cn[C + '/item'].parent_url, C + '/list?p=1')

    def test_har_query_variants_cluster(self):
        self.import_entries(
            _har_entry('GET', 'https://shop.test/', 200, 'home'),
            _har_entry('POST', 'https://shop.test/s?t=1', 200, 'r1',
                       req_body='v=1'),
            _har_entry('POST', 'https://shop.test/s?t=2', 201, 'r2',
                       req_body='v=2'))
        nodes = self.gp.graphs['shop.test']['nodes']
        key = self.app._proxy_graph_key('https://shop.test/s?t=1', 'POST')
        g = R.dup_group(nodes, key)
        self.assertEqual([n.dup_index for n in g], [1, 2])
        self.assertEqual([n.wire_url for n in g],
                         ['https://shop.test/s?t=1', 'https://shop.test/s?t=2'])
        self.assertEqual([n.req_body for n in g], ['v=1', 'v=2'])
        self.assertEqual([n.resp_status for n in g], [200, 201])

    def test_session_store_roundtrip_keeps_cluster(self):
        self.go(C + '/', body=b'home')
        for q in ('t=1', 't=2'):
            self.go(C + '/s?' + q, method='POST', ref=C + '/', dest=None)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = R.SessionStore(os.path.join(tmp, 's.db'))
        for n in self.cn.values():
            store.put_node(n)
        got = {n.url: n for n in R.SessionStore(store.path).load_nodes()}
        head = self.app._proxy_graph_key(C + '/s?t=1', 'POST')
        g = R.dup_group(got, head)
        self.assertEqual([n.dup_index for n in g], [1, 2])
        self.assertEqual(g[1].wire_url, C + '/s?t=2')

    def test_label_has_index_not_query(self):
        """Pending frontend: cluster labels drop the query, keep (N)."""
        self.go(C + '/', body=b'home')
        for q in ('t=1', 't=2'):
            self.go(C + '/s?' + q, method='POST', ref=C + '/', dest=None)
        head = self.app._proxy_graph_key(C + '/s?t=1', 'POST')
        for i, n in enumerate(R.dup_group(self.cn, head), 1):
            lab = R.GraphPanel._node_label(n)
            self.assertTrue(lab.endswith(f' ({i})'), lab)
            self.assertNotIn('?', lab)
            self.assertNotIn('t=', lab)


class ClusterLabelTest(unittest.TestCase):
    """Group members drop the query in their label; ungrouped nodes keep it."""
    S = 'https://shop.test'

    def lab(self, key, req_url, method, dup):
        n = R.SiteNode(key)
        n.req_method, n.req_url, n.dup_index = method, req_url, dup
        return R.GraphPanel._node_label(n)

    def test_cases(self):
        S = self.S
        cases = [
            (S + '/?t=1 [POST]', S + '/?t=1', 'POST', 1, 'POST shop.test (1)'),
            (S + '/?t=1 [POST]#dup-2', S + '/?t=2', 'POST', 2,
             'POST shop.test (2)'),
            (S + '/search?q=a', S + '/search?q=a', 'GET', 1, 'search (1)'),
            (S + '/search?q=a#dup-3', S + '/search', 'GET', 3, 'search (3)'),
            (S + '/search?q=a', S + '/search?q=a', 'GET', None, 'search?q=a'),
            (S + '/search?q=a#dup-2', '', 'GET', 2, 'search (2)'),
        ]
        for key, req_url, method, dup, want in cases:
            with self.subTest(key=key, dup=dup):
                self.assertEqual(self.lab(key, req_url, method, dup), want)


class ClusterLabelEndToEndTest(HideDupsTest):
    """POST /?t=1, /?t=2 via _proxy_node → one group, query-free rows."""
    test_default_shows_all = None
    test_hidden_one_row_per_group_last_dup = None
    test_hidden_keeps_parent_and_children = None
    test_hidden_children_of_head_still_visible = None
    test_toggle_back_restores_all = None
    test_new_dup_while_hidden_shows_newest = None
    test_hidden_nodes_kept_in_model = None

    def test_rows_and_hidden(self):
        self.go(C + '/', body=b'home')
        for q in ('t=1', 't=2'):
            self.go(C + '/?' + q, method='POST', ref=C + '/', dest=None)
        head = self.app._proxy_graph_key(C + '/?t=1', 'POST')
        keys = [n.url for n in R.dup_group(self.cn, head)]
        self.assertEqual(len(keys), 2)
        self.gp._rebuild_tree()
        t = self.gp.tree
        self.assertEqual([t.item(k, 'text').strip() for k in keys],
                         [f'POST {HOST} (1)', f'POST {HOST} (2)'])
        set_hide_dups(self.gp, True)
        self.assertEqual([k for k in keys if t.exists(k)], [keys[1]])
        self.assertEqual(t.item(keys[1], 'text').strip(), f'POST {HOST} (2)')


if __name__ == '__main__':
    unittest.main()
