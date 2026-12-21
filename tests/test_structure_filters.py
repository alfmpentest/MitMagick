"""Site Structure / Node Inspector Options ▾ (and the right-click, which opens
the inspector's): a Filter section with 'By type' and 'By status code'
sub-menus, and Show duplicates under View.
"""
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

H = 'http://t.example'
_root = _tk_root()


def section(items, head):
    """The (text, cmd) rows under divider `head`, up to the next divider."""
    out, on = [], False
    for t, c in items:
        if t.startswith('—'):
            on = t == R.divider(head)
        elif on:
            out.append((t, c))
    return out


def sub(items, label):
    """Row texts under sub-divider `label` inside the Filter section."""
    out, on = [], False
    for t, _c in section(items, 'Filter'):
        if t.startswith('–'):
            on = t == R.subdivider(label)
        elif on:
            out.append(t)
    return out


@unittest.skipIf(_root is None, 'no display for Tk')
class StructureFilters(unittest.TestCase):
    def setUp(self):
        self.top = tk.Toplevel(_root)
        self.ip = R.InfoPanel(self.top, None)
        self.gp = R.GraphPanel(self.top, on_select=self.ip.show)
        self.ip.graph_panel = self.gp
        self.gp.info_panel = self.ip
        self.gp.pack()
        for path, st in (('/', 200), ('/r', 302), ('/e', 500), ('/f', 403),
                         ('/n', None)):
            n = R.SiteNode(H + path, 'page', None if path == '/' else H + '/')
            n.resp_status = st
            self.gp.add_node(n)
        self.gp._rebuild_tree()
        self.reopened = []
        self.gp._options_btn.reopen_menu = lambda: self.reopened.append('gp')
        self.ip._opt_btn.reopen_menu = lambda: self.reopened.append('ip')

    def tearDown(self):
        self.top.destroy()
        settle()

    def rows(self):
        return set(self.gp._iter_iids())

    def test_both_menus_have_filter_subsections_and_dups_in_view(self):
        for items in (self.gp._options_items(), self.ip._opt_items()):
            self.assertEqual(
                [t for t, _c in section(items, 'Filter') if t.startswith('–')],
                [R.subdivider('By type'), R.subdivider('By status code')])
            self.assertEqual([t[2:] for t in sub(items, 'By type')],
                             ['page', 'file', 'redirect', 'script',
                              'endpoint', 'shell'])
            self.assertEqual([t[2:] for t in sub(items, 'By status code')],
                             [l for _k, l in self.gp._STATUS_FILTERS])
            self.assertIn('☑ Show duplicates',
                          [t for t, _c in section(items, 'View')])

    def test_status_toggle_hides_that_class_and_reopens_its_own_menu(self):
        def click(items, label):
            next(c for t, c in items if t.endswith(label))()
        click(self.gp._options_items(), '5xx Server error')
        self.assertNotIn(H + '/e', self.rows())
        self.assertEqual(self.reopened, ['gp'])
        click(self.ip._opt_items(), '5xx Server error')
        self.assertIn(H + '/e', self.rows())
        self.assertEqual(self.reopened, ['gp', 'ip'])
        click(self.ip._opt_items(), 'No response')
        self.assertNotIn(H + '/n', self.rows())
        click(self.ip._opt_items(), '4xx Client error (other)')
        self.assertNotIn(H + '/f', self.rows())
        self.assertIn(H + '/r', self.rows())

    def test_status_filter_is_per_graph(self):
        self.gp.status_vars['3xx'].set(False)
        self.assertFalse(self.gp._read_config()['status']['3xx'])
        self.gp._apply_config(self.gp._default_config())
        self.assertTrue(self.gp.status_vars['3xx'].get())

    def test_status_keys(self):
        k = R.GraphPanel._status_key
        self.assertEqual([k(s) for s in (101, 204, 301, 404, 418, 503, None,
                                         0, 'x')],
                         ['1xx', '2xx', '3xx', '404', '4xx', '5xx', 'none',
                          'none', 'none'])


if __name__ == '__main__':
    unittest.main()
