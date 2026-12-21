"""Site Structure ▸ Structure toggle: proxy browsing can nest pages by the REAL
site structure (under the first loaded page whose HTML links to them) instead of
the navigation path (Referer). Duplicate groups are preserved either way.
"""
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _proxy_stub import bind_proxy_graph
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

H = 'https://site.test'


def flow(url, ref=None, body='', status=200, ctype='text/html'):
    p = R.urlparse(url)
    hdrs = {}
    if ref:
        hdrs['Referer'] = ref
    hdrs['Sec-Fetch-Dest'] = 'document'
    f = R.ProxyFlow('GET', p.scheme, p.hostname,
                    p.port or (443 if p.scheme == 'https' else 80),
                    (p.path or '/') + ('?' + p.query if p.query else ''),
                    hdrs, b'')
    f.status = status
    f.resp_headers = {'Content-Type': ctype}
    f.resp_body = body.encode('utf-8')
    return f


def links_html(*paths):
    return '<html>' + ''.join(f'<a href="{p}">x</a>' for p in paths) + '</html>'


@unittest.skipIf(_root is None, 'no display for Tk')
class StructureToggleTest(unittest.TestCase):
    def setUp(self):
        # The structure toggle persists via save_settings — keep it in memory so
        # the test never touches the real ~/.mitmagick/settings.json.
        self._patches = [mock.patch.object(R, 'save_settings', lambda *a, **k: None),
                         mock.patch.object(R, 'load_settings', lambda *a, **k: {})]
        for p in self._patches:
            p.start()
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)
        app = types.SimpleNamespace(
            graph_panel=self.gp, proxy_panel=None, session=None,
            count_var=types.SimpleNamespace(set=lambda v: None),
            target_var=types.SimpleNamespace(get=lambda: ''),
            _status=lambda *a: None)
        bind_proxy_graph(app)
        self.app = app

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = self.app = None
        for p in getattr(self, '_patches', []):
            p.stop()
        settle()

    def send(self, *a, **kw):
        self.app._proxy_node(flow(*a, **kw))

    def parent(self, url):
        return self.gp.graphs[self.gp._host_of(url)]['nodes'][url].parent_url

    # ── the user's example: main links to 1/2/3, navigated as a chain ──
    def browse_chain(self):
        # main links to all three; each page links back to main + the others.
        self.send(H + '/', body=links_html('/1', '/2', '/3'))
        self.send(H + '/1', ref=H + '/', body=links_html('/', '/2', '/3'))
        self.send(H + '/2', ref=H + '/1', body=links_html('/', '/1', '/3'))
        self.send(H + '/3', ref=H + '/2', body=links_html('/', '/1', '/2'))

    def test_navigation_mode_is_the_click_chain(self):
        self.gp.structure_mode = 'navigation'
        self.browse_chain()
        self.assertEqual(self.parent(H + '/1'), H + '/')
        self.assertEqual(self.parent(H + '/2'), H + '/1')   # chained
        self.assertEqual(self.parent(H + '/3'), H + '/2')

    def test_links_mode_is_real_structure(self):
        self.gp.structure_mode = 'links'
        self.browse_chain()
        # All three sit under main — the page whose HTML links to them.
        self.assertEqual(self.parent(H + '/1'), H + '/')
        self.assertEqual(self.parent(H + '/2'), H + '/')
        self.assertEqual(self.parent(H + '/3'), H + '/')

    def test_toggle_reparents_without_rebrowsing(self):
        self.gp.structure_mode = 'navigation'
        self.browse_chain()
        self.assertEqual(self.parent(H + '/2'), H + '/1')
        self.gp._set_structure('links')
        self.assertEqual(self.parent(H + '/2'), H + '/')
        self.assertEqual(self.parent(H + '/3'), H + '/')
        self.gp._set_structure('navigation')
        self.assertEqual(self.parent(H + '/2'), H + '/1')   # back to the chain

    def test_links_mode_multilayer(self):
        # main → 1 → 5 → 6, each link living on the page above it.
        self.gp.structure_mode = 'links'
        self.send(H + '/', body=links_html('/1', '/2', '/3'))
        self.send(H + '/1', ref=H + '/', body=links_html('/5'))
        self.send(H + '/5', ref=H + '/1', body=links_html('/6'))
        self.send(H + '/6', ref=H + '/5', body='<html></html>')
        self.assertEqual(self.parent(H + '/1'), H + '/')
        self.assertEqual(self.parent(H + '/5'), H + '/1')
        self.assertEqual(self.parent(H + '/6'), H + '/5')

    def test_dups_preserved_in_links_mode(self):
        self.gp.structure_mode = 'links'
        self.send(H + '/', body=links_html('/1'))
        self.send(H + '/1', ref=H + '/', body='<html></html>')
        self.send(H + '/1', ref=H + '/', body='<html>v2</html>')  # revisit → dup
        nodes = self.gp.graphs[self.gp._host_of(H)]['nodes']
        self.assertIn(H + '/1#dup-2', nodes)
        self.assertEqual(nodes[H + '/1'].parent_url, H + '/')


if __name__ == '__main__':
    unittest.main()
