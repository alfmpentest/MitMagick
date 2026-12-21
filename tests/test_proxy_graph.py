"""Proxy browsing grows the Site Structure like a crawl does.

Drives app._proxy_node with ProxyFlows shaped like real browser traffic into a
real GraphPanel (needs a display; skipped otherwise):

- background browser chatter (captive-portal check: no Referer, no
  Sec-Fetch-Dest: document) must not seed a host graph — it used to claim the
  active graph, so everything the user browsed landed in a hidden one;
- pages nest under their Referer, matched with the crawler's normalisation
  (`https://h/` Referer → the scan's `https://h` node);
- a redirect target nests under the redirect node;
- XHR (Sec-Fetch-Dest: empty) is an endpoint under its page;
- a revisit keeps the node's place (no re-parenting under the Referer);
- a top-level navigation to another host shows that host's graph.
"""
import os
import types
import unittest

from _bootstrap import mitmagick as R
from _proxy_stub import bind_proxy_graph

from _tk import tk, root as _tk_root, settle

_root = _tk_root()

H = 'https://shop.test'


def flow(url, ref=None, dest=None, status=200, ctype='text/html', loc=None,
         accept=None):
    p = R.urlparse(url)
    hdrs = {}
    if ref:
        hdrs['Referer'] = ref
    if dest:
        hdrs['Sec-Fetch-Dest'] = dest
    if accept:
        hdrs['Accept'] = accept
    f = R.ProxyFlow('GET', p.scheme, p.hostname,
                    p.port or (443 if p.scheme == 'https' else 80),
                    (p.path or '/') + ('?' + p.query if p.query else ''),
                    hdrs, b'')
    f.status = status
    f.resp_headers = {'Content-Type': ctype}
    if loc:
        f.resp_headers['Location'] = loc
    f.resp_body = b'<html></html>'
    return f


@unittest.skipIf(_root is None, 'no display for Tk')
class ProxyGraphTest(unittest.TestCase):
    def setUp(self):
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)
        self.logs = []
        app = types.SimpleNamespace(
            graph_panel=self.gp, proxy_panel=None, session=None,
            count_var=types.SimpleNamespace(set=lambda v: None),
            target_var=types.SimpleNamespace(get=lambda: ''),
            _status=self.logs.append)
        bind_proxy_graph(app)
        self.app = app

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = self.app = None
        settle()

    def send(self, *a, **kw):
        self.app._proxy_node(flow(*a, **kw))

    def parent(self, url):
        return self.gp.graphs[self.gp._host_of(url)]['nodes'][url].parent_url

    def test_browsing_builds_hierarchy(self):
        # Firefox's captive-portal probe arrives first (a background fetch:
        # no Referer, no Sec-Fetch-*, Accept: */*).
        self.send('http://detectportal.firefox.test/canonical.html',
                  accept='*/*')
        self.assertNotIn('detectportal.firefox.test', self.gp.graphs)
        # A scan already recorded the root without the trailing slash.
        self.gp.add_node(R.SiteNode(H, 'page'))
        self.send(H + '/', dest='document')
        self.assertEqual(set(self.gp.nodes), {H})        # same node, no fork
        self.send(H + '/cart', ref=H + '/', dest='document')
        self.assertEqual(self.parent(H + '/cart'), H)
        self.send(H + '/api/items', ref=H + '/cart', dest='empty',
                  ctype='application/json')
        self.assertEqual(self.parent(H + '/api/items'), H + '/cart')
        self.assertEqual(self.gp.nodes[H + '/api/items'].node_type, 'endpoint')
        # /checkout redirects to /login: the login page nests under the redirect.
        self.send(H + '/checkout', ref=H + '/cart', dest='document',
                  status=302, loc='/login')
        self.send(H + '/login', ref=H + '/cart', dest='document')
        self.assertEqual(self.gp.nodes[H + '/checkout'].node_type, 'redirect')
        self.assertEqual(self.parent(H + '/login'), H + '/checkout')
        # Revisiting the root from /login keeps it a root.
        self.send(H + '/', ref=H + '/login', dest='document')
        self.assertIsNone(self.parent(H))
        self.assertEqual(self.gp.active_host, 'shop.test')
        self.assertEqual(self.logs, [])

    def test_navigation_shows_browsed_host(self):
        self.send('https://a.test/', dest='document')
        self.send('https://b.test/', ref='https://a.test/', dest='document')
        self.assertEqual(self.gp.active_host, 'b.test')
        self.assertIn('https://b.test/', self.gp.nodes)

    def test_target_host_seeds_without_browser_headers(self):
        # curl-style client: no Referer, no Sec-Fetch-* — seeds only the Target.
        self.app.target_var = types.SimpleNamespace(get=lambda: H)
        self.send(H + '/', ctype='text/plain')
        self.assertIn(H + '/', self.gp.nodes)

    def test_third_party_subresources_stay_out_like_the_crawler(self):
        # The crawler records only the entry's registrable domain: a CDN or
        # analytics host loaded by the page gets no graph; a same-site
        # subdomain (the API host) does.
        self.send(H + '/', dest='document')
        self.send('https://www.googletagmanager.test/gtm.js', ref=H + '/',
                  dest='script', ctype='application/javascript')
        self.send('https://api.shop.test/v1/me', ref=H + '/', dest='empty',
                  ctype='application/json')
        self.assertNotIn('www.googletagmanager.test', self.gp.graphs)
        self.assertIn('api.shop.test', self.gp.graphs)
        self.assertEqual(self.gp.active_host, 'shop.test')

    def test_tree_rebuild_survives_parent_cycle(self):
        self.gp.add_node(R.SiteNode(H + '/a', 'page', parent_url=H + '/b'))
        self.gp.add_node(R.SiteNode(H + '/b', 'page', parent_url=H + '/a'))
        self.gp._rebuild_tree()
        self.assertEqual(len(self.gp._iter_iids()), 2)

    def test_failure_is_reported(self):
        self.app._proxy_graph_add = lambda f: 1 / 0
        self.send(H + '/', dest='document')
        self.assertTrue(any('ZeroDivisionError' in m for m in self.logs))


if __name__ == '__main__':
    unittest.main()
