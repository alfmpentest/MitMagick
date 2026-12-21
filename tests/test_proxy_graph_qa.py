"""QA edge cases for the proxy → Site Structure builder (app._proxy_graph_add /
_proxy_graph_key / _proxy_node_type, scan.norm_url). Complements
test_proxy_graph.py (backend's happy path); same harness.

Header shapes below are the ones real Firefox sends (captured live):
- HTTPS / localhost: Referer + Sec-Fetch-Dest (document/script/style/image/empty)
- plain HTTP on a non-local host: Referer ONLY — no Sec-Fetch-* at all
  (fetch metadata is only sent to potentially-trustworthy origins).
"""
import types
import unittest

from _bootstrap import mitmagick as R
from _proxy_stub import bind_proxy_graph

from _tk import tk, root as _tk_root, settle

_root = _tk_root()

H = 'https://shop.test'
P = 'http://plain.test'


def flow(url, ref=None, dest=None, status=200, ctype='text/html', loc=None,
         body=b'<html></html>', resp_headers=None, accept=None):
    p = R.urlparse(url)
    hdrs = {'User-Agent': 'Firefox'}
    if ref:
        hdrs['Referer'] = ref
    if dest:
        hdrs['Sec-Fetch-Dest'] = dest
    if accept:
        hdrs['Accept'] = accept
    port = p.port or (443 if p.scheme == 'https' else 80)
    f = R.ProxyFlow('GET', p.scheme, p.hostname, port,
                    (p.path or '/') + ('?' + p.query if p.query else ''),
                    hdrs, b'')
    f.status = status
    f.resp_headers = dict(resp_headers or {}, **{'Content-Type': ctype})
    if loc:
        f.resp_headers['Location'] = loc
    f.resp_body = body
    return f


class NormUrlTest(unittest.TestCase):
    def test_trailing_slash_and_root(self):
        self.assertEqual(R.norm_url('https://h/'), 'https://h')
        self.assertEqual(R.norm_url('https://h'), 'https://h')
        self.assertEqual(R.norm_url('https://h/b/'), 'https://h/b')

    def test_fragments(self):
        self.assertEqual(R.norm_url('https://h/p#top'), 'https://h/p')
        self.assertEqual(R.norm_url('https://h/#/app/x'), 'https://h/#/app/x')
        self.assertEqual(R.norm_url('https://h/#!/x'), 'https://h/#!/x')

    def test_query_kept(self):
        self.assertEqual(R.norm_url('https://h/s?q=1'), 'https://h/s?q=1')

    def test_scanner_delegates(self):
        self.assertEqual(R.scan._norm(None, 'https://h/x/#a'), 'https://h/x')


@unittest.skipIf(_root is None, 'no display for Tk')
class Base(unittest.TestCase):
    target = ''

    def setUp(self):
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)
        self.logs = []
        app = types.SimpleNamespace(
            graph_panel=self.gp, proxy_panel=None, session=None,
            count_var=types.SimpleNamespace(set=lambda v: None),
            target_var=types.SimpleNamespace(get=lambda: self.target),
            _status=self.logs.append)
        bind_proxy_graph(app)
        self.app = app

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = self.app = None
        settle()

    def send(self, *a, **kw):
        self.app._proxy_node(flow(*a, **kw))

    def nodes(self, host):
        return self.gp.graphs[host]['nodes']

    def assert_acyclic(self, host):
        nodes = self.nodes(host)
        for u in nodes:
            seen, p = {u}, nodes[u].parent_url
            while p in nodes:
                self.assertNotIn(p, seen, 'parent cycle through %s' % u)
                seen.add(p)
                p = nodes[p].parent_url

    def rebuild_ok(self):
        try:
            self.gp._rebuild_tree()
        except RecursionError:
            self.fail('GraphPanel._rebuild_tree RecursionError (parent cycle)')


class PlainHttpTest(Base):
    """Plain-HTTP site, Target empty, real Firefox headers (Referer only)."""

    def browse(self):
        self.send(P + '/')                                   # typed in URL bar
        self.send(P + '/a', ref=P + '/')
        self.send(P + '/s.js', ref=P + '/a', ctype='application/javascript')
        self.send(P + '/api/x', ref=P + '/a', ctype='application/json')
        self.send(P + '/b/', ref=P + '/a')
        self.send(P + '/', ref=P + '/b/')                    # back home

    def test_typed_home_is_recorded(self):
        self.send(P + '/')
        self.assertIn('plain.test', self.gp.graphs,
                      'plain-HTTP page typed in the URL bar was dropped')

    def test_back_home_stays_root_no_cycle(self):
        self.browse()
        nodes = self.nodes('plain.test')
        home = self.app._proxy_graph_key(P + '/')
        self.assertIsNone(nodes[home].parent_url,
                          'home nested under %s' % nodes[home].parent_url)
        self.assert_acyclic('plain.test')
        self.rebuild_ok()

    def test_types_without_sec_fetch(self):
        self.browse()
        nodes = self.nodes('plain.test')
        self.assertEqual(nodes[P + '/s.js'].node_type, 'script')
        self.assertEqual(nodes[P + '/api/x'].node_type, 'endpoint')
        self.assertEqual(nodes[P + '/b/'].node_type, 'page')


class PlainHttpThirdPartyTest(Base):
    """Real Firefox Accept headers on a plain-HTTP page (no Sec-Fetch-*)."""
    HTML = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'

    def test_third_parties_and_chatter_stay_out(self):
        self.send(P + '/', accept=self.HTML)
        self.send('http://cdn.test/lib.js', ref=P + '/', accept='*/*',
                  ctype='application/javascript')
        self.send('http://fonts.test/f.css', ref=P + '/', accept='text/css,*/*;q=0.1',
                  ctype='text/css')
        self.send('http://analytics.test/px.png', ref=P + '/',
                  accept='image/avif,image/webp,*/*', ctype='image/png')
        self.send('http://detectportal.firefox.com/canonical.html', accept='*/*')
        self.send('http://api.plain.test/v1/me', ref=P + '/', accept='*/*',
                  ctype='application/json')
        self.assertEqual(set(self.gp.graphs), {'plain.test', 'api.plain.test'})
        self.assertEqual(self.gp.active_host, 'plain.test')

    def test_third_party_iframe_does_not_take_over_view(self):
        """<iframe src=http://ads.test/…> on a plain-HTTP page: same Accept as a
        navigation, but it must not switch the shown graph."""
        self.send(P + '/', accept=self.HTML)
        self.send('http://ads.test/ad.html', ref=P + '/', accept=self.HTML)
        self.assertEqual(self.gp.active_host, 'plain.test')

    def test_back_and_forth_no_cycles(self):
        for path, ref in (('/', None), ('/a', '/'), ('/b/', '/a'), ('/', '/b/'),
                          ('/a', '/'), ('/', '/a'), ('/b/', '/'), ('/a', '/b/')):
            self.send(P + path, ref=ref and P + ref, accept=self.HTML)
        self.assertIsNone(self.nodes('plain.test')[P + '/'].parent_url)
        self.assert_acyclic('plain.test')
        self.rebuild_ok()


class PlainHttpTargetSetTest(Base):
    target = P

    def test_with_target_builds_correct_tree(self):
        PlainHttpTest.browse(self)
        nodes = self.nodes('plain.test')
        self.assertIsNone(nodes[P + '/'].parent_url)
        self.assertEqual(nodes[P + '/a'].parent_url, P + '/')
        self.assert_acyclic('plain.test')
        self.rebuild_ok()


class CycleTest(Base):
    def test_cleared_graph_then_back_home_no_cycle(self):
        """Clear the graph with the browser still on a deep page, keep clicking."""
        self.send(H + '/', dest='document')
        self.send(H + '/deep', ref=H + '/', dest='document')
        self.gp.clear()
        self.send(H + '/deeper', ref=H + '/deep', dest='document')
        self.send(H + '/deep', ref=H + '/deeper', dest='document')
        self.assert_acyclic('shop.test')
        self.rebuild_ok()

    def test_proxy_started_mid_session_no_cycle(self):
        """First proxied page already has a Referer (browser was on the site
        before the proxy/graph saw it); then the user goes back to it."""
        self.send(H + '/list', ref=H + '/', dest='document')
        self.send(H + '/', ref=H + '/list', dest='document')
        self.assert_acyclic('shop.test')
        self.rebuild_ok()


class EdgeTest(Base):
    def test_offscope_referer_page_is_root_and_shown(self):
        self.send(H + '/landing', ref='https://www.google.com/', dest='document')
        self.assertIn(H + '/landing', self.gp.nodes)
        self.gp._rebuild_tree()
        self.assertIn(H + '/landing', self.gp.tree.get_children(''))

    def test_typed_https_url_is_root(self):
        self.send(H + '/x', dest='document')
        self.assertIsNone(self.gp.nodes[H + '/x'].parent_url)

    def test_scan_then_browse_merges_trailing_slash(self):
        self.gp.add_node(R.SiteNode(H, 'page'))
        b = R.SiteNode(H + '/b', 'page', parent_url=H)
        b.title = 'Crawled B'
        self.gp.add_node(b)
        self.send(H + '/b/', ref=H + '/', dest='document')
        self.send(H + '/b/c', ref=H + '/b/', dest='document')
        self.assertEqual(set(self.gp.nodes), {H, H + '/b', H + '/b/c'})
        self.assertEqual(self.gp.nodes[H + '/b/c'].parent_url, H + '/b')
        self.assertIs(self.gp.nodes[H + '/b'], b)
        self.assertEqual(b.title, 'Crawled B')          # crawl data kept
        self.assertEqual(b.parent_url, H)

    def test_revisit_keeps_place_and_type(self):
        self.send(H + '/', dest='document')
        self.send(H + '/p', ref=H + '/', dest='document')
        self.send(H + '/q', ref=H + '/p', dest='document')
        self.send(H + '/p', ref=H + '/q', dest='document')    # revisit
        self.assertEqual(self.gp.nodes[H + '/p'].parent_url, H + '/')
        self.assert_acyclic('shop.test')

    def test_node_headers_are_response_headers(self):
        self.send(H + '/', dest='document', resp_headers={'Server': 'nginx'})
        n = self.gp.nodes[H + '/']
        self.assertEqual(n.headers.get('Server'), 'nginx')
        self.assertNotIn('User-Agent', n.headers)
        self.assertEqual(n.req_headers.get('User-Agent'), 'Firefox')

    def test_resp_bytes_for_media(self):
        png = b'\x89PNG\r\n\x1a\n' + b'\x00' * 32
        self.send(H + '/', dest='document')
        self.send(H + '/i.png', ref=H + '/', dest='image', ctype='image/png',
                  body=png)
        n = self.gp.nodes[H + '/i.png']
        self.assertEqual(n.resp_bytes, png)
        self.assertEqual(n.node_type, 'file')

    def test_http_to_https_redirect_nests(self):
        self.send('http://shop.test/', dest='document', status=301,
                  loc=H + '/')
        self.send(H + '/', dest='document')
        self.assertEqual(self.gp.nodes[H + '/'].parent_url, 'http://shop.test/')
        self.assertEqual(self.gp.nodes['http://shop.test/'].node_type, 'redirect')

    def test_non_default_port(self):
        self.send('https://shop.test:8443/', dest='document')
        self.send('https://shop.test:8443/a', ref='https://shop.test:8443/',
                  dest='document')
        self.assertEqual(self.gp.nodes['https://shop.test:8443/a'].parent_url,
                         'https://shop.test:8443/')

    def test_navigation_during_scan_does_not_switch(self):
        self.send(H + '/', dest='document')
        self.gp._scanning = True
        try:
            self.send('https://other.test/', ref=H + '/', dest='document')
        finally:
            self.gp._scanning = False
        self.assertEqual(self.gp.active_host, 'shop.test')
        self.assertIn('other.test', self.gp.graphs)

    def test_switch_and_return(self):
        self.send(H + '/', dest='document')
        self.send(H + '/a', ref=H + '/', dest='document')
        self.send('https://other.test/', ref=H + '/a', dest='document')
        self.assertEqual(self.gp.active_host, 'other.test')
        self.gp._activate('shop.test')                 # Subdomain dropdown
        self.assertEqual(set(self.gp.nodes), {H + '/', H + '/a'})

    def test_subresource_does_not_switch(self):
        self.send(H + '/', dest='document')
        self.send('https://cdn.test/lib.js', ref=H + '/', dest='script',
                  ctype='application/javascript')
        self.assertEqual(self.gp.active_host, 'shop.test')

    def test_background_chatter_dropped_target_empty(self):
        self.send('http://detectportal.firefox.com/success.txt?ipv4',
                  ctype='text/plain')
        self.send('https://incoming.telemetry.mozilla.org/submit', dest='empty',
                  ctype='application/json')
        self.assertEqual(self.gp.graphs, {})

    def test_iframe_document_nests_under_page(self):
        self.send(H + '/', dest='document')
        self.send(H + '/frame', ref=H + '/', dest='iframe')
        self.assertEqual(self.gp.nodes[H + '/frame'].parent_url, H + '/')
        self.assertEqual(self.gp.nodes[H + '/frame'].node_type, 'page')


if __name__ == '__main__':
    unittest.main()
