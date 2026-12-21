"""Regression for the Site Structure parent edge cases (proxy and scanner) that
broke "first URL → login → pages, in the order browsed":

1. SSO on another host — a cross-host hop walks back to the same-host ancestor.
2. SPA pushState — an XHR whose Referer is a client route nests under a
   placeholder node for that route (never a dangling parent_url).
3. Referrer-Policy origin / strict-origin / no-referrer — when the page that
   was navigated last DECLARED a lossy policy, a bare-origin / missing Referer
   falls back to that page. Without a declared policy nothing changes (a
   bare-origin Referer is also a real click on the home page).
4. GET /login and POST /login are two nodes (`url [POST]`); the POST never
   overwrites the captured form; its redirect target nests under the form page.
5. Scanner: when the target sends the browser to a separate login URL, that
   login page becomes a node between the entrance and the landing page.

Same harness as test_proxy_graph_qa (real Firefox header shapes).
"""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R

import test_proxy_graph_qa as Q

H = 'https://shop.test'
S = 'https://sso.test'
P = 'http://plain.test'


def post_key(url):
    return url + ' [POST]'


@unittest.skipIf(Q._root is None, 'no display for Tk')
class _Edge(Q.Base):
    def go(self, url, ref=None, method='GET', sec_site=None, **kw):
        kw.setdefault('dest', 'document')
        f = Q.flow(url, ref=ref, **kw)
        f.method = method
        if sec_site:
            f.req_headers['Sec-Fetch-Site'] = sec_site
        self.app._proxy_node(f)
        return f

    def xhr(self, url, ref):
        return self.go(url, ref=ref, dest='empty', ctype='application/json',
                       body=b'{}')

    def parent(self, url, host='shop.test'):
        return self.nodes(host)[url].parent_url

    def assert_chain(self, *urls, host='shop.test'):
        """urls[0] is a root and each next url is the child of the previous."""
        self.assertIsNone(self.parent(urls[0], host), urls[0])
        for p, c in zip(urls, urls[1:]):
            self.assertEqual(self.parent(c, host), p, c)

    def assert_parents_are_nodes(self, host='shop.test'):
        every = {k for g in self.gp.graphs.values() for k in g['nodes']}
        for k, n in self.nodes(host).items():
            if n.parent_url is not None:
                self.assertIn(n.parent_url, every, 'dangling parent of ' + k)


class SsoCrossHostTest(_Edge):
    def browse(self):
        self.go(H + '/')
        self.go(H + '/login', ref=H + '/', status=302, loc=S + '/auth?c=1')
        self.go(S + '/auth?c=1', ref=H + '/')
        self.go(S + '/auth', ref=S + '/auth?c=1', method='POST', status=302,
                loc=H + '/callback?code=x')
        self.go(H + '/callback?code=x', ref=S + '/', status=302, loc='/dashboard')
        self.go(H + '/dashboard', ref=S + '/')
        self.go(H + '/orders', ref=H + '/dashboard')

    def test_post_sso_pages_nest_under_login(self):
        self.browse()
        self.assert_chain(H + '/', H + '/login', H + '/callback?code=x',
                          H + '/dashboard', H + '/orders')

    def test_parent_always_on_same_host(self):
        self.browse()
        for k, n in self.nodes('shop.test').items():
            if n.parent_url is not None:
                self.assertEqual(self.gp._host_of(n.parent_url), 'shop.test', k)

    def test_sso_host_keeps_its_own_graph(self):
        self.browse()
        self.assertIn('sso.test', self.gp.graphs)
        self.assertEqual(self.parent(S + '/auth?c=1', 'sso.test'), H + '/login')

    def test_tree_has_single_root(self):
        self.browse()
        self.gp._activate('shop.test')
        self.gp._rebuild_tree()
        self.assertEqual(self.gp.tree.get_children(''), (H + '/',))


class SpaPlaceholderTest(_Edge):
    def browse(self):
        self.go(H + '/')
        self.xhr(H + '/api/me', H + '/app/dashboard')
        self.xhr(H + '/api/orders', H + '/app/orders')
        self.xhr(H + '/api/orders/count', H + '/app/orders')

    def test_route_becomes_placeholder_under_last_page(self):
        self.browse()
        ph = self.nodes('shop.test')[H + '/app/orders']
        self.assertEqual(ph.node_type, 'page')
        self.assertFalse(ph.scanned)
        self.assertIsNone(ph.status_code)
        self.assertEqual(ph.parent_url, H + '/')
        self.assertEqual(self.parent(H + '/api/orders'), H + '/app/orders')
        self.assertEqual(self.parent(H + '/api/me'), H + '/app/dashboard')

    def test_placeholder_is_reused(self):
        self.browse()
        self.assertEqual(self.parent(H + '/api/orders/count'), H + '/app/orders')
        self.assertEqual(
            sum(1 for k in self.nodes('shop.test')
                if R.norm_url(k) == H + '/app/orders'), 1)

    def test_no_dangling_parent(self):
        self.browse()
        self.assert_parents_are_nodes()

    def test_real_visit_updates_placeholder_in_place(self):
        self.browse()
        self.go(H + '/app/orders', ref=H + '/app/orders')
        n = self.nodes('shop.test')[H + '/app/orders']
        self.assertEqual(n.status_code, 200)
        self.assertEqual(n.parent_url, H + '/')
        self.assertEqual(self.parent(H + '/api/orders'), H + '/app/orders')


class ReferrerPolicyTest(_Edge):
    LOSSY = {'Referrer-Policy': 'strict-origin'}

    def test_origin_only_referer_follows_last_page(self):
        self.go(H + '/', resp_headers=self.LOSSY)
        self.go(H + '/login', ref=H + '/', resp_headers=self.LOSSY)
        self.go(H + '/dashboard', ref=H + '/', resp_headers=self.LOSSY)
        self.go(H + '/orders', ref=H + '/', resp_headers=self.LOSSY)
        self.assert_chain(H + '/', H + '/login', H + '/dashboard', H + '/orders')

    def test_no_referrer_meta_tag_follows_last_page(self):
        meta = b'<html><head><meta name="referrer" content="no-referrer"></head></html>'
        self.go(H + '/', body=meta)
        self.go(H + '/login', body=meta)
        self.go(H + '/dashboard', body=meta)
        self.assert_chain(H + '/', H + '/login', H + '/dashboard')

    def test_plain_http_no_referrer_header(self):
        lossy = {'Referrer-Policy': 'no-referrer'}
        self.go(P + '/', dest=None, accept='text/html', resp_headers=lossy)
        self.go(P + '/login', dest=None, accept='text/html', resp_headers=lossy)
        self.go(P + '/home', dest=None, accept='text/html', resp_headers=lossy)
        self.assert_chain(P + '/', P + '/login', P + '/home', host='plain.test')

    def test_without_declared_policy_origin_referer_is_a_home_click(self):
        self.go(H + '/')
        self.go(H + '/login', ref=H + '/')
        self.go(H + '/about', ref=H + '/')      # clicked on the home page
        self.assertEqual(self.parent(H + '/about'), H + '/')

    def test_last_recognised_policy_wins(self):
        self.go(H + '/', resp_headers={'Referrer-Policy': 'no-referrer, unsafe-url'})
        self.go(H + '/login', ref=H + '/')
        self.go(H + '/about', ref=H + '/')
        self.assertEqual(self.parent(H + '/about'), H + '/')

    def test_typed_url_stays_root(self):
        self.go(H + '/', resp_headers=self.LOSSY)
        self.go(H + '/login', ref=H + '/', resp_headers=self.LOSSY)
        self.go(H + '/typed', sec_site='none')
        self.assertIsNone(self.parent(H + '/typed'))

    def test_first_page_stays_root(self):
        self.go(H + '/', resp_headers=self.LOSSY)
        self.assertIsNone(self.parent(H + '/'))


class GetPostSameUrlTest(_Edge):
    FORM = b'<html><form method="post"><input name="user"></form></html>'

    def browse(self):
        self.go(H + '/')
        self.go(H + '/login', ref=H + '/', body=self.FORM)
        self.go(H + '/login', ref=H + '/login', method='POST', status=302,
                loc='/dashboard')
        self.go(H + '/dashboard', ref=H + '/login')

    def test_two_nodes_and_form_kept(self):
        self.browse()
        nodes = self.nodes('shop.test')
        get, post = nodes[H + '/login'], nodes[post_key(H + '/login')]
        self.assertEqual((get.req_method, get.status_code), ('GET', 200))
        self.assertIn('<form', get.resp_body)
        self.assertEqual((post.req_method, post.status_code), ('POST', 302))

    def test_post_node_req_url_is_real_url(self):
        self.browse()
        post = self.nodes('shop.test')[post_key(H + '/login')]
        self.assertEqual(post.req_url, H + '/login')

    def test_post_is_leaf_and_redirect_target_under_form(self):
        self.browse()
        self.assertEqual(self.parent(post_key(H + '/login')), H + '/login')
        self.assertEqual(self.parent(H + '/dashboard'), H + '/login')
        self.assertFalse([k for k, n in self.nodes('shop.test').items()
                          if n.parent_url == post_key(H + '/login')])

    def test_repeat_get_and_post_add_numbered_siblings(self):
        """A revisit is a NEW numbered sibling (dup feature): the GET and the
        POST each get a '#dup-2' beside their first node, and the first nodes
        (the form page's body, the POST's 302) stay intact."""
        self.browse()
        nodes = self.nodes('shop.test')
        n0 = len(nodes)
        get_k, post_k = H + '/login', post_key(H + '/login')
        self.go(H + '/login', ref=H + '/dashboard', body=b'<html>v2</html>')
        self.go(H + '/login', ref=H + '/login', method='POST', status=401)
        self.assertEqual(len(nodes), n0 + 2)
        get, post = nodes[get_k], nodes[post_k]
        get2, post2 = nodes[get_k + '#dup-2'], nodes[post_k + '#dup-2']
        # Originals untouched.
        self.assertIn('<form', get.resp_body)
        self.assertEqual(post.status_code, 302)
        self.assertEqual(self.parent(get_k), H + '/')
        self.assertEqual(self.parent(post_k), get_k)
        # Dups: siblings of their first node, numbered, clean wire URL.
        self.assertEqual(get2.parent_url, get.parent_url)
        self.assertEqual(post2.parent_url, post.parent_url)
        self.assertEqual((get2.dup_of, get2.dup_index), (get_k, 2))
        self.assertEqual((post2.dup_of, post2.dup_index), (post_k, 2))
        self.assertEqual((get.dup_index, post.dup_index), (1, 1))
        self.assertEqual(get2.resp_body, '<html>v2</html>')
        self.assertEqual(post2.status_code, 401)
        self.assertEqual((get2.wire_url, post2.wire_url),
                         (H + '/login', H + '/login'))


class _FakeDriver:
    """Selenium stand-in: '/' and '/login' send an anonymous user to /login and
    an authenticated one to /dashboard (or, with serve_root, '/' serves itself
    once logged in)."""

    title = 't'
    page_source = '<html></html>'

    def __init__(self, serve_root):
        self.cur, self.auth, self.serve_root = '', False, serve_root

    @property
    def current_url(self):
        return self.cur

    def get(self, url):
        path = R.urlparse(url).path or '/'
        if path == '/' and self.auth and self.serve_root:
            self.cur = H + '/'
        elif path in ('/', '/login'):
            self.cur = H + ('/dashboard' if self.auth else '/login')
        else:
            self.cur = url if self.auth else H + '/login'

    def quit(self):
        pass


class ScannerLoginNodeTest(unittest.TestCase):
    def crawl(self, serve_root):
        nodes = []
        sc = R.scan(on_node=nodes.append, on_status=lambda *a: None)
        sc.username, sc.password = 'u', 'p'
        d = _FakeDriver(serve_root)
        sc._init_driver = lambda: setattr(sc, 'driver', d)
        sc._wait_ready = sc._throttle = lambda *a: None
        sc._visible_password_field = lambda: (
            object() if d.cur.endswith('/login') and not d.auth else None)

        def login():
            if sc.logged_in or sc._visible_password_field() is None:
                return False
            d.auth, d.cur, sc.logged_in = True, H + '/dashboard', True
            return True
        sc._try_login = login
        sc._capture_http = lambda n, u: None
        sc._collect_links = lambda u, dom: (
            {H + '/orders'} if u.endswith('/dashboard')
            else {H + '/register'} if u.endswith('/login') else set())
        sc._collect_clickable_routes = sc._interact = lambda *a: set()
        calls = iter([[{'method': 'POST', 'url': H + '/api/login',
                        'params': {}}]])
        sc._collect_api_calls = lambda dom: next(calls, [])
        sc._discover_assets = lambda *a: None
        with mock.patch.object(R, 'SELENIUM_AVAILABLE', True):
            sc.scan(H + '/')
        return {n.url: n for n in nodes}

    def check(self, serve_root):
        n = self.crawl(serve_root)
        self.assertIsNone(n[H + '/'].parent_url)
        self.assertEqual(n[H + '/login'].parent_url, H + '/')
        self.assertEqual(n[H + '/login'].node_type, 'page')
        self.assertEqual(n[H + '/dashboard'].parent_url, H + '/login')
        self.assertEqual(n[H + '/orders'].parent_url, H + '/dashboard')
        self.assertEqual(n[H + '/register'].parent_url, H + '/login')
        # the pre-crawl login request is the login page's data-out, not '/''s
        self.assertIn(H + '/api/login',
                      [o['url'] for o in n[H + '/login'].out_requests])
        self.assertNotIn(H + '/api/login',
                         [o['url'] for o in n[H + '/'].out_requests])

    def test_target_redirects_to_login(self):
        self.check(serve_root=False)

    def test_target_serves_itself_after_login(self):
        self.check(serve_root=True)


if __name__ == '__main__':
    unittest.main()
