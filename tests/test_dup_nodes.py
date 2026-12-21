"""A new request for a node already in the graph → a numbered sibling node.

Contract (backend-developer, app.py/model.py; frontend-developer, panels.py):
- The 2nd+ transaction for an existing node (proxy, Repeater/Fuzzer save,
  proxy-saved node) becomes a NEW node keyed `<first_key>#dup-<N>`; the first
  node keeps its key and its captured data untouched (GET page → 200 + body,
  then GET page → 304 without body: the first body survives).
- dup_of = the FIRST node's key (never the previous dup); dup_index 1 for the
  first (only once a 2nd exists, None while alone), 2, 3… for the dups.
- Dups are siblings of the first (same parent_url); later children (Referer,
  redirect target) always nest under the FIRST node, and `_proxy_graph_key`
  never returns a '#dup' key.
- An existing node with NO response (placeholder / unsent / failed / scan stub)
  is still filled in place (`_proxy_has_response`).
- The '#dup-N' identity never leaks into wire_url / req_url / the request the
  Repeater replays / the tree label ("POST login (1)", "POST login (2)").
- to_dict/from_dict + SessionStore round-trip dup_of/dup_index.
- Tree: dups sit right after the first, under the same parent; dups' children
  are drawn under the first; clicking any member toggles the group
  (`_toggle_group`); the inspector (on_select) gets only the clicked node.

Harness: tests/test_proxy_graph*.py (real GraphPanel; needs a display).
"""
import os
import shutil
import tempfile
import types
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _proxy_stub import bind_proxy_graph

from _tk import tk, root as _tk_root, settle

_root = _tk_root()

H = 'https://shop.test'


def flow(url, method='GET', ref=None, dest='document', status=200,
         ctype='text/html', body=b'<html>v1</html>', req_body=b'',
         loc=None, resp_headers=None, req_headers=None):
    p = R.urlparse(url)
    hdrs = {'User-Agent': 'Firefox'}
    hdrs.update(req_headers or {})
    if ref:
        hdrs['Referer'] = ref
    if dest:
        hdrs['Sec-Fetch-Dest'] = dest
    f = R.ProxyFlow(method, p.scheme, p.hostname,
                    p.port or (443 if p.scheme == 'https' else 80),
                    (p.path or '/') + ('?' + p.query if p.query else ''),
                    hdrs, req_body)
    f.status = status
    f.resp_headers = dict(resp_headers or {})
    if ctype:
        f.resp_headers['Content-Type'] = ctype
    if loc:
        f.resp_headers['Location'] = loc
    f.resp_body = body
    return f


def edited(url, method='GET', status=200, body='<html>rep</html>',
           parent=None, req_body=''):
    """A node as the Repeater/Fuzzer hands it to on_save."""
    n = R.SiteNode(url, 'page', parent_url=parent)
    n.req_method = method
    n.req_url = url
    n.req_headers = {'User-Agent': 'MitMagick'}
    n.req_body = req_body
    n.status_code = n.resp_status = status
    n.resp_reason = 'OK'
    n.resp_headers = {'Content-Type': 'text/html'}
    n.resp_body = n.raw_html = n.text_content = body
    n.scanned = n.edited = True
    return n


# ─────────────────────────── headless: model ───────────────────────────
class DupModelTest(unittest.TestCase):
    def test_defaults_none(self):
        n = R.SiteNode(H + '/p')
        self.assertIsNone(n.dup_of)
        self.assertIsNone(n.dup_index)

    def test_dict_roundtrip(self):
        n = R.SiteNode(H + '/login [POST]#dup-2', 'endpoint', parent_url=H)
        n.req_method, n.req_url = 'POST', H + '/login'
        n.dup_of, n.dup_index = H + '/login [POST]', 2
        d = n.to_dict()
        self.assertEqual(d['dup_of'], H + '/login [POST]')
        self.assertEqual(d['dup_index'], 2)
        back = R.SiteNode.from_dict(R.json.loads(R.json.dumps(d)))
        self.assertEqual(back.url, n.url)
        self.assertEqual(back.dup_of, n.dup_of)
        self.assertEqual(back.dup_index, 2)
        self.assertEqual(back.wire_url, H + '/login')

    def test_from_dict_tolerant(self):
        d = R.SiteNode(H + '/p').to_dict()
        d.pop('dup_of', None)
        d.pop('dup_index', None)
        n = R.SiteNode.from_dict(d)
        self.assertIsNone(n.dup_of)
        self.assertIsNone(n.dup_index)
        d['dup_index'] = 'garbage'
        self.assertIsNone(R.SiteNode.from_dict(d).dup_index)

    def test_dup_key_helper(self):
        self.assertEqual(R.dup_key(H + '/login [POST]', 2),
                         H + '/login [POST]#dup-2')

    def test_dup_root(self):
        n = R.SiteNode(H + '/p#dup-3')
        n.dup_of, n.dup_index = H + '/p', 3
        self.assertEqual(n.dup_root, H + '/p')
        first = R.SiteNode(H + '/p')
        self.assertEqual(first.dup_root, H + '/p')

    def test_session_store_roundtrip(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = R.SessionStore(os.path.join(tmp, 's.db'))
        a = R.SiteNode(H + '/page')
        a.req_method, a.req_url = 'GET', H + '/page'
        a.resp_status, a.resp_body = 200, '<html>v1</html>'
        a.dup_index = 1
        b = R.SiteNode(H + '/page#dup-2')
        b.req_method, b.req_url, b.resp_status = 'GET', H + '/page', 304
        b.dup_of, b.dup_index = H + '/page', 2
        store.put_node(a)
        store.put_node(b)
        got = {n.url: n for n in R.SessionStore(store.path).load_nodes()}
        self.assertEqual(set(got), {a.url, b.url})
        self.assertEqual(got[a.url].dup_index, 1)
        self.assertIsNone(got[a.url].dup_of)
        self.assertEqual(got[a.url].resp_body, '<html>v1</html>')
        self.assertEqual(got[b.url].dup_of, H + '/page')
        self.assertEqual(got[b.url].dup_index, 2)
        self.assertEqual(got[b.url].wire_url, H + '/page')


# ─────────────────────────── proxy graph ───────────────────────────
@unittest.skipIf(_root is None, 'no display for Tk')
class Base(unittest.TestCase):
    master = None          # a mapped Toplevel when a test needs geometry

    def setUp(self):
        self.frame = tk.Frame(self.master or _root)
        if self.master is not None:
            self.frame.pack(fill='both', expand=True)
        self.selected = []
        self.gp = R.GraphPanel(self.frame, on_select=self.selected.append)
        self.gp.pack(fill='both', expand=True)
        self.logs = []
        app = types.SimpleNamespace(
            graph_panel=self.gp, proxy_panel=None, session=None,
            count_var=types.SimpleNamespace(set=lambda v: None),
            target_var=types.SimpleNamespace(get=lambda: ''),
            _status=self.logs.append)
        bind_proxy_graph(app)
        app._add_edited_node = R.app._add_edited_node.__get__(app)
        app._save_proxy_saved_node = R.app._save_proxy_saved_node.__get__(app)
        self.app = app

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = self.app = None
        settle()

    def send(self, *a, **kw):
        self.app._proxy_node(flow(*a, **kw))

    @property
    def nodes(self):
        return self.gp.graphs['shop.test']['nodes']

    def assert_no_leak(self, node):
        self.assertNotIn('#dup', node.req_url)
        self.assertNotIn('#dup', node.wire_url)
        self.assertNotIn('#dup', R.InfoPanel._fmt_request(node))
        self.assertNotIn('#dup', R.GraphPanel._node_label(node))


class ProxyDupTest(Base):
    def test_get_200_then_304_keeps_first_body(self):
        self.send(H + '/page', body=b'<html>v1</html>')
        self.send(H + '/page', status=304, ctype=None, body=b'',
                  resp_headers={'ETag': '"x"'})
        first, dup = self.nodes[H + '/page'], self.nodes[H + '/page#dup-2']
        self.assertEqual(first.resp_status, 200)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.resp_body, '<html>v1</html>')
        self.assertEqual(first.raw_html, '<html>v1</html>')
        self.assertEqual(first.resp_headers.get('Content-Type'), 'text/html')
        self.assertEqual(dup.resp_status, 304)
        self.assertEqual(dup.resp_body, '')
        self.assertEqual(self.logs, [])

    def test_fields_and_siblings(self):
        self.send(H + '/', body=b'home')
        self.send(H + '/login', ref=H + '/')
        self.send(H + '/login', method='POST', ref=H + '/login', dest=None,
                  req_body=b'u=a', status=200)
        first_key = H + '/login [POST]'
        self.assertIsNone(self.nodes[first_key].dup_index)   # alone
        self.send(H + '/login', method='POST', ref=H + '/login', dest=None,
                  req_body=b'u=b', status=401)
        self.send(H + '/login', method='POST', ref=H + '/login', dest=None,
                  req_body=b'u=c', status=302, loc='/home')
        first = self.nodes[first_key]
        d2, d3 = (self.nodes[first_key + '#dup-2'],
                  self.nodes[first_key + '#dup-3'])
        self.assertIsNone(first.dup_of)
        self.assertEqual(first.dup_index, 1)
        self.assertEqual((d2.dup_of, d2.dup_index), (first_key, 2))
        self.assertEqual((d3.dup_of, d3.dup_index), (first_key, 3))  # not d2
        self.assertEqual(d2.parent_url, first.parent_url)
        self.assertEqual(d3.parent_url, first.parent_url)
        self.assertEqual(first.req_body, 'u=a')
        self.assertEqual(d2.req_body, 'u=b')
        self.assertEqual(d3.req_body, 'u=c')
        for n in (first, d2, d3):
            self.assertEqual(n.req_url, H + '/login')
            self.assertEqual(n.req_method, 'POST')
            self.assert_no_leak(n)
        group = R.dup_group(self.nodes, first_key + '#dup-3')
        self.assertEqual([n.url for n in group],
                         [first_key, first_key + '#dup-2', first_key + '#dup-3'])

    def test_get_and_post_are_separate_groups(self):
        self.send(H + '/login')
        self.send(H + '/login', method='POST', dest=None, ref=H + '/login')
        self.assertIsNone(self.nodes[H + '/login'].dup_index)
        self.assertIsNone(self.nodes[H + '/login [POST]'].dup_index)
        self.assertFalse(any('#dup' in k for k in self.nodes))

    def test_trailing_slash_revisit_is_same_group(self):
        self.send(H + '/a/')
        self.send(H + '/a')
        dups = [k for k in self.nodes if '#dup' in k]
        self.assertEqual(len(dups), 1)
        self.assertEqual(self.nodes[dups[0]].dup_of, H + '/a/')

    def test_children_nest_under_first(self):
        self.send(H + '/cart')
        self.send(H + '/cart', body=b'<html>v2</html>')
        self.assertIn(H + '/cart#dup-2', self.nodes)
        self.assertEqual(self.app._proxy_graph_key(H + '/cart'), H + '/cart')
        self.send(H + '/api/items', ref=H + '/cart', dest='empty',
                  ctype='application/json')
        self.assertEqual(self.nodes[H + '/api/items'].parent_url, H + '/cart')
        # Redirect issued by a dup: the target still nests under the first.
        self.send(H + '/go', ref=H + '/cart')
        self.send(H + '/go', ref=H + '/cart', status=302, loc='/landing')
        self.assertIn(H + '/go#dup-2', self.nodes)
        self.send(H + '/landing', ref=H + '/cart')
        self.assertEqual(self.nodes[H + '/landing'].parent_url, H + '/go')

    def test_graph_key_never_returns_dup(self):
        for _ in range(3):
            self.send(H + '/x')
        for u in (H + '/x', H + '/x/', H + '/x#frag'):
            k = self.app._proxy_graph_key(u)
            self.assertEqual(k, H + '/x')

    def test_no_response_node_filled_in_place(self):
        # Referer-only placeholder (SPA route): filled, not duplicated.
        self.send(H + '/')
        self.send(H + '/api/b', ref=H + '/route', dest='empty',
                  ctype='application/json')
        self.assertIn(H + '/route', self.nodes)
        self.assertIsNone(self.nodes[H + '/route'].resp_status)
        self.assertFalse(self.app._proxy_has_response(self.nodes[H + '/route']))
        self.send(H + '/route', ref=H + '/')
        self.assertNotIn(H + '/route#dup-2', self.nodes)
        self.assertEqual(self.nodes[H + '/route'].resp_status, 200)
        self.assertIsNone(self.nodes[H + '/route'].dup_index)

    def test_scan_stub_filled_in_place(self):
        self.gp.add_node(R.SiteNode(H + '/stub', 'page'))
        self.send(H + '/stub')
        self.assertNotIn(H + '/stub#dup-2', self.nodes)
        self.assertEqual(self.nodes[H + '/stub'].resp_status, 200)

    def test_failed_probe_then_success_in_place(self):
        self.send(H + '/flaky', status=None, ctype=None, body=b'')
        self.send(H + '/flaky')
        self.assertNotIn(H + '/flaky#dup-2', self.nodes)
        self.assertEqual(self.nodes[H + '/flaky'].resp_status, 200)


class EditedDupTest(Base):
    """Repeater / Fuzzer / proxy-saved nodes go through _add_edited_node."""

    def test_repeater_save_becomes_dup(self):
        self.send(H + '/page', body=b'<html>v1</html>')
        self.app._add_edited_node(edited(H + '/page', status=304, body=''))
        self.assertIn(H + '/page#dup-2', self.nodes)
        self.assertFalse(any('#edited' in k for k in self.nodes))
        first, dup = self.nodes[H + '/page'], self.nodes[H + '/page#dup-2']
        self.assertEqual(first.resp_body, '<html>v1</html>')
        self.assertEqual(first.resp_status, 200)
        self.assertEqual((dup.dup_of, dup.dup_index), (H + '/page', 2))
        self.assertEqual(first.dup_index, 1)
        self.assertEqual(dup.parent_url, first.parent_url)
        self.assertTrue(dup.edited)
        self.assert_no_leak(dup)

    def test_deobfuscated_node_lands_beside_the_original(self):
        self.send(H + '/page', body=b'<html>v1</html>')
        first = self.nodes[H + '/page']
        self.app._add_edited_node(R.deobfuscated_node(first, 'code()'))
        dup = self.nodes[H + '/page#dup-2']
        self.assertEqual(dup.resp_body, 'code()')
        self.assertEqual(first.resp_body, '<html>v1</html>')
        self.assertEqual(dup.parent_url, first.parent_url)
        # Only the body changes — the title is the original's, the (N) tag marks it.
        self.assertEqual(dup.title, first.title)
        self.assertEqual(dup.dup_index, 2)
        self.assert_no_leak(dup)

    def test_disassembled_node_lands_beside_the_original(self):
        self.send(H + '/app.wasm', body=b'\x00asm\x01\x00\x00\x00')
        first = self.nodes[H + '/app.wasm']
        first.content_type = 'application/wasm'
        self.app._add_edited_node(R.disassembled_node(first, '(module)'))
        dup = self.nodes[H + '/app.wasm#dup-2']
        self.assertEqual(dup.resp_body, '(module)')
        self.assertEqual(first.resp_body, '\x00asm\x01\x00\x00\x00')
        self.assertEqual(dup.title, first.title)          # body only
        self.assertEqual(dup.content_type, 'application/wasm')
        self.assertEqual((dup.dup_index, first.dup_index), (2, 1))
        self.assert_no_leak(dup)

    def test_repeated_disassembly_numbers_up(self):
        self.send(H + '/app.wasm', body=b'\x00asm\x01\x00\x00\x00')
        first = self.nodes[H + '/app.wasm']
        for i in range(3):
            self.app._add_edited_node(R.disassembled_node(first, '(module %d)' % i))
        self.assertIn(H + '/app.wasm#dup-2', self.nodes)
        self.assertIn(H + '/app.wasm#dup-3', self.nodes)
        self.assertIn(H + '/app.wasm#dup-4', self.nodes)

    def test_deobfuscated_node_from_history_with_no_graph_node(self):
        self.send(H + '/page', body=b'<html>v1</html>')     # creates the host's graph
        src = R.ProxyPanel.build_node('GET', H + '/other.js', {}, '', 200, 'OK', {}, 'x')
        self.app._save_proxy_saved_node(R.deobfuscated_node(src, 'code()'))
        self.assertEqual(self.nodes[H + '/other.js'].resp_body, 'code()')

    def test_repeater_post_save_matches_method_node(self):
        self.send(H + '/login')                # seeds the host graph
        self.send(H + '/login', method='POST', dest=None, req_body=b'u=a')
        self.app._add_edited_node(edited(H + '/login', method='POST',
                                         req_body='u=z'))
        key = H + '/login [POST]'
        self.assertIn(key + '#dup-2', self.nodes)
        self.assertEqual(self.nodes[key].req_body, 'u=a')
        self.assertEqual(self.nodes[key + '#dup-2'].req_body, 'u=z')
        self.assert_no_leak(self.nodes[key + '#dup-2'])

    def test_fuzzer_saves_number_up(self):
        self.send(H + '/q?id=1')
        for i in range(3):
            self.app._add_edited_node(edited(H + '/q?id=1', body=f'r{i}'))
        idx = sorted(n.dup_index for n in self.nodes.values()
                     if n.dup_root == H + '/q?id=1')
        self.assertEqual(idx, [1, 2, 3, 4])

    def test_proxy_saved_node_becomes_dup(self):
        self.send(H + '/page')
        self.app._save_proxy_saved_node(edited(H + '/page', body='saved'))
        self.assertIn(H + '/page#dup-2', self.nodes)

    def test_different_method_bare_url_keeps_edited(self):
        # A bare crawled node with no '[METHOD]' and a Repeater PUT: no match →
        # never a dup of the GET.
        self.send(H + '/r')
        self.app._add_edited_node(edited(H + '/r', method='PUT'))
        self.assertFalse(any('#dup' in k for k in self.nodes))
        self.assertIsNone(self.nodes[H + '/r'].dup_index)


def _har_entry(method, url, status, body, ctype='text/html', req_body=''):
    req = {'method': method, 'url': url, 'httpVersion': 'HTTP/1.1',
           'headers': [{'name': 'User-Agent', 'value': 'har'}],
           'queryString': [], 'cookies': [], 'headersSize': -1, 'bodySize': 0}
    if req_body:
        req['postData'] = {'mimeType': 'application/x-www-form-urlencoded',
                           'text': req_body}
    hdrs = [{'name': 'Content-Type', 'value': ctype}] if body else []
    return {'startedDateTime': '2026-01-01T00:00:00.000Z', 'time': 1,
            'request': req,
            'response': {'status': status, 'statusText': '',
                         'httpVersion': 'HTTP/1.1', 'headers': hdrs,
                         'cookies': [],
                         'content': {'size': len(body), 'mimeType': ctype,
                                     'text': body},
                         'redirectURL': '', 'headersSize': -1,
                         'bodySize': len(body)},
            'cache': {}, 'timings': {'send': 0, 'wait': 1, 'receive': 0}}


class HarImportDupTest(Base):
    """import_har follows the proxy's revisit rule (_har_graph_add)."""

    def import_entries(self, *entries):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, 'c.har')
        with open(path, 'w', encoding='utf-8') as fh:
            R.json.dump({'log': {'version': '1.2', 'creator': {'name': 't'},
                                 'entries': list(entries)}}, fh)
        from _progress_app import wire, pump_until, capture_popups, done
        app = wire(self.app)        # import_har now runs on a worker + popup
        app.import_har = R.app.import_har.__get__(app)
        app._har_graph_add = R.app._har_graph_add.__get__(app)
        with capture_popups() as pops:
            app.import_har(path)
            self.assertTrue(pump_until(app, lambda: done(pops)))
            self.assertEqual(pops[0].state, 'ok', pops[0].lines[-3:])

    def test_har_200_then_304_keeps_first_body(self):
        self.import_entries(
            _har_entry('GET', H + '/page', 200, '<html>v1</html>'),
            _har_entry('GET', H + '/page', 304, ''))
        first, dup = self.nodes[H + '/page'], self.nodes[H + '/page#dup-2']
        self.assertEqual(first.resp_status, 200)
        self.assertEqual(first.resp_body, '<html>v1</html>')
        self.assertEqual(first.dup_index, 1)
        self.assertEqual(dup.resp_status, 304)
        self.assertEqual(dup.resp_body, '')
        self.assertEqual((dup.dup_of, dup.dup_index), (H + '/page', 2))
        self.assertEqual(dup.parent_url, first.parent_url)
        self.assert_no_leak(dup)

    def test_har_repeated_post_numbered(self):
        self.import_entries(
            _har_entry('GET', H + '/login', 200, '<form></form>'),
            _har_entry('POST', H + '/login', 302, '', req_body='u=a'),
            _har_entry('POST', H + '/login', 401, 'no', req_body='u=b'))
        key = self.app._proxy_graph_key(H + '/login', 'POST')
        self.assertNotIn('#dup', key)
        group = R.dup_group(self.nodes, key)
        self.assertEqual([n.dup_index for n in group], [1, 2])
        self.assertEqual([n.resp_status for n in group], [302, 401])
        self.assertEqual(self.nodes[H + '/login'].resp_body, '<form></form>')
        self.assertIsNone(self.nodes[H + '/login'].dup_index)

    def test_har_merge_onto_proxied_node(self):
        self.send(H + '/page', body=b'<html>live</html>')
        with unittest.mock.patch.object(R.messagebox, 'askyesnocancel',
                                        return_value=False):     # merge
            self.import_entries(_har_entry('GET', H + '/page', 304, ''))
        self.assertEqual(self.nodes[H + '/page'].resp_body,
                         '<html>live</html>')
        self.assertEqual(self.nodes[H + '/page#dup-2'].resp_status, 304)


# ─────────────────────────── tree (panels.py) ───────────────────────────
class TreeGroupTest(Base):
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
        self.send(H + '/', body=b'home')
        self.send(H + '/login', ref=H + '/')
        for b in (b'u=a', b'u=b', b'u=c'):
            self.send(H + '/login', method='POST', ref=H + '/login', dest=None,
                      req_body=b)
        self.send(H + '/other', ref=H + '/')
        self.k = H + '/login [POST]'
        self.gp._rebuild_tree()
        _root.update()

    def test_labels_numbered(self):
        self.build()
        lab = lambda k: R.GraphPanel._node_label(self.nodes[k])
        self.assertEqual(lab(self.k), 'POST login (1)')
        self.assertEqual(lab(self.k + '#dup-2'), 'POST login (2)')
        self.assertEqual(lab(self.k + '#dup-3'), 'POST login (3)')
        self.assertEqual(lab(H + '/other'), 'other')       # no group, no suffix
        txt = self.gp.tree.item(self.k + '#dup-2', 'text').strip()
        self.assertEqual(txt, 'POST login (2)')

    def test_get_dup_label(self):
        self.send(H + '/page')
        self.send(H + '/page', status=304, ctype=None, body=b'')
        lab = R.GraphPanel._node_label
        self.assertEqual(lab(self.nodes[H + '/page']), 'page (1)')
        self.assertEqual(lab(self.nodes[H + '/page#dup-2']), 'page (2)')

    def test_dups_adjacent_same_parent(self):
        self.build()
        t = self.gp.tree
        par = t.parent(self.k)
        self.assertEqual(par, H + '/login')
        kids = list(t.get_children(par))
        i = kids.index(self.k)
        self.assertEqual(kids[i:i + 3],
                         [self.k, self.k + '#dup-2', self.k + '#dup-3'])

    def test_dup_children_drawn_under_last(self):
        # A cluster's children hang off its LAST variant, so they render at the
        # bottom of the group (below every variant row).
        self.build()
        c = R.SiteNode(H + '/after', 'page', parent_url=self.k + '#dup-2')
        self.gp.add_node(c)
        self.gp._rebuild_tree()
        self.assertEqual(self.gp.tree.parent(H + '/after'), self.k + '#dup-3')

    def test_toggle_group_from_any_member(self):
        # The children hang off the LAST variant, so _toggle_group (from any
        # member) toggles that row's open state.
        self.build()
        c = R.SiteNode(H + '/welcome', 'page', parent_url=self.k)
        self.gp.add_node(c)
        self.gp._rebuild_tree()
        t = self.gp.tree
        holder = self.k + '#dup-3'
        t.item(holder, open=True)
        self.gp._toggle_group(self.k + '#dup-3')
        self.assertFalse(t.item(holder, 'open'))
        self.gp._toggle_group(self.k + '#dup-2')
        self.assertTrue(t.item(holder, 'open'))
        self.gp._toggle_group(self.k)
        self.assertFalse(t.item(holder, 'open'))

    def test_single_click_selects_without_toggling(self):
        # A single click on a dup row must SELECT only — never toggle the group.
        self.build()
        self.gp.add_node(R.SiteNode(H + '/welcome', 'page', parent_url=self.k))
        self.gp._rebuild_tree()
        t = self.gp.tree
        t.item(self.k, open=True)
        t.see(self.k + '#dup-2')
        _root.update()
        bbox = t.bbox(self.k + '#dup-2', '#0')
        self.assertTrue(bbox, 'dup row not visible')
        x, y, w, h = bbox
        ev = types.SimpleNamespace(x=x + w - 5, y=y + h // 2, widget=t)
        holder = self.k + '#dup-3'
        t.item(holder, open=True)
        self.gp._on_tree_click(ev)
        self.assertTrue(t.item(holder, 'open'), 'single click must not collapse')
        self.gp._on_tree_click(ev)
        self.assertTrue(t.item(holder, 'open'), 'single click must not toggle')

    def test_double_click_on_dup_row_toggles_group(self):
        # Double-click is now the expand/collapse gesture; it toggles the row the
        # children hang off (the last variant).
        self.build()
        self.gp.add_node(R.SiteNode(H + '/welcome', 'page', parent_url=self.k))
        self.gp._rebuild_tree()
        t = self.gp.tree
        holder = self.k + '#dup-3'
        t.item(holder, open=True)
        t.see(self.k + '#dup-2')
        _root.update()
        bbox = t.bbox(self.k + '#dup-2', '#0')
        self.assertTrue(bbox, 'dup row not visible')
        x, y, w, h = bbox
        ev = types.SimpleNamespace(x=x + w - 5, y=y + h // 2, widget=t)
        self.gp._on_tree_double(ev)
        self.assertFalse(t.item(holder, 'open'))
        self.gp._on_tree_double(ev)
        self.assertTrue(t.item(holder, 'open'))

    def test_inspector_shows_only_clicked(self):
        self.build()
        self.selected.clear()
        self.gp.tree.selection_set(self.k + '#dup-2')
        self.gp._on_tree_select()
        self.assertEqual(len(self.selected), 1)
        n = self.selected[0]
        self.assertEqual(n.url, self.k + '#dup-2')
        self.assertEqual(n.req_body, 'u=b')

    def test_tree_text_has_no_identity_suffix(self):
        self.build()
        self.assertNotIn('#dup', self.gp.tree.item(self.k + '#dup-3', 'text'))


if __name__ == '__main__':
    unittest.main()
