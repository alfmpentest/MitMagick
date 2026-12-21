"""Guard: a non-GET proxied node is keyed `url [METHOD]` (node.url), with the
real URL in node.req_url. Anything that builds or sends a request from a node
must use req_url — never the composite key, or ' [POST]' leaks into the wire
URL, the whitelist and the destructive-path checks.

Covered paths:
- Set Shell under a POST node (app._create_shell_node → _resolve_shell_url, and
  the shell terminal's WebShellDialog._resolve_url);
- the scanner's auto-probe of an unsent non-GET endpoint (_maybe_probe_post →
  whitelist / _is_destructive_send / _interaction_allowed / _replay).
"""
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

H = 'https://shop.test'


def post_node(path, **kw):
    n = R.SiteNode(H + path + ' [POST]', kw.pop('node_type', 'endpoint'),
                   parent_url=H + '/')
    n.req_method = 'POST'
    n.req_url = H + path
    for k, v in kw.items():
        setattr(n, k, v)
    return n


class WireUrlTest(unittest.TestCase):
    """SiteNode.wire_url is the single entry point for "the real URL"."""

    def test_composite_key_resolves_to_req_url(self):
        n = post_node('/login')
        self.assertEqual(n.url, H + '/login [POST]')
        self.assertEqual(n.wire_url, H + '/login')

    def test_plain_node_falls_back_to_url(self):
        self.assertEqual(R.SiteNode(H + '/a', 'page').wire_url, H + '/a')


@unittest.skipIf(_root is None, 'no display for Tk')
class ShellUnderPostNodeTest(unittest.TestCase):
    def setUp(self):
        self.frame = tk.Frame(_root)
        self.gp = R.GraphPanel(self.frame, on_select=lambda n: None)
        self.app = types.SimpleNamespace(
            graph_panel=self.gp, _status=lambda m: None,
            count_var=types.SimpleNamespace(set=lambda v: None))
        self.app._create_shell_node = R.app._create_shell_node.__get__(self.app)

    def tearDown(self):
        self.frame.destroy()
        self.gp = self.frame = self.app = None
        settle()

    def test_shell_url_built_from_req_url(self):
        parent = post_node('/upload', node_type='page')
        self.gp.add_node(R.SiteNode(H + '/', 'page'))
        self.gp.add_node(parent)
        self.app._create_shell_node(parent, 'shell.php', 'cmd')
        shells = [n for n in self.gp.nodes.values() if n.node_type == 'shell']
        self.assertEqual(len(shells), 1)
        shell = shells[0]
        self.assertNotIn('[POST]', shell.url)
        self.assertEqual(shell.url, H + '/upload/shell.php')
        self.assertEqual(shell.parent_url, parent.url)   # nests under the POST
        self.assertEqual(R.WebShellDialog._resolve_url(shell),
                         H + '/upload/shell.php')


class ScannerProbeCompositeKeyTest(unittest.TestCase):
    def test_probe_uses_req_url_everywhere(self):
        sc = R.scan(on_node=lambda n: None, on_status=lambda *a: None)
        node = post_node('/api/search', probe_state='unsent',
                         req_body='{"q": ""}',
                         content_type='application/json')
        seen = []

        def spy(name, ret):
            def f(*a, **kw):
                seen.append((name, next(x for x in a if isinstance(x, str))))
                return ret
            return f

        def replay(n, method, url, body='', ct='', extra_headers=None):
            seen.append(('_replay', url))
            n.resp_status, n.resp_body = 200, '{"items": []}'

        wl = mock.Mock(enabled=True)
        wl.is_explicit.side_effect = spy('whitelist.is_explicit', False)
        wl.allows.side_effect = spy('whitelist.allows', True)
        wl.add.side_effect = spy('whitelist.add', False)
        sc.whitelist = wl
        sc._replay = replay
        sc._is_destructive_send = spy('_is_destructive_send', False)
        sc._maybe_probe_post(node)

        names = {n for n, _ in seen}
        for required in ('whitelist.is_explicit', '_is_destructive_send',
                         'whitelist.allows', '_replay'):
            self.assertIn(required, names, 'probe path changed: %s not reached'
                          % required)
        for name, url in seen:
            self.assertEqual(url, H + '/api/search', name)


if __name__ == '__main__':
    unittest.main()
