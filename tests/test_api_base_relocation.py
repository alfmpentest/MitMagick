"""Post-crawl API-base relocation (`scan._relocate_mined_bases`) must be able to
relocate JS-mined relative API paths onto a CROSS-HOST base learned from a
full-URL `baseURL` literal (e.g. axios.create({ baseURL:
'https://api.example.com/v1' }) while crawling app.example.com) — not only onto
the page host — while NEVER emitting a target that is out of scope.

Two things are exercised:
  1. base LEARNING: `_learn_api_base_literal` captures a leading-'/' path-only
     base into `api_base_hints` (unchanged) AND a full cross-host URL into
     `api_base_urls` as (scheme, host, prefix).
  2. the RELOCATION pass: a same-registrable cross-host base relocates onto that
     host+prefix; a path-only base still relocates onto the page host; an
     out-of-scope base host is rejected (no out-of-scope URL is ever emitted).

The scope gate reused is `_host_in_scope`, which with no scope pattern set falls
back to `_same_site` (registrable-domain match), exactly what the crawl uses to
decide api.example.com and app.example.com are the same site.
"""
import unittest

from _bootstrap import mitmagick as R

PARENT = 'https://app.example.com/'
DOMAIN = 'app.example.com'
BASE_ROOT = 'https://app.example.com/'


def _scan():
    return R.scan(on_node=lambda n: None, on_status=lambda *a: None)


def _prime(sc):
    """A scanner ready for the relocation pass: running, same-registrable scope
    (no scope glob → _host_in_scope == _same_site over example.com), and an
    _emit_spec_endpoint stub that records the URLs it would emit instead of
    probing the network."""
    sc.running = True
    sc.base_domain = 'example.com'   # app.* and api.* share this registrable
    sc._scope_re = None              # → _host_in_scope falls back to _same_site
    sc._mined_rel = {}
    sc.api_base_hints = set()
    sc.api_base_urls = set()
    emitted = []

    def _emit(rec):
        emitted.append(rec['url'])
        return object()              # non-None → counts as relocated

    sc._emit_spec_endpoint = _emit
    return emitted


class LearnFullUrlBaseTest(unittest.TestCase):
    def test_full_url_base_parsed_to_scheme_host_prefix(self):
        sc = _scan()
        sc.api_base_hints = set()
        sc.api_base_urls = set()
        sc._learn_api_base_literal(
            "const api = axios.create({ baseURL: 'https://api.example.com/v1' })")
        self.assertIn(('https', 'api.example.com', '/v1'), sc.api_base_urls)
        # No bogus path-only hint from a full URL.
        self.assertEqual(sc.api_base_hints, set())

    def test_path_only_base_still_learned_as_before(self):
        sc = _scan()
        sc.api_base_hints = set()
        sc.api_base_urls = set()
        sc._learn_api_base_literal("baseURL: '/api/v1'")
        self.assertIn('/api/v1', sc.api_base_hints)
        self.assertEqual(sc.api_base_urls, set())

    def test_full_url_base_without_prefix_has_empty_prefix(self):
        sc = _scan()
        sc.api_base_hints = set()
        sc.api_base_urls = set()
        sc._learn_api_base_literal('baseUrl = "https://api.example.com"')
        self.assertIn(('https', 'api.example.com', ''), sc.api_base_urls)


class CrossHostRelocationTest(unittest.TestCase):
    def test_same_registrable_cross_host_base_relocates_to_that_host(self):
        sc = _scan()
        emitted = _prime(sc)
        sc.api_base_urls = {('https', 'api.example.com', '/v1')}
        sc._mined_rel = {'/orders': {'method': 'GET', 'params': {}}}
        n = sc._relocate_mined_bases(DOMAIN, PARENT, BASE_ROOT)
        self.assertEqual(n, 1)
        self.assertIn('https://api.example.com/v1/orders', emitted)
        # Never the page host for a cross-host base.
        self.assertNotIn('https://app.example.com/v1/orders', emitted)
        self.assertNotIn('https://app.example.com/orders', emitted)

    def test_path_only_base_relocates_onto_page_host(self):
        sc = _scan()
        emitted = _prime(sc)
        sc.api_base_hints = {'/api/v1'}
        sc._mined_rel = {'/orders': {'method': 'GET', 'params': {}}}
        n = sc._relocate_mined_bases(DOMAIN, PARENT, BASE_ROOT)
        self.assertEqual(n, 1)
        self.assertIn('https://app.example.com/api/v1/orders', emitted)
        # No cross-host target invented for a path-only base.
        self.assertTrue(all(u.startswith('https://app.example.com/')
                            for u in emitted))

    def test_out_of_scope_base_host_is_rejected(self):
        sc = _scan()
        emitted = _prime(sc)
        sc.api_base_urls = {('https', 'evil.com', '/v1')}
        sc._mined_rel = {'/orders': {'method': 'GET', 'params': {}}}
        n = sc._relocate_mined_bases(DOMAIN, PARENT, BASE_ROOT)
        self.assertEqual(n, 0)
        self.assertEqual(emitted, [])
        # Categorically: nothing off the registrable domain was emitted.
        self.assertFalse(any('evil.com' in u for u in emitted))

    def test_in_and_out_of_scope_mixed_only_in_scope_emitted(self):
        sc = _scan()
        emitted = _prime(sc)
        sc.api_base_urls = {
            ('https', 'api.example.com', '/v1'),
            ('https', 'evil.com', '/v1'),
        }
        sc._mined_rel = {'/orders': {'method': 'GET', 'params': {}}}
        n = sc._relocate_mined_bases(DOMAIN, PARENT, BASE_ROOT)
        self.assertEqual(n, 1)
        self.assertEqual(emitted, ['https://api.example.com/v1/orders'])
        self.assertFalse(any('evil.com' in u for u in emitted))

    def test_scope_glob_gates_cross_host_base(self):
        # With an explicit scope glob, _host_in_scope uses the glob, not the
        # registrable fallback — a cross-host base outside the glob is rejected
        # even though it shares the registrable domain.
        sc = _scan()
        emitted = _prime(sc)
        sc._scope_re = R._compile_scope_pattern('https://app.example.com/*')
        sc.api_base_urls = {('https', 'api.example.com', '/v1')}
        sc._mined_rel = {'/orders': {'method': 'GET', 'params': {}}}
        n = sc._relocate_mined_bases(DOMAIN, PARENT, BASE_ROOT)
        self.assertEqual(n, 0)
        self.assertEqual(emitted, [])


if __name__ == '__main__':
    unittest.main()
