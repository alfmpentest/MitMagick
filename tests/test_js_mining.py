"""The JS endpoint miner (`scan._endpoints_from_text`) must recover API paths
from modern call shapes its leading-h/-slash URL regex cannot anchor on:

- a template literal that OPENS with an interpolation
  (`${API_BASE}/users/search`, `${baseURL}/api/v1/orders?page=${p}`), and
- a bare-relative API string ('api/v2/users'),

while NOT turning arbitrary interpolated/relative text into endpoints. Interior
`${…}` interpolations (including in the '/'-anchored strings the old regex DID
capture, e.g. `/api/users/${id}`) must be normalised to a real placeholder
segment so the mined path is a valid, fetchable URL rather than carrying a
literal '${id}'. Recovered paths flow through the SAME _looks_like_endpoint
gate and _mined_rel stash as the existing pass (base relocation relies on it).
"""
import unittest

from _bootstrap import mitmagick as R

BASE = 'https://app.test/'
DOMAIN = 'app.test'


def _scan():
    # No scope pattern + empty base_domain → _host_in_scope is permissive, so
    # the miner's scope gate doesn't drop our same-host paths in the test.
    return R.scan(on_node=lambda n: None, on_status=lambda *a: None)


class TemplateLiteralMiningTest(unittest.TestCase):
    def test_leading_interpolation_recovers_path(self):
        sc = _scan()
        out = sc._endpoints_from_text(
            'fetch(`${API_BASE}/users/search`)', BASE, DOMAIN,
            from_source=True)
        self.assertIn('https://app.test/users/search', out)
        # Stashed root-relative so post-crawl base relocation can re-emit it.
        self.assertIn('/users/search', sc._mined_rel)

    def test_leading_interpolation_with_query_drops_query(self):
        sc = _scan()
        out = sc._endpoints_from_text(
            'axios.get(`${baseURL}/api/v1/orders?page=${p}`)', BASE, DOMAIN,
            from_source=True)
        self.assertIn('https://app.test/api/v1/orders', out)
        # The all-interpolation query is dropped, not carried as '?page=${p}'.
        self.assertNotIn('?', ''.join(out))

    def test_bare_relative_api_string_recovers_path(self):
        sc = _scan()
        out = sc._endpoints_from_text(
            "fetch('api/v2/users')", BASE, DOMAIN, from_source=True)
        self.assertIn('https://app.test/api/v2/users', out)
        self.assertIn('/api/v2/users', sc._mined_rel)

    def test_interior_interpolation_normalised_to_placeholder(self):
        # '/'-anchored template: the old regex captured it but kept '${id}';
        # it must now be a valid fetchable segment.
        sc = _scan()
        out = sc._endpoints_from_text(
            'fetch(`/api/users/${id}/orders`)', BASE, DOMAIN, from_source=True)
        self.assertIn('https://app.test/api/users/1/orders', out)
        self.assertNotIn('${', ''.join(out))

    def test_post_hint_tags_recovered_endpoint_as_post(self):
        # Method inference (_method_for) is shared with the main pass.
        sc = _scan()
        out = sc._endpoints_from_text(
            'axios.post(`${API_BASE}/api/v1/orders`, body)', BASE, DOMAIN,
            from_source=True)
        self.assertEqual(out.get('https://app.test/api/v1/orders'), 'POST')


class OverCaptureGuardTest(unittest.TestCase):
    def test_non_api_template_path_rejected(self):
        # Content-y path with no API hint / id segment must NOT be accepted.
        sc = _scan()
        out = sc._endpoints_from_text(
            'const u = `${x}/not-an-api/thing`', BASE, DOMAIN, from_source=True)
        self.assertEqual(out, {})
        self.assertEqual(sc._mined_rel, {})

    def test_content_type_string_not_mistaken_for_endpoint(self):
        # 'application/json' contains the '/json' hint substring but is not a
        # bare-relative API token — it must be rejected.
        sc = _scan()
        out = sc._endpoints_from_text(
            "fetch(u, {headers: {'Content-Type': 'application/json'}})",
            BASE, DOMAIN, from_source=True)
        self.assertNotIn('https://app.test/application/json', out)

    def test_arbitrary_relative_string_rejected(self):
        # A relative string that isn't an API token is not recovered.
        sc = _scan()
        out = sc._endpoints_from_text(
            "import('components/widget')", BASE, DOMAIN, from_source=True)
        self.assertEqual(out, {})


if __name__ == '__main__':
    unittest.main()
