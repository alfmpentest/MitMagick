"""Open-in-Browser cookie seed: the controller injects an opened node's saved
cookies into browser requests to that host, so an authenticated node opens to
its real page instead of a login redirect.

No network: InterceptProxy(port=0) builds the controller only; ProxyFlow is
built directly and run through apply_cookie_seed.
"""
import unittest

from _bootstrap import mitmagick as R

InterceptProxy = R.InterceptProxy
ProxyFlow = R.ProxyFlow


def flow(host='ex.com', headers=None):
    return ProxyFlow('GET', 'https', host, 443, '/my-account?id=carlos',
                     dict(headers or {'Host': host}), b'')


def cookie_of(fl):
    k = next((k for k in fl.req_headers if k.lower() == 'cookie'), None)
    return fl.req_headers.get(k, '') if k else None


class ParseCookie(unittest.TestCase):
    def test_parse_order_and_trim(self):
        self.assertEqual(R._parse_cookie_header(' a=1;  b = 2 ;c=3'),
                         {'a': '1', 'b': '2', 'c': '3'})

    def test_parse_skips_blank_and_malformed(self):
        self.assertEqual(R._parse_cookie_header('a=1; ; junk; =x; b=2'),
                         {'a': '1', 'b': '2'})

    def test_parse_empty(self):
        self.assertEqual(R._parse_cookie_header(''), {})
        self.assertEqual(R._parse_cookie_header(None), {})


class CookieSeed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.px = InterceptProxy(port=0, on_status=lambda m: None)

    def setUp(self):
        self.px.clear_cookie_seeds()

    def test_no_seed_is_a_noop(self):
        f = flow(headers={'Host': 'ex.com', 'Cookie': 'a=1'})
        self.px.apply_cookie_seed(f)
        self.assertEqual(cookie_of(f), 'a=1')

    def test_seed_injected_when_request_has_no_cookie(self):
        self.px.set_cookie_seed('ex.com', 'stay-logged-in=ABC123')
        f = flow()
        self.px.apply_cookie_seed(f)
        self.assertEqual(cookie_of(f), 'stay-logged-in=ABC123')

    def test_node_cookies_win_and_others_kept(self):
        self.px.set_cookie_seed('ex.com', 'stay-logged-in=NODE; session=NODE')
        f = flow(headers={'Host': 'ex.com', 'Cookie': 'session=BROWSER; theme=dark'})
        self.px.apply_cookie_seed(f)
        got = R._parse_cookie_header(cookie_of(f))
        self.assertEqual(got['session'], 'NODE')          # node wins
        self.assertEqual(got['stay-logged-in'], 'NODE')   # added
        self.assertEqual(got['theme'], 'dark')            # browser's other kept

    def test_host_match_is_case_insensitive_and_scoped(self):
        self.px.set_cookie_seed('EX.com', 'k=v')
        f = flow(host='EX.COM')
        self.px.apply_cookie_seed(f)
        self.assertEqual(cookie_of(f), 'k=v')
        other = flow(host='other.com')
        self.px.apply_cookie_seed(other)
        self.assertIsNone(cookie_of(other))               # different host untouched

    def test_empty_cookie_clears_the_seed(self):
        self.px.set_cookie_seed('ex.com', 'k=v')
        self.px.set_cookie_seed('ex.com', '')             # node has no cookies
        f = flow()
        self.px.apply_cookie_seed(f)
        self.assertIsNone(cookie_of(f))

    def test_case_insensitive_existing_cookie_header_is_reused(self):
        self.px.set_cookie_seed('ex.com', 'k=v')
        f = flow(headers={'Host': 'ex.com', 'cookie': 'a=1'})   # lowercase key
        self.px.apply_cookie_seed(f)
        # merged in place, no duplicate Cookie header created
        cookie_keys = [k for k in f.req_headers if k.lower() == 'cookie']
        self.assertEqual(len(cookie_keys), 1)
        self.assertEqual(R._parse_cookie_header(cookie_of(f)), {'a': '1', 'k': 'v'})


if __name__ == '__main__':
    unittest.main()
