"""Export HAR (proxy.build_har): reverse of parse_har. The contract QA pins is
the round-trip parse_har(build_har(recs)) preserving the core fields —
method / url / status / headers / bodies / httpVersion — for both HTTP/1.1 and
HTTP/2, plus tolerance of build_har([]) and build_har(None).

build_har is pure (no I/O), so this drives it directly with proxy-shape record
dicts. httpVersion round-trips through the stored first-lines (req_head /
resp_head), which is where _har_http_version reads it back.
"""
import unittest

from _bootstrap import mitmagick

build_har = mitmagick.build_har
parse_har = mitmagick.parse_har


def _rec(method, url, status, reason, req_headers, resp_headers,
         req_body, resp_body, ver):
    # Build the first-lines the way the proxy stores them, so build_har can
    # recover httpVersion from them.
    from urllib.parse import urlparse
    pu = urlparse(url)
    path = (pu.path or '/') + (('?' + pu.query) if pu.query else '')
    req_head = '\n'.join(
        [f'{method} {path} {ver}', f'Host: {pu.netloc}']
        + [f'{k}: {v}' for k, v in req_headers.items()])
    resp_head = '\n'.join(
        [f'{ver} {status} {reason}']
        + [f'{k}: {v}' for k, v in resp_headers.items()])
    return {
        'method': method, 'url': url, 'status': status, 'reason': reason,
        'req_headers': dict(req_headers), 'resp_headers': dict(resp_headers),
        'req_body': req_body, 'resp_body': resp_body,
        'req_head': req_head, 'resp_head': resp_head,
    }


class RoundTrip(unittest.TestCase):
    def _roundtrip_one(self, ver):
        src = _rec(
            'POST', 'http://api.example.com/login?x=1', 200, 'OK',
            {'Content-Type': 'application/json', 'Accept': '*/*'},
            {'Content-Type': 'application/json', 'Server': 'nginx'},
            '{"u":"a"}', '{"ok":true}', ver)
        har = build_har([src])
        # it's a HAR 1.2 log
        self.assertEqual(har['log']['version'], '1.2')
        recs = parse_har(har)
        self.assertEqual(len(recs), 1)
        got = recs[0]
        self.assertEqual(got['method'], 'POST')
        self.assertEqual(got['url'], 'http://api.example.com/login?x=1')
        self.assertEqual(got['status'], 200)
        self.assertEqual(got['reason'], 'OK')
        self.assertEqual(got['req_body'], '{"u":"a"}')
        self.assertEqual(got['resp_body'], '{"ok":true}')
        self.assertEqual(got['req_headers']['Content-Type'], 'application/json')
        self.assertEqual(got['resp_headers']['Server'], 'nginx')
        # httpVersion survives the round-trip (it's written into the HAR entry
        # and recovered into the reconstructed first-lines).
        entry = har['log']['entries'][0]
        self.assertEqual(entry['request']['httpVersion'], ver)
        self.assertEqual(entry['response']['httpVersion'], ver)
        self.assertTrue(got['req_head'].splitlines()[0].endswith(ver))
        self.assertTrue(got['resp_head'].splitlines()[0].startswith(ver))

    def test_roundtrip_http11(self):
        self._roundtrip_one('HTTP/1.1')

    def test_roundtrip_http2(self):
        self._roundtrip_one('HTTP/2')

    def test_multiple_entries_preserved(self):
        recs_in = [
            _rec('GET', 'http://a.test/', 200, 'OK', {}, {}, '', 'hi',
                 'HTTP/1.1'),
            _rec('DELETE', 'http://b.test/x', 404, 'Not Found',
                 {'X-Req': '1'}, {'X-Resp': '2'}, '', '', 'HTTP/2'),
        ]
        recs = parse_har(build_har(recs_in))
        self.assertEqual([r['method'] for r in recs], ['GET', 'DELETE'])
        self.assertEqual([r['status'] for r in recs], [200, 404])
        self.assertEqual(recs[1]['req_headers']['X-Req'], '1')
        # unique int ids assigned by parse_har
        ids = [r['id'] for r in recs]
        self.assertEqual(len(set(ids)), 2)
        self.assertTrue(all(isinstance(i, int) for i in ids))


class Tolerance(unittest.TestCase):
    def test_empty_list(self):
        har = build_har([])
        self.assertEqual(har['log']['entries'], [])
        self.assertEqual(parse_har(har), [])

    def test_none(self):
        har = build_har(None)
        self.assertEqual(har['log']['entries'], [])
        self.assertEqual(parse_har(har), [])

    def test_missing_fields_tolerated(self):
        # a near-empty record must not raise and must yield a usable entry
        har = build_har([{'url': 'http://x.test/'}])
        entry = har['log']['entries'][0]
        self.assertEqual(entry['request']['method'], 'GET')
        self.assertEqual(entry['request']['url'], 'http://x.test/')
        self.assertEqual(entry['response']['status'], 0)
        # parse_har maps status 0 back to None
        self.assertIsNone(parse_har(har)[0]['status'])

    def test_app_version_in_creator(self):
        har = build_har([], app_version='9.9')
        self.assertEqual(har['log']['creator']['version'], '9.9')


if __name__ == '__main__':
    unittest.main()
