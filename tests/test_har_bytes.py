"""HAR export/import keeps body bytes exactly (build_har → JSON → parse_har):
valid UTF-8 travels as text, anything else as base64 (response content per HAR
1.2; postData via 'encoding' + the '_encoding' extension). Records' req_raw /
resp_raw are the source when present, and an import rebuilds them."""
import gzip
import json
import unittest

from _bootstrap import mitmagick as R


def rec(req_body='', req_headers=None, resp_body='', resp_headers=None, **raw):
    r = {'method': 'POST' if (req_body or raw.get('req_raw')) else 'GET',
         'url': 'https://h.test/x', 'status': 200, 'reason': 'OK',
         'req_headers': req_headers or {}, 'resp_headers': resp_headers or {},
         'req_body': req_body, 'resp_body': resp_body}
    r.update(raw)
    return r


def exact(r, side):
    """A record's exact body bytes, as consumers read them."""
    return r.get(side + '_raw') or r[side + '_body'].encode('utf-8')


def roundtrip(r):
    har = R.build_har([r])
    return har['log']['entries'][0], R.parse_har(json.dumps(har))[0]


class HarBytesTest(unittest.TestCase):
    def test_utf8_text_stays_plain_text(self):
        e, back = roundtrip(rec('{"a": "é"}', resp_body='<p>ok ©</p>'))
        self.assertNotIn('encoding', e['request']['postData'])
        self.assertNotIn('encoding', e['response']['content'])
        self.assertEqual((back['req_body'], back['resp_body']),
                         ('{"a": "é"}', '<p>ok ©</p>'))
        self.assertNotIn('req_raw', back)

    def test_latin1_and_binary_bodies_roundtrip_exact(self):
        latin = '<p>café ©</p>'.encode('latin-1')
        blob = bytes(range(256))
        e, back = roundtrip(rec(
            req_raw=blob, req_body=blob.decode('utf-8', 'replace'),
            req_headers={'Content-Type': 'application/octet-stream'},
            resp_raw=latin, resp_body=latin.decode('utf-8', 'replace'),
            resp_headers={'Content-Type': 'text/html; charset=iso-8859-1'}))
        post = e['request']['postData']
        self.assertEqual((post['encoding'], post['_encoding']),
                         ('base64', 'base64'))
        self.assertEqual(e['response']['content']['encoding'], 'base64')
        self.assertEqual((back['req_raw'], back['resp_raw']), (blob, latin))
        self.assertEqual((back['req_size'], back['resp_size']), (256, len(latin)))

    def test_gzip_request_keeps_wire_bytes_consistent_with_headers(self):
        raw = gzip.compress(b'{"telemetry": 1}')
        hdrs = {'Content-Encoding': 'gzip', 'Content-Type': 'application/json'}
        e, back = roundtrip(rec('{"telemetry": 1}', hdrs, req_raw=raw))
        self.assertEqual(back['req_raw'], raw)
        self.assertEqual(back['req_body'], '{"telemetry": 1}')   # decoded view

    def test_crlf_text_body_exact_via_raw(self):
        raw = b'a=1\r\nb=2\r\n'
        e, back = roundtrip(rec('a=1\nb=2\n', req_raw=raw))
        self.assertEqual(e['request']['postData']['text'], raw.decode())
        self.assertEqual(exact(back, 'req'), raw)

    def test_media_resp_bytes_still_base64(self):
        png = b'\x89PNG\r\n\x1a\n' + bytes(32)
        e, back = roundtrip(rec(resp_body='', resp_bytes=png,
                                resp_headers={'Content-Type': 'image/png'}))
        self.assertEqual(e['response']['content']['encoding'], 'base64')
        self.assertEqual(back['resp_bytes'], png)

    def test_foreign_har_postdata_extension_only(self):
        har = {'log': {'entries': [{
            'request': {'method': 'POST', 'url': 'https://h.test/',
                        'postData': {'mimeType': 'application/octet-stream',
                                     'text': 'AAEC', '_encoding': 'base64'}},
            'response': {'status': 200, 'content': {'text': 'ok'}}}]}}
        self.assertEqual(exact(R.parse_har(har)[0], 'req'), b'\x00\x01\x02')


if __name__ == '__main__':
    unittest.main()
