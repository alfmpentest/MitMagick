"""send_raw_request narrows Accept-Encoding to the codings requests can decode
(a request copied from a browser with `br, zstd` must not come back as
compressed junk). Uses proxy.py's _narrow_accept_encoding via the shared
namespace; requests Session.request is mocked — no network (toggle-agnostic)."""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R


@unittest.skipUnless(R.REQUESTS_AVAILABLE, "requests not installed")
class RawSendAcceptEncoding(unittest.TestCase):
    def _sent_headers(self, accept_encoding):
        raw = ('GET /x HTTP/1.1\nHost: example.test\n'
               'Accept-Encoding: %s\n\n' % accept_encoding)
        with mock.patch.object(R.requests.Session, 'request',
                               side_effect=RuntimeError('stop')) as req:
            R.send_raw_request(raw, 'http://example.test')
        return req.call_args.kwargs['headers']

    def _ae(self, headers):
        return next(v for k, v in headers.items()
                    if k.lower() == 'accept-encoding')

    def test_undecodable_codings_dropped(self):
        ae = self._ae(self._sent_headers('gzip, deflate, br, zstd'))
        codings = [t.strip() for t in ae.split(',')]
        self.assertTrue(set(codings) <= R._DECODABLE | {'identity'}, ae)
        self.assertIn('gzip', codings)
        for c in ('gzip', 'deflate'):
            if c in R._DECODABLE:
                self.assertIn(c, codings)

    def test_only_undecodable_becomes_identity(self):
        if 'br' in R._DECODABLE and 'zstd' in R._DECODABLE:
            self.skipTest('brotli + zstandard installed')
        ae = self._ae(self._sent_headers(
            ', '.join(c for c in ('br', 'zstd') if c not in R._DECODABLE)))
        self.assertEqual(ae, 'identity')


@unittest.skipUnless(R.REQUESTS_AVAILABLE, "requests not installed")
class RawSendContentEncoding(unittest.TestCase):
    """A Repeater body under `Content-Encoding: gzip` is re-compressed when it is
    the decoded plaintext, and sent byte-exact when it is still compressed."""
    def _sent(self, body_text):
        raw = ('POST /x HTTP/1.1\nHost: h\nContent-Type: application/json\n'
               'Content-Encoding: gzip\nContent-Length: 999\n\n' + body_text + '\n')
        with mock.patch.object(R.requests.Session, 'request',
                               side_effect=RuntimeError('stop')) as req:
            R.send_raw_request(raw, 'http://h')
        kw = req.call_args.kwargs
        self.assertFalse(any(k.lower() == 'content-length' for k in kw['headers']))
        return kw['data']

    def test_decoded_plaintext_is_regzipped(self):
        import gzip
        text = '{"payload": "telemetry ✓ é"}'
        sent = self._sent(text)
        self.assertEqual(gzip.decompress(sent), text.encode('utf-8'))

    def test_still_compressed_body_sent_byte_exact(self):
        import gzip
        wire = gzip.compress(b'{"a": 1}')
        shown = R.body_pictures(R.body_text(wire)[0])
        self.assertEqual(self._sent(shown), wire)

    def test_unencodable_coding_sent_as_typed(self):
        raw = ('POST /x HTTP/1.1\nHost: h\nContent-Encoding: x-unknown\n\nabc\n')
        with mock.patch.object(R.requests.Session, 'request',
                               side_effect=RuntimeError('stop')) as req:
            R.send_raw_request(raw, 'http://h')
        self.assertEqual(req.call_args.kwargs['data'], b'abc')


if __name__ == '__main__':
    unittest.main()
