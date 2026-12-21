"""Byte-faithful body boxes: every body byte is shown 1 byte → 1 char (Tk's
Text used to cut at the first NUL — an image/webp showed as 'RIFF' + 2 chars),
copy/read give the original bytes back, and the Repeater send path keeps a
binary body byte-exact."""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()
ALL = bytes(range(256)) * 4 + b'\r\n\x00\x00RIFF'


class PureMapping(unittest.TestCase):
    def test_round_trip_every_byte(self):
        text, binary = R.body_text(ALL)
        self.assertTrue(binary)
        self.assertEqual(len(text), len(ALL))
        shown = R.body_pictures(text)
        self.assertEqual(len(shown), len(ALL))
        self.assertNotIn('\x00', shown)
        self.assertEqual(R.body_bytes(R.body_unpictures(shown), True), ALL)

    def test_utf8_is_text(self):
        data = 'héllo ✓ {"a": 1}'.encode()
        text, binary = R.body_text(data)
        self.assertFalse(binary)
        self.assertEqual(R.body_bytes(text, False), data)

    def test_declared_charset_text(self):
        ct = 'text/html; charset=windows-1252'
        data = 'olá'.encode('cp1252')
        text, binary = R.body_text(data, ct)
        self.assertEqual((text, binary), ('olá', False))
        self.assertEqual(R.body_bytes(text, False, ct), data)

    def test_binary_edit_beyond_latin1(self):
        self.assertEqual(R.body_bytes('a\xff✓', True), b'a\xff' + '✓'.encode())


class RawSend(unittest.TestCase):
    def test_body_taken_verbatim(self):
        raw = 'POST /x HTTP/1.1\r\nHost: h\r\n\r\na\r\nb\x00c\n'
        _m, _u, _h, body = R.parse_raw_request(raw, 'http://h')
        self.assertEqual(body, 'a\r\nb\x00c')

    @unittest.skipUnless(R.REQUESTS_AVAILABLE, 'requests not installed')
    def test_pictured_body_sent_byte_exact(self):
        data = b'\x1f\x8b\x08\x00\xff\x00\r\nzz'
        shown = R.body_pictures(R.body_text(data)[0])
        raw = 'POST /x HTTP/1.1\nHost: h\n\n' + shown + '\n'
        with mock.patch.object(R.requests.Session, 'request',
                               side_effect=RuntimeError('stop')) as req:
            R.send_raw_request(raw, 'http://h')
        self.assertEqual(req.call_args.kwargs['data'], data)

    def test_format_raw_response_binary(self):
        r = mock.Mock(status_code=200, reason='OK', content=ALL,
                      headers={'Content-Type': 'image/webp'})
        out = R.format_raw_response(r)
        self.assertTrue(out.endswith(ALL.decode('latin-1')))


@unittest.skipIf(_root is None, 'no display')
class BoxRoundTrip(unittest.TestCase):
    def setUp(self):
        self.frame = R.tk.Frame(_root)
        self.frame.pack()
        self.head = R.Text95(self.frame)
        self.head.pack()
        self.txt = R.Text95(self.frame)
        self.txt.pack(side='left')
        R.attach_syntax(self.head, 'head')
        R.attach_syntax(self.txt, 'body', head=self.head)

    def tearDown(self):
        self.frame.destroy()
        settle()

    def test_set_content_nul_not_truncated(self):
        self.txt.set_content('RIFF\x00\x00WEBP')
        self.assertEqual(self.txt.get('1.0', 'end-1c'), 'RIFF␀␀WEBP')

    def test_fill_body_binary(self):
        self.head.set_content('HTTP/1.1 200 OK\nContent-Type: image/webp\n')
        R.fill_body(self.txt, ALL, {'Content-Type': 'image/webp'})
        _root.update()
        self.assertEqual(len(self.txt.get('1.0', 'end-1c')), len(ALL))
        self.assertEqual(R.read_body(self.txt), ALL)
        self.assertIn('binary', R.body_note(self.txt))

    def test_copy_restores_bytes_except_nul(self):
        R.fill_body(self.txt, ALL, {})
        self.txt.tag_add('sel', '1.0', 'end-1c')
        self.txt.event_generate('<<Copy>>')
        self.assertEqual(_root.clipboard_get(),
                         ALL.decode('latin-1').replace('\x00', '␀'))

    def test_text_fallback_and_plain_set_content_resets(self):
        R.fill_body(self.txt, None, {}, text='plain')
        self.assertEqual(R.read_body(self.txt), b'plain')
        R.fill_body(self.txt, b'\x00\x01', {})
        self.txt.set_content('other')
        self.assertEqual(R.read_body(self.txt), b'other')

    def test_display_cap_keeps_exact_bytes(self):
        big = b'\x00' * (R.BODY_DISPLAY_MAX + 10)
        R.fill_body(self.txt, big, {})
        shown = self.txt.get('1.0', 'end-1c')
        self.assertEqual(shown[:R.BODY_DISPLAY_MAX], '\u2400' * R.BODY_DISPLAY_MAX)
        self.assertIn('[… showing first', shown[R.BODY_DISPLAY_MAX:])   # visible cut
        self.assertIn('showing first', R.body_note(self.txt))
        self.assertEqual(R.read_body(self.txt), big)


if __name__ == '__main__':
    unittest.main()
