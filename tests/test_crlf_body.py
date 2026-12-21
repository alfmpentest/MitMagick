"""crlf_body_bytes: the 'Send body as CRLF' toggle is the SOLE control over a
request/response body's line endings. OFF → the body is sent byte-faithfully
(a Tk box hands LF-only text back, a captured body keeps its recorded endings);
ON → every lone '\\n' is promoted to '\\r\\n'. Nothing — not even
multipart/form-data — is rewritten behind the user's back, so hand-crafting a
multipart upload with CRLF boundaries means ticking the toggle on.

This is the single chokepoint both send paths use: send_raw_request (Repeater /
Fuzzer) and the proxy's interactive + replacer intercept edits. Pure function,
no Tk.
"""
import unittest

from _bootstrap import mitmagick as R

MULTIPART = {'Content-Type':
             'multipart/form-data; boundary=----gecko97f8554984'}
WEBSHELL_LF = (
    b'------gecko97f8554984\n'
    b'Content-Disposition: form-data; name="fileToUpload";'
    b' filename="shell.php"\n'
    b'Content-Type: application/x-php\n'
    b'\n'
    b"<?php system($_GET['cmd']); ?>\n"
    b'------gecko97f8554984--\n')


class CrlfBodyBytesTest(unittest.TestCase):
    def test_off_is_byte_faithful_even_for_multipart(self):
        # The toggle governs multipart too: OFF ships the body exactly as given,
        # so the user is free to set the endings (no automatic promotion).
        self.assertEqual(R.crlf_body_bytes(WEBSHELL_LF, MULTIPART, force=False),
                         WEBSHELL_LF)

    def test_on_promotes_multipart_lone_lf_to_crlf(self):
        out = R.crlf_body_bytes(WEBSHELL_LF, MULTIPART, force=True)
        self.assertNotIn(b'\n', out.replace(b'\r\n', b''))   # no lone LF left
        self.assertIn(b'------gecko97f8554984\r\n', out)
        self.assertIn(b'Content-Type: application/x-php\r\n\r\n', out)
        self.assertIn(b"<?php system($_GET['cmd']); ?>\r\n", out)
        # every LF gained exactly one CR.
        self.assertEqual(len(out), len(WEBSHELL_LF) + WEBSHELL_LF.count(b'\n'))

    def test_idempotent_no_doubled_cr(self):
        once = R.crlf_body_bytes(WEBSHELL_LF, MULTIPART, force=True)
        twice = R.crlf_body_bytes(once, MULTIPART, force=True)
        self.assertEqual(once, twice)
        self.assertNotIn(b'\r\r', twice)

    def test_already_crlf_unchanged_on(self):
        crlf = WEBSHELL_LF.replace(b'\n', b'\r\n')
        self.assertEqual(R.crlf_body_bytes(crlf, MULTIPART, force=True), crlf)

    def test_off_preserves_captured_crlf_byte_faithfully(self):
        # OFF is a no-op: a request replayed from a capture keeps its original
        # CRLF so Repeater/Fuzzer/Proxy send it byte-for-byte.
        self.assertEqual(R.crlf_body_bytes(b'a\r\nb\r\nc', {}, force=False),
                         b'a\r\nb\r\nc')

    def test_off_keeps_lf_body_as_lf(self):
        self.assertEqual(R.crlf_body_bytes(b'a\nb\nc', {}, force=False),
                         b'a\nb\nc')

    def test_binary_body_untouched_off(self):
        # A byte-faithful (binary) body's embedded \n bytes survive OFF.
        body = bytes([0x89, 0x50, 0x0a, 0xff]) + b'\n'
        self.assertEqual(R.crlf_body_bytes(body, MULTIPART, force=False), body)

    def test_force_toggle_converts_any_text_body(self):
        body = b'a\nb\nc'
        self.assertEqual(R.crlf_body_bytes(body, {}, force=True),
                         b'a\r\nb\r\nc')

    def test_headers_and_binary_flag_do_not_affect_result(self):
        # Vestigial params: the toggle alone decides.
        self.assertEqual(
            R.crlf_body_bytes(b'a\nb', MULTIPART, body_binary=True, force=False),
            b'a\nb')
        self.assertEqual(
            R.crlf_body_bytes(b'a\nb', MULTIPART, body_binary=True, force=True),
            b'a\r\nb')

    def test_empty_body_returned_as_is(self):
        self.assertEqual(R.crlf_body_bytes(b'', MULTIPART, force=False), b'')
        self.assertIsNone(R.crlf_body_bytes(None, MULTIPART, force=False))


if __name__ == '__main__':
    unittest.main()
