"""Options ▸ View 'Decompress bodies' / 'Pretty-print bodies': display-only
toggles. Off → a Content-Encoded body shows its wire bytes 1:1; what is SENT
stays byte-exact (unedited → original bytes; edited in the compressed view →
the edited bytes as-is, never re-encoded). The settings are mocked — the
user's settings file is never written."""
import gzip
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()
PLAIN = b'{"type":"main","n":[1,2,3]}'
WIRE = gzip.compress(PLAIN, mtime=3)
HDRS = {'Content-Type': 'application/json', 'Content-Encoding': 'gzip'}


class Rows(unittest.TestCase):
    def labels(self, rows):
        return [lbl for lbl, _cmd in rows]

    def test_view_rows_everywhere(self):
        for rows in (R.media_toggle_rows(), R.body_view_rows()):
            text = ' '.join(self.labels(rows))
            self.assertIn('Decompress bodies', text)
            self.assertIn('Pretty-print bodies', text)
        # Proxy panel / Repeater / Fuzzer use toolkit_items(show_media=True)
        text = ' '.join(self.labels(R.toolkit_items(lambda: [], None, True)))
        self.assertIn('Decompress bodies', text)

    def test_toggle_persists_both_places(self):
        live = {}
        with mock.patch.object(R, '_live_settings', return_value=live), \
                mock.patch.object(R, 'load_settings', return_value={}), \
                mock.patch.object(R, 'save_settings') as save:
            R.toggle_decompress()
        self.assertIs(live['decompress_bodies'], False)
        self.assertIs(save.call_args.args[0]['decompress_bodies'], False)


class NodeBody(unittest.TestCase):
    def test_raw_kept_with_headers(self):
        node = mock.Mock(req_headers=HDRS, req_body=PLAIN.decode(), req_raw=WIRE)
        self.assertEqual(R.node_body(node, 'req'), (WIRE, HDRS, PLAIN.decode()))

    def test_text_fallback_drops_content_encoding(self):
        node = mock.Mock(req_headers=HDRS, req_body=PLAIN.decode(), req_raw=None)
        raw, hdrs, _ = R.node_body(node, 'req')
        self.assertEqual(raw, PLAIN)
        self.assertNotIn('Content-Encoding', hdrs)


@unittest.skipIf(_root is None, 'no display')
class Boxes(unittest.TestCase):
    def setUp(self):
        self.decomp = True
        for name, fn in (('decompress_enabled', lambda: self.decomp),
                         ('pretty_enabled', lambda: True)):
            p = mock.patch.object(R, name, side_effect=fn)
            p.start()
            self.addCleanup(p.stop)
        self.top = R.tk.Toplevel(_root)
        (self.cont, self.rq, self.bd, self.rs,
         self.rb) = R._build_req_resp_fixed(self.top, resp_editable=True)
        self.cont.pack(fill='both', expand=True)
        self.rq.set_content('POST /t HTTP/1.1\nContent-Type: application/json\n'
                            'Content-Encoding: gzip\n')

    def tearDown(self):
        self.top.destroy()
        settle()

    def note(self, box):
        return R.body_note(box)

    def test_compressed_view_shows_wire_bytes(self):
        self.decomp = False
        R.fill_body(self.bd, WIRE, HDRS)
        self.assertEqual(len(self.bd.get('1.0', 'end-1c')), len(WIRE))
        self.assertIn('gzip · compressed bytes shown', self.note(self.bd))
        self.assertEqual(R.read_body(self.bd), WIRE)
        self.assertEqual(R.wire_body(self.bd, HDRS), WIRE)

    def test_compressed_view_edit_sent_as_is(self):
        self.decomp = False
        R.fill_body(self.bd, WIRE, HDRS)
        self.bd.insert('end', 'X')
        sent = R.wire_body(self.bd, HDRS)
        self.assertEqual(sent, WIRE + b'X')          # no second gzip layer

    def test_decoded_view_unedited_and_edited(self):
        R.fill_body(self.bd, WIRE, HDRS)
        self.assertIn('decoded from gzip', self.note(self.bd))
        self.assertEqual(R.wire_body(self.bd, HDRS), WIRE)
        self.bd.delete('1.0', 'end')
        self.bd.insert('1.0', '{"a":2}')
        self.assertEqual(gzip.decompress(R.wire_body(self.bd, HDRS)), b'{"a":2}')

    def test_coding_removed_in_head_sends_plain(self):
        for decomp in (True, False):
            self.decomp = decomp
            R.fill_body(self.bd, WIRE, HDRS)
            self.assertEqual(R.wire_body(self.bd, {'Content-Type': 'x'}), PLAIN)

    def test_toggle_rerenders_boxes(self):
        R.fill_body(self.bd, WIRE, HDRS)
        self.assertIn('"type"', self.bd.get('1.0', 'end-1c'))
        self.decomp = False
        with mock.patch.object(R, '_set_body_setting'):
            R.toggle_decompress()
        self.assertEqual(len(self.bd.get('1.0', 'end-1c')), len(WIRE))


@unittest.skipIf(_root is None, 'no display')
class InterceptForward(unittest.TestCase):
    """ProxyPanel._forward with a trapped gzip request: byte-exact unedited in
    both views (backend's controller takes wire_body's bytes as final)."""
    def setUp(self):
        self.decomp = True
        for name, fn in (('decompress_enabled', lambda: self.decomp),
                         ('pretty_enabled', lambda: True)):
            p = mock.patch.object(R, name, side_effect=fn)
            p.start()
            self.addCleanup(p.stop)
        self.frame = R.tk.Frame(_root)
        self.ctrl = R.InterceptProxy(port=0)
        self.panel = R.ProxyPanel(self.frame, controller=self.ctrl)

    def tearDown(self):
        self.frame.destroy()
        settle()

    def forward(self, edit=None):
        flow = R.ProxyFlow('POST', 'http', 'h.test', 80, '/t', dict(HDRS), WIRE)
        flow.phase = 'request'
        self.ctrl._pending, self.ctrl._current = [flow], flow
        self.panel.show_item(flow)
        _root.update()
        if edit:
            edit(self.panel.body_txt)
        self.panel._forward()
        return flow

    def test_unedited_byte_exact_both_views(self):
        for decomp in (True, False):
            self.decomp = decomp
            self.assertEqual(self.forward().req_body, WIRE)

    def test_compressed_view_edit_not_double_gzipped(self):
        self.decomp = False
        flow = self.forward(lambda box: box.insert('end', 'Z'))
        self.assertEqual(flow.req_body, WIRE + b'Z')


if __name__ == '__main__':
    unittest.main()
