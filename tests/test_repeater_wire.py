"""Repeater / Fuzzer send exact body bytes: unedited → the original wire bytes
(pretty or decoded display notwithstanding); edited → the edit, re-encoded with
the head's Content-Encoding. requests Session.request is mocked — no network (toggle-agnostic)."""
import gzip
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()


def _node(body, headers):
    rec = {'method': 'POST', 'url': 'http://h.test/up', 'req_headers': headers,
           'req_body': body.decode('utf-8', 'replace'), 'status': 200,
           'reason': 'OK', 'resp_headers': {}, 'resp_body': ''}
    if body.decode('utf-8', 'replace').encode('utf-8') != body:
        rec['req_raw'] = body
    return R.ProxyHistoryDialog._node_from_record(rec)


@unittest.skipIf(_root is None or not R.REQUESTS_AVAILABLE, 'display / requests')
class RepeaterSend(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(R, 'pretty_enabled', return_value=True)
        p.start()
        self.addCleanup(p.stop)

    def send(self, node, edit=None):
        dlg = R.RequestEditorDialog(_root, node)
        try:
            _root.update()
            if edit:
                edit(dlg.body_txt)
            with mock.patch.object(R.requests.Session, 'request',
                                   side_effect=RuntimeError('stop')) as req:
                dlg._send_http()
                end = time.monotonic() + 5
                while not req.called and time.monotonic() < end:
                    _root.update()
                    time.sleep(0.01)
                self.assertTrue(req.called)
                return req.call_args.kwargs['data'], dlg
        finally:
            _root.after(50, dlg.destroy)
            _root.update()
            settle()

    def test_gzip_unedited_byte_identical(self):
        wire = gzip.compress(b'{"t":"telemetry","n":[1,2,3]}', mtime=7)
        sent, _ = self.send(_node(wire, {'Content-Type': 'application/json',
                                         'Content-Encoding': 'gzip'}))
        self.assertEqual(sent, wire)

    def test_gzip_edited_is_regzipped_edit(self):
        wire = gzip.compress(b'{"a":1}')

        def edit(box):
            box.delete('1.0', 'end')
            box.insert('1.0', '{"a":2}')
        sent, _ = self.send(_node(wire, {'Content-Type': 'application/json',
                                         'Content-Encoding': 'gzip'}), edit)
        self.assertEqual(gzip.decompress(sent), b'{"a":2}')

    def test_wire_mapping_runs_off_the_ui_thread(self):
        import threading as th
        where = []
        orig = R.wire_from_snapshot

        def spy(*a, **k):
            where.append(th.current_thread() is th.main_thread())
            return orig(*a, **k)
        body = b'{"a":1,"b":[1,2]}'
        with mock.patch.object(R, 'wire_from_snapshot', side_effect=spy):
            sent, _ = self.send(_node(body, {'Content-Type': 'application/json'}))
        self.assertEqual(sent, body)
        self.assertEqual(where, [False])

    def test_compact_json_shown_pretty_sent_compact(self):
        body = b'{"a":1,"b":[1,2]}'
        sent, _ = self.send(_node(body, {'Content-Type': 'application/json'}))
        self.assertEqual(sent, body)


@unittest.skipIf(_root is None or not R.REQUESTS_AVAILABLE, 'display / requests')
class FuzzerPrettyTemplate(unittest.TestCase):
    """A marker inserted into a PRETTY-displayed Fuzzer body: the template (and
    so every request) keeps the original compact body around the payload."""
    def test_marker_in_pretty_body(self):
        body = b'{"user":"bob","n":[1,2]}'
        node = _node(body, {'Content-Type': 'application/json'})
        with mock.patch.object(R, 'pretty_enabled', return_value=True):
            dlg = R.FuzzerDialog(_root, node)
            try:
                _root.update()
                box = dlg.body_txt
                shown = box.get('1.0', 'end-1c')
                self.assertIn('\n', shown)                      # displayed pretty
                box.delete('1.0', 'end')
                box.insert('1.0', shown.replace('"bob"', '"{{FUZZ}}"'))
                tpl = dlg._template()
                self.assertTrue(tpl.endswith('\n\n{"user":"{{FUZZ}}","n":[1,2]}'), tpl)
                sent = R.body_from_text(tpl.split('\n\n', 1)[1].replace(
                    '{{FUZZ}}', 'alice'), R.body_is_binary(box), {})
                self.assertEqual(sent, b'{"user":"alice","n":[1,2]}')
            finally:
                dlg.destroy()
                settle()


class FuzzerText(unittest.TestCase):
    def test_body_from_text_binary_flag_keeps_latin1(self):
        self.assertEqual(R.body_from_text('q=caf\xe9', True, {}), b'q=caf\xe9')
        self.assertEqual(R.body_from_text('q=caf\xe9', False, {}), 'q=café'.encode())

    def test_body_from_text_pictures_mean_binary(self):
        data = b'\x00\x01\xff\r\n'
        shown = R.body_pictures(R.body_text(data)[0])
        self.assertEqual(R.body_from_text(shown, False, {}), data)


@unittest.skipIf(_root is None, 'no display')
class SourceText(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(R, 'pretty_enabled', return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.f = R.tk.Frame(_root)
        self.f.pack()
        self.head = R.Text95(self.f)
        self.box = R.EditText95(self.f)
        self.box.pack()
        R.attach_syntax(self.head, 'head')
        R.attach_syntax(self.box, 'body', head=self.head)
        self.head.set_content('POST / HTTP/1.1\nContent-Type: application/json\n')

    def tearDown(self):
        self.f.destroy()
        settle()

    def test_source_is_unformatted_while_unedited(self):
        R.fill_body(self.box, b'{"a":1,"b":2}', {'Content-Type': 'application/json'})
        self.assertIn('\n', self.box.get('1.0', 'end-1c'))     # pretty display
        self.assertEqual(R.body_source_text(self.box), '{"a":1,"b":2}')
        cur = self.box.get('1.0', 'end-1c')
        self.box.delete('1.0', 'end')
        self.box.insert('1.0', cur.replace('"b": 2', '"b": §2§'))
        self.assertEqual(R.body_source_text(self.box), '{"a":1,"b":§2§}')

    def test_save_rows_offer_decoded_and_wire(self):
        wire = gzip.compress(b'{"a":1}')
        self.head.set_content('POST / HTTP/1.1\nContent-Type: application/json\n'
                              'Content-Encoding: gzip\n')
        R.fill_body(self.box, wire, {'Content-Type': 'application/json',
                                     'Content-Encoding': 'gzip'})
        rows = R.body_save_rows(lambda: [self.head, self.box])
        labels = [lbl for lbl, _c in rows]
        self.assertIsNone(rows[0][1])                     # the Save divider
        self.assertEqual(labels[1:], ['Save request body…',
                                      'Save request body as sent on the wire (gzip)…'])
        saved = []
        with mock.patch.object(R, '_body_save_bytes',
                               side_effect=lambda t, d: saved.append(d)):
            for lbl, cmd in rows:
                if cmd:
                    cmd()
        self.assertEqual(saved, [b'{"a":1}', wire])


if __name__ == '__main__':
    unittest.main()
