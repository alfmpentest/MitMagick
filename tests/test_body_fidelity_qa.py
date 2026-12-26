"""QA: byte-faithful bodies end to end (complements backend/frontend's
test_body_faithful.py). Drives the real ProxyPanel.record_flow →
ProxyHistoryDialog boxes → read_body, and History → Repeater
(RequestEditorDialog._send) against a local echo server, comparing the bytes
on the wire with the original.

Needs a display (xvfb-run -a); skipped otherwise.
"""
import gzip
import http.server
import io
import os
import threading
import time
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _proxy_stub import bind_proxy_graph
from _tk import tk, root as _tk_root, settle, settings_stamp

_SETTINGS0 = settings_stamp()

_root = _tk_root()

try:
    from PIL import Image
except Exception:              # pragma: no cover
    Image = None


def _png():
    b = io.BytesIO()
    Image.frombytes('RGB', (16, 12), bytes(range(256)) * 2 + bytes(64)).save(b, 'PNG')
    return b.getvalue()


def _flow(method, path, req_headers, req_body, resp_headers, resp_body):
    f = R.ProxyFlow(method, 'http', '127.0.0.1', _Echo.port or 80, path,
                    dict(req_headers), req_body)
    f.status, f.reason = 200, 'OK'
    f.resp_headers, f.resp_body = dict(resp_headers), resp_body
    return f


class _Echo:
    """Local HTTP server recording every POST body as received."""
    port = None
    got = []

    @classmethod
    def start(cls):
        if cls.port:
            return

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_POST(self):
                n = int(self.headers.get('Content-Length') or 0)
                cls.got.append(self.rfile.read(n))
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        cls.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()


@unittest.skipIf(_root is None, 'no display for Tk')
class Base(unittest.TestCase):
    def setUp(self):
        # These tests assert the byte-faithful default; pin the 'Send body as
        # CRLF' toggle OFF so a machine that persisted it ON (settings.json)
        # can't promote lone LFs in a binary body and corrupt the round-trip.
        _crlf = mock.patch.object(R, 'crlf_body_enabled', lambda: False)
        _crlf.start()
        self.addCleanup(_crlf.stop)
        _Echo.start()
        self.frame = tk.Frame(_root)
        self.panel = R.ProxyPanel(self.frame, controller=R.InterceptProxy(port=0))
        self.dlg = None

    def tearDown(self):
        if self.dlg is not None:
            self.dlg.destroy()
        self.frame.destroy()
        self.panel = self.frame = self.dlg = None
        settle()

    def record(self, *a):
        self.panel.record_flow(_flow(*a))
        return self.panel.history[-1]

    def history_box(self, rec, side):
        if self.dlg is None:
            self.dlg = R.ProxyHistoryDialog(_root, self.panel)
        self.dlg._show(rec)
        _root.update()
        return getattr(self.dlg, side + '_body_txt')


class HistoryBodyTest(Base):
    @unittest.skipIf(Image is None, 'Pillow')
    def test_image_shown_1_char_per_byte_and_read_back_exact(self):
        png = _png()
        rec = self.record('GET', '/a.png', {}, b'', {'Content-Type': 'image/png'}, png)
        box = self.history_box(rec, 'resp')
        self.assertEqual(len(box.get('1.0', 'end-1c')), len(png))
        self.assertNotIn('\x00', box.get('1.0', 'end-1c'))
        self.assertEqual(R.read_body(box), png)

    def test_gzip_request_body_shown_decoded_with_note(self):
        plain = b'{"type":"main","hello":"telemetry"}'
        rec = self.record('POST', '/tele', {'Content-Encoding': 'gzip',
                                            'Content-Type': 'application/json'},
                          gzip.compress(plain), {'Content-Type': 'text/plain'}, b'ok')
        box = self.history_box(rec, 'req')
        import json
        self.assertEqual(json.loads(box.get('1.0', 'end-1c')), json.loads(plain))  # maybe pretty
        self.assertIn('decoded from gzip', R.body_note(box))
        self.assertEqual(R.read_body(box), plain)          # exact bytes regardless of display

    def test_latin1_html_shown_as_text(self):
        body = '<p>caf\xe9 na\xefve</p>'.encode('latin-1')
        rec = self.record('GET', '/l', {}, b'',
                          {'Content-Type': 'text/html; charset=iso-8859-1'}, body)
        box = self.history_box(rec, 'resp')
        self.assertEqual(box.get('1.0', 'end-1c'), '<p>café naïve</p>')
        self.assertEqual(R.read_body(box), body)

    def test_big_binary_truncated_display_full_read(self):
        data = os.urandom(3 * 1024 * 1024)
        rec = self.record('GET', '/b', {}, b'',
                          {'Content-Type': 'application/octet-stream'}, data)
        box = self.history_box(rec, 'resp')
        shown = box.get('1.0', 'end-1c')
        self.assertIn('showing first', R.body_note(box))
        first, _, last = shown.rpartition('\n\n')
        self.assertEqual(R.body_unpictures(first), data[:R.BODY_DISPLAY_MAX].decode('latin-1'))
        self.assertEqual(last, '[… showing first 2048 KB of 3.0 MB — Options ▸ Save response body… writes all of it]')
        self.assertEqual(R.read_body(box), data)          # full bytes, not the display

    def test_big_text_truncated_display_full_read(self):
        """>2 MB plain UTF-8 text (no resp_raw stored): Save must still give
        the full body."""
        data = (b'A' * 99 + b'\n') * 30000
        rec = self.record('GET', '/t', {}, b'', {'Content-Type': 'text/plain'}, data)
        box = self.history_box(rec, 'resp')
        self.assertEqual(len(R.read_body(box)), len(data))

    def test_utf8_text_with_literal_control_pictures_reads_back_exact(self):
        data = '{"pic": "␀ ␡ literal"}'.encode('utf-8')
        rec = self.record('GET', '/j', {}, b'', {'Content-Type': 'application/json'}, data)
        box = self.history_box(rec, 'resp')
        self.assertEqual(R.read_body(box), data)


class HistoryToRepeaterWireTest(Base):
    """History row → Repeater → Send, unedited: the server must receive the
    original request body byte for byte."""

    def send_via_repeater(self, body, ctype, ce=None):
        hdrs = {'Host': '127.0.0.1:%d' % _Echo.port, 'Content-Type': ctype,
                'Content-Length': str(len(body))}
        if ce:
            hdrs['Content-Encoding'] = ce
        rec = self.record('POST', '/up', hdrs, body, {'Content-Type': 'text/plain'}, b'ok')
        node = R.ProxyHistoryDialog._node_from_record(rec)
        dlg = R.RequestEditorDialog(_root, node)
        try:
            _root.update()
            n0 = len(_Echo.got)
            dlg._send_http()
            end = time.monotonic() + 10
            while len(_Echo.got) == n0 and time.monotonic() < end:
                _root.update()
                time.sleep(0.02)
            self.assertGreater(len(_Echo.got), n0, 'nothing sent')
            return _Echo.got[-1]
        finally:
            dlg.destroy()

    def test_multipart_binary(self):
        body = (b'--XB\r\nContent-Disposition: form-data; name="f"; filename="x"\r\n\r\n'
                + bytes(range(256)) + b'\r\n--XB--\r\n')
        self.assertEqual(self.send_via_repeater(body, 'multipart/form-data; boundary=XB'), body)

    def test_latin1_form(self):
        body = 'q=caf\xe9'.encode('latin-1')
        self.assertEqual(self.send_via_repeater(body, 'application/x-www-form-urlencoded'), body)

    def test_compact_json_not_reformatted(self):
        body = b'{"a":1,"b":[1,2]}'
        self.assertEqual(self.send_via_repeater(body, 'application/json'), body)

    def test_text_body_crlf_kept(self):
        body = b'line1\r\nline2\r\n'
        self.assertEqual(self.send_via_repeater(body, 'text/plain'), body)


CASES = {
    'gzip-json': (gzip.compress(b'{"hello":"telemetry","n":[1,2]}', mtime=0),
                  'application/json', 'gzip'),
    'latin1-form': ('q=caf\xe9&x=na\xefve'.encode('latin-1'),
                    'application/x-www-form-urlencoded', None),
    'multipart-0-255': (b'--XB\r\nContent-Disposition: form-data; name="f"; filename="x"'
                        b'\r\n\r\n' + bytes(range(256)) + b'\r\n--XB--\r\n',
                        'multipart/form-data; boundary=XB', None),
    'crlf-text': (b'line1\r\nline2\r\n', 'text/plain', None),
    'compact-json': (b'{"a":1,"b":[1,2],"s":"x  y"}', 'application/json', None),
    'trailing-ws-bin': (b'\x00\x01DATA \t\xa0\x85\r\n', 'application/octet-stream', None),
}


class WireMatrixTest(Base):
    """Unedited Repeater sends from History rows AND graph nodes, pretty on and
    off: byte-identical. Edited sends: valid re-encoding. Fuzzer markers keep
    the other body bytes exact."""

    def hdrs(self, body, ctype, ce):
        h = {'Host': '127.0.0.1:%d' % _Echo.port, 'Content-Type': ctype,
             'Content-Length': str(len(body))}
        if ce:
            h['Content-Encoding'] = ce
        return h

    def history_node(self, body, ctype, ce):
        rec = self.record('POST', '/up', self.hdrs(body, ctype, ce), body,
                          {'Content-Type': 'text/plain'}, b'ok')
        return R.ProxyHistoryDialog._node_from_record(rec)

    def graph_node(self, body, ctype, ce):
        gp = R.GraphPanel(self.frame, on_select=lambda n: None)
        app = types.SimpleNamespace(
            graph_panel=gp, proxy_panel=None, session=None,
            count_var=types.SimpleNamespace(set=lambda v: None),
            target_var=types.SimpleNamespace(get=lambda: 'http://127.0.0.1'),
            _status=lambda m: None)
        bind_proxy_graph(app)
        app._proxy_node(_flow('POST', '/up', self.hdrs(body, ctype, ce), body,
                              {'Content-Type': 'text/plain'}, b'ok'))
        node = next(iter(gp.nodes.values()))
        # through the persisted form too (req_raw_b64 round-trip)
        return R.SiteNode.from_dict(node.to_dict())

    def wait_echo(self, n0, timeout=10):
        end = time.monotonic() + timeout
        while len(_Echo.got) == n0 and time.monotonic() < end:
            _root.update()
            time.sleep(0.02)
        self.assertGreater(len(_Echo.got), n0, 'nothing sent')
        return _Echo.got[-1]

    def repeater_send(self, node, edit=None):
        dlg = R.RequestEditorDialog(_root, node)
        try:
            _root.update()
            if edit:
                cur = dlg.body_txt.get('1.0', 'end-1c')
                dlg.body_txt.delete('1.0', 'end')
                dlg.body_txt.insert('1.0', edit(cur))
            n0 = len(_Echo.got)
            dlg._send_http()
            return self.wait_echo(n0)
        finally:
            dlg.destroy()
            settle()     # free the dialog here, not in a GC on the next send's worker

    def test_unedited_matrix(self):
        bad = []
        for pretty in (True, False):
            with mock.patch.object(R, 'pretty_enabled', lambda p=pretty: p):
                for src in ('history', 'graph'):
                    for name, (body, ctype, ce) in CASES.items():
                        node = getattr(self, src + '_node')(body, ctype, ce)
                        wire = self.repeater_send(node)
                        if wire != body:
                            bad.append((pretty, src, name, len(body), len(wire)))
        self.assertEqual(bad, [])

    def test_edited_gzip_reencoded_valid(self):
        body, ctype, ce = CASES['gzip-json']
        for src in ('history', 'graph'):
            node = getattr(self, src + '_node')(body, ctype, ce)
            wire = self.repeater_send(node, lambda t: t.replace('telemetry', 'EDITÉ'))
            import json
            self.assertEqual(json.loads(gzip.decompress(wire)),
                             {'hello': 'EDITÉ', 'n': [1, 2]}, src)

    def test_edited_latin1_keeps_bytes(self):
        body, ctype, ce = CASES['latin1-form']
        node = self.history_node(body, ctype, ce)
        wire = self.repeater_send(node, lambda t: t.replace('q=', 'z=1&q='))
        self.assertEqual(wire, b'z=1&' + body)

    def test_edited_multipart_keeps_other_bytes(self):
        body, ctype, ce = CASES['multipart-0-255']
        node = self.history_node(body, ctype, ce)
        wire = self.repeater_send(node, lambda t: t.replace('name="f"', 'name="g"'))
        self.assertEqual(wire, body.replace(b'name="f"', b'name="g"'))

    def fuzz(self, node, mark_in, mark_out):
        dlg = R.FuzzerDialog(_root, node)
        try:
            _root.update()
            cur = dlg.body_txt.get('1.0', 'end-1c')
            self.assertIn(mark_in, cur)
            dlg.body_txt.delete('1.0', 'end')
            dlg.body_txt.insert('1.0', cur.replace(mark_in, mark_out, 1))
            _root.update()
            dlg._refresh_positions()
            dlg._select_pos(1)
            dlg._append_payloads(['ZZ'])
            n0 = len(_Echo.got)
            with mock.patch.object(R.messagebox, 'showinfo', side_effect=AssertionError),\
                    mock.patch.object(R.messagebox, 'showerror', side_effect=AssertionError):
                dlg._start()
            # The Fuzzer's worker thread calls into Tk: needs a real mainloop.
            end = time.monotonic() + 10

            def check():
                if len(_Echo.got) > n0 or time.monotonic() > end:
                    _root.after(300, _root.quit)    # let the worker finish its UI calls
                else:
                    _root.after(20, check)
            _root.after(20, check)
            _root.mainloop()
            self.assertGreater(len(_Echo.got), n0, 'nothing sent')
            return _Echo.got[-1]
        finally:
            try:
                dlg._stop()
            except Exception:
                pass
            dlg.destroy()

    def test_fuzzer_latin1_marker(self):
        body, ctype, ce = CASES['latin1-form']
        wire = self.fuzz(self.history_node(body, ctype, ce), 'x=', 'x=§FUZZ1§')
        self.assertEqual(wire, body.replace(b'x=', b'x=ZZ'))

    def test_fuzzer_binary_marker(self):
        body, ctype, ce = CASES['multipart-0-255']
        wire = self.fuzz(self.history_node(body, ctype, ce), 'name="f"', 'name="§FUZZ1§"')
        self.assertEqual(wire, body.replace(b'name="f"', b'name="ZZ"'))


class HarFidelityTest(Base):
    """build_har → parse_har must keep body bytes (HAR content.encoding=base64
    for anything that isn't valid UTF-8 text)."""

    def har_body(self, rec, side):
        import base64
        e = R.build_har([rec])['log']['entries'][0]
        if side == 'resp':
            c = e['response']['content']
        else:
            c = e['request'].get('postData') or {}
        t = c.get('text', '')
        return base64.b64decode(t) if c.get('encoding') == 'base64' else t.encode('utf-8')

    def test_latin1_html_response(self):
        body = '<p>caf\xe9 \xa9</p>'.encode('latin-1')
        rec = self.record('GET', '/l', {}, b'',
                          {'Content-Type': 'text/html; charset=iso-8859-1'}, body)
        self.assertEqual(self.har_body(rec, 'resp'), body)

    def test_octet_stream_response(self):
        body = bytes(range(256))
        rec = self.record('GET', '/b', {}, b'',
                          {'Content-Type': 'application/octet-stream'}, body)
        self.assertEqual(self.har_body(rec, 'resp'), body)

    def test_binary_request_post_data(self):
        body = bytes(range(256))
        rec = self.record('POST', '/u', {'Content-Type': 'application/octet-stream'},
                          body, {'Content-Type': 'text/plain'}, b'ok')
        self.assertEqual(self.har_body(rec, 'req'), body)


def _check_settings_untouched():
    if settings_stamp() != _SETTINGS0:
        raise AssertionError('~/.mitmagick/settings.json was modified by %s' % __name__)


def tearDownModule():
    _check_settings_untouched()


if __name__ == '__main__':
    unittest.main()
