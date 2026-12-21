"""QA: Options ▸ View 'Decompress bodies' / 'Pretty-print bodies' across the five
body-showing windows (Proxy panel, History, Repeater, Fuzzer, Node Inspector).

- every open box re-renders live on a toggle, and the note row matches the state;
- unedited sends are byte-exact under every toggle combination (Repeater,
  Fuzzer, Proxy intercept);
- edits: decoded view → re-encoded; compressed view → sent as-is (no double
  gzip); Content-Encoding removed/changed in the head → plain / re-encoded.

Settings are kept in memory (load_settings/save_settings patched): the user's
~/.mitmagick/settings.json is never written. Needs a display (xvfb-run -a).
"""
import gzip
import http.server
import itertools
import json
import threading
import time
import unittest
import zlib
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle, settings_stamp

_SETTINGS0 = settings_stamp()

_root = _tk_root()

PLAIN = b'{"hello":"telemetry","n":[1,2,3],"s":"x  y"}'
GZ = gzip.compress(PLAIN, mtime=0)
LATIN1 = '<p>caf\xe9 \xa9</p>'.encode('latin-1')


class _Echo:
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
                cls.got.append((dict(self.headers), self.rfile.read(n)))
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        cls.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()


def _gz_flow():
    hdrs = {'Host': '127.0.0.1:%d' % _Echo.port, 'Content-Type': 'application/json',
            'Content-Encoding': 'gzip', 'Content-Length': str(len(GZ))}
    f = R.ProxyFlow('POST', 'http', '127.0.0.1', _Echo.port, '/up', hdrs, GZ)
    f.status, f.reason = 200, 'OK'
    f.resp_headers = {'Content-Type': 'text/html; charset=iso-8859-1'}
    f.resp_body = LATIN1
    return f


@unittest.skipIf(_root is None, 'no display for Tk')
class Base(unittest.TestCase):
    def setUp(self):
        _Echo.start()
        self.settings = {}
        self._p = [mock.patch.object(R, 'load_settings', lambda *a, **k: dict(self.settings)),
                   mock.patch.object(R, 'save_settings',
                                     lambda st, *a, **k: self.settings.update(st)),
                   mock.patch.object(R, '_live_settings', lambda _s=None: None, create=True),
                   mock.patch.object(R, '_set_body_setting',
                                     lambda key, on: self.settings.__setitem__(key, bool(on)))]
        for p in self._p:
            p.start()
        self.frame = tk.Frame(_root)
        self.frame.pack()
        self.px = R.InterceptProxy(port=0)
        self.panel = R.ProxyPanel(self.frame, controller=self.px)
        self.wins = []

    def tearDown(self):
        for w in self.wins:
            try:
                w.destroy()
            except Exception:
                pass
        self.frame.destroy()
        self.panel = self.frame = self.px = None
        self.wins = []
        for p in self._p:
            p.stop()
        settle()

    def set_view(self, decompress, pretty):
        if R.decompress_enabled() != decompress:
            R.toggle_decompress()
        if R.pretty_enabled() != pretty:
            R.toggle_pretty()
        _root.update()

    def record(self):
        self.panel.record_flow(_gz_flow())
        return self.panel.history[-1]

    @staticmethod
    def note(box):
        return R.body_note(box)

    def wait_echo(self, n0, mainloop=False):
        end = time.monotonic() + 10
        if mainloop:
            def check():
                if len(_Echo.got) > n0 or time.monotonic() > end:
                    _root.after(300, _root.quit)
                else:
                    _root.after(20, check)
            _root.after(20, check)
            _root.mainloop()
        while len(_Echo.got) == n0 and time.monotonic() < end:
            _root.update()
            time.sleep(0.02)
        self.assertGreater(len(_Echo.got), n0, 'nothing sent')
        return _Echo.got[-1]


class LiveToggleTest(Base):
    def open_all(self):
        rec = self.record()
        node = R.ProxyHistoryDialog._node_from_record(rec)
        flow = _gz_flow()
        flow.phase = 'request'
        self.px.intercept = True
        self.panel.show_item(flow)
        hist = R.ProxyHistoryDialog(_root, self.panel)
        hist._show(rec)
        rep = R.RequestEditorDialog(_root, node)
        fuz = R.FuzzerDialog(_root, node)
        info = R.InfoPanel(self.frame, None)
        info.show(node)
        self.wins += [hist, rep, fuz]
        _root.update()
        return {'proxy': self.panel.body_txt, 'history': hist.req_body_txt,
                'repeater': rep.body_txt, 'fuzzer': fuz.body_txt,
                'inspector': info.req_body_txt}

    def test_all_windows_follow_toggles_live(self):
        self.set_view(True, True)
        boxes = self.open_all()
        bad = []
        for dec, pre in itertools.product((True, False), repeat=2):
            self.set_view(dec, pre)
            for name, box in boxes.items():
                shown, note = box.get('1.0', 'end-1c'), self.note(box)
                if dec:
                    ok = json.loads(shown) == json.loads(PLAIN) and 'decoded from gzip' in note
                    ok = ok and (('pretty-printed' in note) == pre)
                    ok = ok and ((shown == PLAIN.decode()) != pre)
                else:
                    ok = (len(shown) == len(GZ) and 'compressed' in note
                          and R.read_body(box) == GZ)
                if not ok:
                    bad.append((dec, pre, name, note, shown[:30]))
        self.assertEqual(bad, [])

class SendMatrixTest(Base):
    def repeater(self, rec, edit=None, head_edit=None):
        dlg = R.RequestEditorDialog(_root, R.ProxyHistoryDialog._node_from_record(rec))
        self.wins.append(dlg)
        _root.update()
        if edit:
            cur = dlg.body_txt.get('1.0', 'end-1c')
            dlg.body_txt.delete('1.0', 'end')
            dlg.body_txt.insert('1.0', edit(cur))
        if head_edit:
            cur = dlg.req_txt.get('1.0', 'end-1c')
            dlg.req_txt.delete('1.0', 'end')
            dlg.req_txt.insert('1.0', head_edit(cur))
        n0 = len(_Echo.got)
        dlg._send_http()
        return self.wait_echo(n0)

    def fuzzer(self, rec):
        dlg = R.FuzzerDialog(_root, R.ProxyHistoryDialog._node_from_record(rec))
        self.wins.append(dlg)
        _root.update()
        # marker in the path only: the body must go out untouched
        cur = dlg.req_txt.get('1.0', 'end-1c')
        dlg.req_txt.delete('1.0', 'end')
        dlg.req_txt.insert('1.0', cur.replace('/up', '/up?f=§FUZZ1§', 1))
        dlg._refresh_positions()
        dlg._select_pos(1)
        dlg._append_payloads(['ZZ'])
        n0 = len(_Echo.got)
        with mock.patch.object(R.messagebox, 'showinfo', side_effect=AssertionError):
            dlg._start()
        try:
            return self.wait_echo(n0, mainloop=True)
        finally:
            dlg._stop()

    def intercept(self):
        flow = _gz_flow()
        flow.phase = 'request'
        self.px.intercept = True
        self.panel.show_item(flow)
        _root.update()
        head, body = self.panel._edited_head_body()
        R.InterceptProxy._apply_edits(flow, head, body)
        return flow

    def test_unedited_byte_exact_every_combo(self):
        bad = []
        for dec, pre in itertools.product((True, False), repeat=2):
            self.set_view(dec, pre)
            rec = self.record()
            h, b = self.repeater(rec)
            if b != GZ:
                bad.append(('repeater', dec, pre, len(b)))
            h, b = self.fuzzer(rec)
            if b != GZ:
                bad.append(('fuzzer', dec, pre, len(b)))
            f = self.intercept()
            if f.req_body != GZ:
                bad.append(('intercept', dec, pre, len(f.req_body or b'')))
        self.assertEqual(bad, [])

    def test_edit_decoded_view_reencoded(self):
        self.set_view(True, True)
        h, b = self.repeater(self.record(), edit=lambda t: t.replace('telemetry', 'EDITÉ'))
        self.assertEqual(json.loads(gzip.decompress(b))['hello'], 'EDITÉ')
        self.assertEqual(int(h.get('Content-Length')), len(b))

    def test_edit_compressed_view_not_double_gzipped(self):
        self.set_view(False, True)
        other = gzip.compress(b'{"x":2}', mtime=0)
        new_text = R.body_pictures(other.decode('latin-1'))
        h, b = self.repeater(self.record(), edit=lambda t: new_text)
        self.assertEqual(b, other)
        self.assertEqual(gzip.decompress(b), b'{"x":2}')

    def test_content_encoding_removed_sends_plain(self):
        self.set_view(True, False)
        h, b = self.repeater(self.record(),
                             head_edit=lambda t: t.replace('Content-Encoding: gzip\n', ''))
        self.assertNotIn('Content-Encoding', h)
        self.assertEqual(b, PLAIN)

    def test_content_encoding_changed_reencoded(self):
        self.set_view(True, False)
        h, b = self.repeater(self.record(),
                             head_edit=lambda t: t.replace('Content-Encoding: gzip',
                                                           'Content-Encoding: deflate'))
        self.assertEqual(h.get('Content-Encoding'), 'deflate')
        try:
            out = zlib.decompress(b)
        except zlib.error:
            out = zlib.decompress(b, -15)
        self.assertEqual(out, PLAIN)


class InspectorNodeTest(Base):
    def test_image_gzip_latin1_nodes_both_modes(self):
        import io
        from PIL import Image
        b = io.BytesIO()
        Image.frombytes('RGB', (8, 8), bytes(range(192))).save(b, 'PNG')
        png = b.getvalue()
        info = R.InfoPanel(self.frame, None)
        bad = []
        for dec in (True, False):
            self.set_view(dec, True)
            for name, resp_h, resp_b, want_resp in (
                    ('png', {'Content-Type': 'image/png'}, png, png),
                    ('latin1', {'Content-Type': 'text/html; charset=iso-8859-1'}, LATIN1, LATIN1),
                    ('gzip-resp', {'Content-Type': 'application/json', 'Content-Encoding': 'gzip'},
                     GZ, PLAIN if dec else GZ)):
                f = _gz_flow()
                f.resp_headers, f.resp_body = resp_h, resp_b
                self.panel.record_flow(f)
                node = R.ProxyHistoryDialog._node_from_record(self.panel.history[-1])
                info.show(node)
                _root.update()
                got_req = R.read_body(info.req_body_txt)
                got_resp = R.read_body(info.resp_body_txt)
                if got_req != (PLAIN if dec else GZ):
                    bad.append((dec, name, 'req', len(got_req)))
                if got_resp != want_resp:
                    bad.append((dec, name, 'resp', len(got_resp), self.note(info.resp_body_txt)))
                if name == 'latin1' and 'café' not in info.resp_body_txt.get('1.0', 'end-1c'):
                    bad.append((dec, name, 'latin1 display'))
        self.assertEqual(bad, [])


def _check_settings_untouched():
    if settings_stamp() != _SETTINGS0:
        raise AssertionError('~/.mitmagick/settings.json was modified by %s' % __name__)


def tearDownModule():
    _check_settings_untouched()


if __name__ == '__main__':
    unittest.main()
