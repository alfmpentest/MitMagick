"""QA: edits made in a PRETTY-PRINTED body box are mapped back onto the
ORIGINAL layout (helpers._unformat_edit) before sending. What the user typed
must reach the wire exactly (incl. whitespace inside strings they typed);
the formatter's indentation must not.

Unit cases + a seeded property fuzz on _unformat_edit, then end-to-end through
the real Repeater (_send), Proxy intercept (_edited_head_body → _apply_edits)
and Fuzzer (_start), with Decompress on/off and gzip bodies. Settings are kept
in memory (never ~/.mitmagick/settings.json). Needs a display for the e2e part.
"""
import gzip
import http.server
import json
import random
import threading
import time
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle, settings_stamp

_root = _tk_root()
_SETTINGS0 = settings_stamp()
U = R._unformat_edit


def unformat(src, lang, edit):
    shown = R.pretty_format(src, lang)
    assert shown is not None and shown != src, 'sample must pretty-print'
    return U(src, shown, edit(shown))


class UnformatUnitTest(unittest.TestCase):
    J = '{"user":"bob","msg":"hi","n":[1,2]}'

    def test_token_edit_keeps_original_layout(self):
        self.assertEqual(unformat(self.J, 'json', lambda s: s.replace('"bob"', '"alice"')),
                         self.J.replace('"bob"', '"alice"'))

    def test_typed_string_with_space(self):
        self.assertEqual(unformat(self.J, 'json', lambda s: s.replace('"hi"', '"hello world"')),
                         self.J.replace('"hi"', '"hello world"'))

    def test_delete_member(self):
        self.assertEqual(unformat(self.J, 'json', lambda s: s.replace('  "msg": "hi",\n', '')),
                         '{"user":"bob","n":[1,2]}')

    def test_edit_at_start_and_end(self):
        self.assertEqual(unformat(self.J, 'json', lambda s: '[' + s + ']'), '[' + self.J + ']')

    def test_unedited_is_original(self):
        self.assertEqual(unformat(self.J, 'json', lambda s: s), self.J)

    def test_select_all_paste_compact_json(self):
        """Ctrl-A + paste: the pasted text is what the user wants sent."""
        self.assertEqual(unformat(self.J, 'json', lambda s: '{"a":"x y"}'), '{"a":"x y"}')

    def test_js_string_whitespace_typed(self):
        src = 'function f(a){return a+1}var s="a  b";'
        self.assertEqual(unformat(src, 'js', lambda s: s.replace('"a  b"', '"x y z"')),
                         src.replace('"a  b"', '"x y z"'))

    def test_js_meaningful_newline_edit(self):
        """`return\\n1` → `return 1` changes JS semantics (ASI): must be sent."""
        src = 'function g(){return\n1}'
        self.assertEqual(unformat(src, 'js', lambda s: s.replace('return\n  1', 'return 1')),
                         'function g(){return 1}')

    def test_html_text_and_attr(self):
        h = '<div><p>Hello world</p></div>'
        self.assertEqual(unformat(h, 'html', lambda s: s.replace('Hello world', 'Bye now')
                                  .replace('<p>', '<p class="a b">')),
                         '<div><p class="a b">Bye now</p></div>')

    def test_css_value_with_spaces(self):
        self.assertEqual(unformat('a{font:12px Arial}', 'css',
                                  lambda s: s.replace('12px Arial', '14px Times New Roman')),
                         'a{font:14px Times New Roman}')

    # ── formatter whitespace whose neighbours the edit changed is no longer
    #    "untouched": dropping it merges tokens / extends comments ──
    JS = 'function f(){a=1;b=2;return a+b}'

    def test_js_comment_out_line(self):
        out = unformat(self.JS, 'js', lambda s: s.replace('b=2;', '//b=2;', 1))
        self.assertRegex(out, r'//b=2;\s*\n\s*return a\+b', 'the // comment swallowed the following code')

    def test_js_append_line_comment(self):
        out = unformat(self.JS, 'js', lambda s: s.replace('a=1;', 'a=1; // note', 1))
        self.assertRegex(out, r'// note\s*\n\s*b=2;', 'the // comment swallowed the following code')

    def test_js_delete_semicolon_keeps_statements_apart(self):
        out = unformat(self.JS, 'js', lambda s: s.replace('a=1;', 'a=1', 1))
        self.assertNotIn('a=1b', out)

    def test_css_select_all_paste(self):
        self.assertEqual(unformat('a{color:red}', 'css', lambda s: 'a b c'), 'a b c')

    def test_css_delete_semicolon(self):
        self.assertNotIn('redmargin', unformat('a{color:red;margin:0}', 'css',
                                               lambda s: s.replace('red;', 'red')))

    @unittest.skipUnless(__import__('shutil').which('node'), 'node not installed')
    def test_js_wire_runs_like_the_view(self):
        """The wire program must behave like the edited pretty view (node)."""
        import subprocess
        run = lambda code: subprocess.run(['node', '-e', code], capture_output=True,
                                          text=True, timeout=20).stdout.strip()
        src = 'var a=0,b=0,c=0;function f(){a=1;b=2;c=3;return a+b+c}console.log(f())'
        shown = R.pretty_format(src, 'js')
        for edit in (lambda t: t.replace('b=2;', '//b=2;', 1),
                     lambda t: t.replace('a=1;', 'a=1', 1).replace('c=3;', 'c=3; // note', 1),
                     lambda t: t.replace('return a+b+c', 'return a+b+c // sum', 1)):
            view = edit(shown)
            wire = U(src, shown, view)
            self.assertEqual(run(wire), run(view), (view, wire))

    def test_undo_to_original_is_original(self):
        src = '{"a":"x  y","b":[1,2]}'
        shown = R.pretty_format(src, 'json')
        self.assertEqual(U(src, shown, shown), src)

    def test_property_json_value_preserved(self):
        """Random edits on pretty JSON: whenever the edited text is valid JSON,
        the bytes sent must parse to the same value (string contents incl.
        their whitespace exactly as typed)."""
        rnd = random.Random(1234)
        chunks = ['"new  val"', '"a b"', ',"k":"x y"', '{"z": [1, 2]}', 'X', '1']
        bad = []
        for _ in range(1500):
            obj = {'root': rnd.choice(['x  y', 'p q', [1, 'a b'], {'k k': 'v  v'}]),
                   'id': rnd.randint(0, 9)}
            src = json.dumps(obj, separators=rnd.choice([(',', ':'), (', ', ': ')]))
            shown = R.pretty_format(src, 'json')
            if not shown or shown == src:
                continue
            a = rnd.randrange(len(shown) + 1)
            b = min(len(shown), a + rnd.randint(0, 12))
            edited = shown[:a] + rnd.choice(chunks) + shown[b:]
            try:
                want = json.loads(edited)
            except ValueError:
                continue
            out = U(src, shown, edited)
            try:
                got = json.loads(out)
            except (TypeError, ValueError):
                got = '<invalid>'
            if got != want:
                bad.append((src, edited, out))
        self.assertEqual(bad[:3], [], '%d corrupted sends' % len(bad))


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


PLAIN = b'{"user":"bob","msg":"hi","n":[1,2]}'


def _flow(body, ce=None):
    hdrs = {'Host': '127.0.0.1:%d' % _Echo.port, 'Content-Type': 'application/json',
            'Content-Length': str(len(body))}
    if ce:
        hdrs['Content-Encoding'] = ce
    f = R.ProxyFlow('POST', 'http', '127.0.0.1', _Echo.port, '/up', hdrs, body)
    f.status, f.reason, f.resp_headers, f.resp_body = 200, 'OK', {'Content-Type': 'text/plain'}, b'ok'
    return f


@unittest.skipIf(_root is None, 'no display for Tk')
class EndToEndTest(unittest.TestCase):
    def setUp(self):
        _Echo.start()
        self.settings = {}
        self._p = [mock.patch.object(R, 'load_settings', lambda *a, **k: dict(self.settings)),
                   mock.patch.object(R, 'save_settings', lambda st, *a, **k: self.settings.update(st)),
                   mock.patch.object(R, '_live_settings', lambda _s=None: None, create=True),
                   mock.patch.object(R, '_set_body_setting',
                                     lambda key, on: self.settings.__setitem__(key, bool(on)))]
        for p in self._p:
            p.start()
        self.frame = tk.Frame(_root)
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
        self.frame = self.px = self.panel = None
        for p in self._p:
            p.stop()
        settle()

    def view(self, decompress=True, pretty=True):
        self.settings.update(decompress_bodies=decompress, pretty_bodies=pretty)

    @staticmethod
    def edit_box(box, fn):
        cur = box.get('1.0', 'end-1c')
        box.delete('1.0', 'end')
        box.insert('1.0', fn(cur))
        box.event_generate('<KeyRelease>')
        _root.update()

    def node(self, body, ce=None):
        self.panel.record_flow(_flow(body, ce))
        return R.ProxyHistoryDialog._node_from_record(self.panel.history[-1])

    def wait(self, n0, mainloop=False):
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
        return _Echo.got[-1][1]

    def repeater(self, body, fn, ce=None):
        dlg = R.RequestEditorDialog(_root, self.node(body, ce))
        self.wins.append(dlg)
        _root.update()
        self.edit_box(dlg.body_txt, fn)
        n0 = len(_Echo.got)
        dlg._send_http()
        return self.wait(n0)

    def intercept(self, body, fn, ce=None):
        f = _flow(body, ce)
        f.phase = 'request'
        self.px.intercept = True
        self.panel.show_item(f)
        _root.update()
        self.edit_box(self.panel.body_txt, fn)
        head, b = self.panel._edited_head_body()
        R.InterceptProxy._apply_edits(f, head, b)
        return f.req_body

    def fuzz(self, body, fn, ce=None):
        dlg = R.FuzzerDialog(_root, self.node(body, ce))
        self.wins.append(dlg)
        _root.update()
        self.edit_box(dlg.body_txt, fn)
        dlg._refresh_positions()
        dlg._select_pos(1)
        dlg._append_payloads(['ZZ'])
        n0 = len(_Echo.got)
        with mock.patch.object(R.messagebox, 'showinfo', side_effect=AssertionError):
            dlg._start()
        try:
            return self.wait(n0, mainloop=True)
        finally:
            dlg._stop()

    def test_token_edit_all_paths_original_layout(self):
        self.view(True, True)
        want = PLAIN.replace(b'"bob"', b'"alice"')
        ed = lambda s: s.replace('"bob"', '"alice"')
        self.assertEqual(self.repeater(PLAIN, ed), want)
        self.assertEqual(self.intercept(PLAIN, ed), want)

    def test_gzip_pretty_edit_all_paths(self):
        self.view(True, True)
        gz = gzip.compress(PLAIN, mtime=0)
        want = PLAIN.replace(b'"hi"', b'"hello world"')
        ed = lambda s: s.replace('"hi"', '"hello world"')
        self.assertEqual(gzip.decompress(self.repeater(gz, ed, 'gzip')), want)
        self.assertEqual(gzip.decompress(self.intercept(gz, ed, 'gzip')), want)

    def test_fuzzer_marker_in_pretty_view(self):
        self.view(True, True)
        wire = self.fuzz(PLAIN, lambda s: s.replace('"bob"', '"§FUZZ1§"'))
        self.assertEqual(wire, PLAIN.replace(b'"bob"', b'"ZZ"'))

    def test_fuzzer_marker_gzip_decompressed(self):
        self.view(True, True)
        gz = gzip.compress(PLAIN, mtime=0)
        wire = self.fuzz(gz, lambda s: s.replace('"bob"', '"§FUZZ1§"'), 'gzip')
        self.assertEqual(gzip.decompress(wire), PLAIN.replace(b'"bob"', b'"ZZ"'))

    def test_fuzzer_marker_after_indent_and_inside_ws(self):
        self.view(True, True)
        # marker typed right after the formatter's indentation (before a key)
        wire = self.fuzz(PLAIN, lambda s: s.replace('  "msg"', '  "§FUZZ1§":0,"msg"', 1))
        self.assertEqual(wire, PLAIN.replace(b'"msg"', b'"ZZ":0,"msg"'))
        # marker typed inside a string with internal whitespace
        body = b'{"q":"a  b","n":1}'
        wire = self.fuzz(body, lambda s: s.replace('"a  b"', '"a §FUZZ1§ b"', 1))
        self.assertEqual(wire, b'{"q":"a ZZ b","n":1}')

    def test_undo_redo_session_repeater(self):
        self.view(True, True)
        dlg = R.RequestEditorDialog(_root, self.node(PLAIN))
        self.wins.append(dlg)
        _root.update()
        box = dlg.body_txt
        box.config(autoseparators=False)          # one user edit = one undo step
        box.edit_separator()
        idx = box.search('"hi"', '1.0')
        box.delete(idx, '%s+4c' % idx)
        box.insert(idx, '"hello  you"')
        box.edit_separator()
        box.edit_undo()
        _root.update()
        n0 = len(_Echo.got)
        dlg._send_http()
        self.assertEqual(self.wait(n0), PLAIN, 'undo back to the original must send the original bytes')
        box.edit_redo()
        _root.update()
        n0 = len(_Echo.got)
        dlg._send_http()
        self.assertEqual(self.wait(n0), PLAIN.replace(b'"hi"', b'"hello  you"'))

    def test_decompress_off_gzip_unedited_exact(self):
        self.view(False, True)
        gz = gzip.compress(PLAIN, mtime=0)
        self.assertEqual(self.repeater(gz, lambda s: s, 'gzip'), gz)
        self.assertEqual(self.intercept(gz, lambda s: s, 'gzip'), gz)

    def test_pretty_off_edit_sent_verbatim(self):
        self.view(True, False)
        ed = lambda s: s.replace('"hi"', '"a  b"')
        self.assertEqual(self.repeater(PLAIN, ed), PLAIN.replace(b'"hi"', b'"a  b"'))

    def test_select_all_paste_repeater(self):
        self.view(True, True)
        self.assertEqual(self.repeater(PLAIN, lambda s: '{"a":"x y"}'), b'{"a":"x y"}')

    def test_select_all_paste_intercept(self):
        self.view(True, True)
        self.assertEqual(self.intercept(PLAIN, lambda s: '{"a":"x y"}'), b'{"a":"x y"}')


def _check_settings_untouched():
    if settings_stamp() != _SETTINGS0:
        raise AssertionError('~/.mitmagick/settings.json was modified by %s' % __name__)


def tearDownModule():
    _check_settings_untouched()


if __name__ == '__main__':
    unittest.main()
