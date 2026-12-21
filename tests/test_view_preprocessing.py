"""Every human-readable pre-processing of request/response bodies is its own
checkbox in EVERY Options ▾ View section, so a body can be read either way:
readable, or exactly as it is. New: 'Decode HTML entities' (split from
Pretty-print) and 'Decode text' (off → every byte one char). Display only —
what is sent stays byte-exact. Settings are mocked (the settings file is never
written)."""
import types
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()
VIEW = ['Show media', 'Decompress bodies', 'Pretty-print bodies',
        'Decode HTML entities', 'Decode text']
UTF8 = 'café — ünïcode'.encode('utf-8')
HDRS = {'Content-Type': 'text/plain; charset=utf-8'}


def _labels(items):
    return [lbl[2:] if lbl[:1] in '☑☐' else lbl for lbl, _c in items
            if isinstance(lbl, str)]


def _view_rows(items):
    """The body-view checkbox labels in an Options list's View section, in
    order (other View checkboxes, e.g. Show duplicates, left out)."""
    out, inside = [], False
    for lbl, cmd in items:
        if cmd is None:
            inside = 'View' in str(lbl)
            continue
        if inside and isinstance(lbl, str) and lbl[:1] in '☑☐' \
                and lbl[2:] in VIEW:
            out.append(lbl[2:])
    return out


class Rows(unittest.TestCase):
    def test_body_view_rows_are_the_four_preprocessings(self):
        self.assertEqual(_labels(R.body_view_rows()), VIEW[1:])
        self.assertEqual(_labels(R.media_toggle_rows(crlf=False)), VIEW)

    def test_shared_toolkit_view_section(self):
        # Repeater (HTTP), Fuzzer, Proxy, Deobfuscator, Disassembler build their
        # Options ▾ with toolkit_items(show_media=True).
        items = R.toolkit_items(lambda: [], None, show_media=True, crlf=False,
                                reset_view=lambda: None)
        self.assertEqual(_view_rows(items), VIEW)
        import pathlib
        pkg = pathlib.Path(R.__file__).parent
        for mod, cls in (('dialogs', 'RepeaterDialog'), ('dialogs', 'FuzzerDialog'),
                         ('proxy', 'ProxyPanel'), ('tools', 'DeobfuscatorDialog'),
                         ('tools', 'DisassemblerDialog')):
            src = (pkg / (mod + '.py')).read_text(encoding='utf-8')
            body = src[src.index('class %s(' % cls):]
            body = body[:body.find('\nclass ', 1) if '\nclass ' in body[1:]
                        else len(body)]
            self.assertIn('show_media=True', body, cls)

    def test_new_toggles_persist(self):
        for toggle, key in ((R.toggle_entities, 'decode_entities'),
                            (R.toggle_text_decode, 'decode_text')):
            live = {}
            with mock.patch.object(R, '_live_settings', return_value=live), \
                    mock.patch.object(R, 'load_settings', return_value={}), \
                    mock.patch.object(R, 'save_settings') as save, \
                    mock.patch.object(R, '_refresh_body_boxes') as redraw:
                toggle()
            self.assertIs(live[key], False)
            self.assertIs(save.call_args.args[0][key], False)
            redraw.assert_called_once()

    def test_default_on(self):
        with mock.patch.object(R, '_live_settings', return_value={}):
            self.assertTrue(R.entities_enabled())
            self.assertTrue(R.text_decode_enabled())


class Compare(unittest.TestCase):
    A = {'id': 1, 'resp_head': 'HTTP/1.1 200 OK\nContent-Type: text/html',
         'resp_body': '<p>café doesn&#39;t</p>'}
    B = dict(A, id=2, resp_body='<p>x</p>')

    def diff(self, **kw):
        return '\n'.join(R.history_diff(self.A, self.B, 'response', **kw))

    def test_entities_independent_of_pretty(self):
        self.assertIn("doesn't", self.diff(pretty=False, entities=True))
        self.assertIn('&#39;', self.diff(pretty=True, entities=False))

    def test_decode_text_off_shows_bytes(self):
        self.assertIn('cafÃ©', self.diff(decode_text=False))
        self.assertIn('café', self.diff(decode_text=True))


@unittest.skipIf(_root is None, 'no display')
class Sections(unittest.TestCase):
    def setUp(self):
        self.top = R.tk.Toplevel(_root)
        self.top.withdraw()

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_site_structure_has_the_view_checkboxes(self):
        gp = R.GraphPanel(self.top)
        self.assertEqual(_view_rows(gp._options_items()), VIEW)

    def test_node_inspector(self):
        self.assertEqual(_view_rows(R.InfoPanel(self.top, None)._opt_items()), VIEW)

    def test_proxy_history(self):
        panel = types.SimpleNamespace(
            history=[], _history_win=None, on_save_node=None, on_repeat_node=None,
            on_fuzz_node=None, _import_har=lambda: None, _export_har=lambda: None)
        win = R.ProxyHistoryDialog(self.top, panel)
        self.addCleanup(win.destroy)
        self.assertEqual(_view_rows(win._history_options()), VIEW)

    def test_compare_popup_rows_and_rerender(self):
        a = {'id': 1, 'req_head': 'GET / HTTP/1.1', 'req_body': '',
             'resp_head': 'HTTP/1.1 200 OK\nContent-Type: text/html',
             'resp_body': '<p>doesn&#39;t</p>', 'method': 'GET', 'url': '/'}
        b = dict(a, id=2, resp_body='<p>no</p>')
        state = {'ent': True}
        with mock.patch.object(R, 'entities_enabled',
                               side_effect=lambda: state['ent']), \
                mock.patch.object(R, '_set_body_setting',
                                  side_effect=lambda k, v: state.update(ent=v)), \
                mock.patch.object(R, '_refresh_body_boxes'):
            d = R.HistoryDiffDialog(self.top, a, b, 'response')
            self.addCleanup(d.destroy)
            items = d._opt_items()
            self.assertEqual(_view_rows(items), VIEW)
            self.assertIn("doesn't", d._txt.get('1.0', 'end'))
            dict(items)[next(l for l, _c in items
                             if 'Decode HTML entities' in str(l))]()
            self.assertIn('&#39;', d._txt.get('1.0', 'end'))


@unittest.skipIf(_root is None, 'no display')
class DecodeTextBoxes(unittest.TestCase):
    def setUp(self):
        self.decode = True
        p = mock.patch.object(R, 'text_decode_enabled',
                              side_effect=lambda: self.decode)
        p.start()
        self.addCleanup(p.stop)
        self.top = R.tk.Toplevel(_root)
        (self.cont, self.rq, self.bd, self.rs,
         self.rb) = R._build_req_resp_fixed(self.top)
        self.cont.pack(fill='both', expand=True)
        self.rq.set_content('POST /t HTTP/1.1\nContent-Type: text/plain\n')

    def tearDown(self):
        self.top.destroy()
        settle()

    def text(self, box):
        return box.get('1.0', 'end-1c')

    def test_on_shows_text_off_shows_bytes(self):
        R.fill_body(self.rb, UTF8, HDRS)
        self.assertEqual(self.text(self.rb), UTF8.decode('utf-8'))
        self.decode = False
        R.fill_body(self.rb, UTF8, HDRS)
        self.assertEqual(self.text(self.rb), UTF8.decode('latin-1'))
        self.assertEqual(len(self.text(self.rb)), len(UTF8))     # 1 byte → 1 char
        self.assertIn('text not decoded', R.body_note(self.rb))

    def test_off_sends_byte_exact_unedited_and_edited(self):
        self.decode = False
        R.fill_body(self.bd, UTF8, HDRS)
        self.assertEqual(R.wire_body(self.bd), UTF8)
        self.bd.insert('end', 'X')
        self.assertEqual(R.wire_body(self.bd), UTF8 + b'X')

    def test_text_only_record_shows_its_bytes(self):
        self.decode = False
        R.fill_body(self.rb, None, HDRS, text='café')
        self.assertEqual(self.text(self.rb), 'cafÃ©')

    def test_ascii_body_unchanged_and_toggle_rerenders(self):
        self.decode = False
        R.fill_body(self.rb, b'{"a": 1}', {'Content-Type': 'application/json'})
        self.assertNotIn('text not decoded', R.body_note(self.rb))
        R.fill_body(self.rb, UTF8, HDRS)
        self.decode = True
        with mock.patch.object(R, '_set_body_setting'):
            R.toggle_text_decode()
        self.assertEqual(self.text(self.rb), UTF8.decode('utf-8'))


if __name__ == '__main__':
    unittest.main()
