"""Pretty-printed bodies: syntax.pretty_format re-indents JSON/JS/CSS/HTML/XML by
changing whitespace only (verified; else None → original shown); body boxes
show code pretty by default with a per-box Raw/Pretty switch; read_body keeps
returning the ORIGINAL bytes of an unedited formatted box (intercept forward)."""
import json
import re
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()
P = R.pretty_format


def squash(s):
    return re.sub(r'\s+', '', s)


class Formatter(unittest.TestCase):
    def check(self, text, lang):
        out = P(text, lang)
        self.assertIsNotNone(out)
        self.assertEqual(squash(out), squash(text))
        self.assertGreater(out.count('\n'), text.count('\n'))
        return out

    def test_json(self):
        src = json.dumps({'a': [1, {'b': 'x, y: {z}'}], 'e': {}}, separators=(',', ':'))
        out = self.check(src, 'json')
        self.assertEqual(json.loads(out), json.loads(src))
        self.assertIn('"x, y: {z}"', out)              # string untouched

    def test_js_strings_regex_comments_verbatim(self):
        src = ('function f(a,b){if(a){return a/b}else{x=/re[/;]x/g.test("s;{}");'
               '// c;{\ny=`t ${a};`}}')
        out = self.check(src, 'js')
        for frag in ('/re[/;]x/g', '"s;{}"', '// c;{', '`t ${a};`'):
            self.assertIn(frag, out)
        self.assertIn('} else {', out)

    def test_css_url_and_pseudo(self):
        src = 'a:hover{color:red;background:url(data:image/svg+xml;utf8,<svg/>)}'
        out = self.check(src, 'css')
        self.assertIn('a:hover {', out)
        self.assertIn('url(data:image/svg+xml;utf8,<svg/>)', out)

    def test_html_script_style_pre(self):
        src = ('<html><head><style>a{b:c}</style><script>var x=1;if(x){y()}</script>'
               '</head><body><p>Hi <b>there</b></p><pre>  a\n   b</pre></body></html>')
        out = self.check(src, 'html')
        self.assertIn('<pre>  a\n   b</pre>', out)        # verbatim incl. close tag
        self.assertIn('Hi <b>there</b>', out)              # inline stays inline

    def test_xml(self):
        out = self.check('<svg><g><rect/><text>hi</text></g></svg>', 'xml')
        self.assertIn('<text>hi</text>', out)

    def test_broken_input_shown_unformatted(self):
        for text, lang in (('{"a": [1, 2', 'json'), ('{"a":1,}', 'json'),
                           ('function(){{{', 'js'), ('f(a))', 'js'),
                           ('x="abc', 'js'), ('x="abc\\"', 'js'),
                           ('a{b:c', 'css'), ('/* open', 'css'),
                           ('<a><b></a>', 'xml'), ('<svg><g>', 'xml'),
                           ('<div><!-- x', 'html'), ('<div class="a"', 'html')):
            self.assertIsNone(P(text, lang), (lang, text))

    def test_valid_edge_cases_still_formatted(self):
        for text, lang in (('var s="a\\"b";f({})', 'js'), ("g('a\\\\')", 'js'),
                           ('x=`a${b}`;y={}', 'js'), ('{"a":{},"b":[]}', 'json'),
                           ('<ul><li>a<li>b</ul>', 'html'),       # optional end tags
                           ('a{}b{c:d}', 'css')):
            self.assertIsNotNone(P(text, lang), (lang, text))

    def test_not_formatted(self):
        self.assertIsNone(P('plain', 'text'))
        self.assertIsNone(P('', 'json'))
        self.assertIsNone(P('x' * (R.PRETTY_MAX_CHARS + 1), 'js'))
        self.assertEqual(R.PRETTY_MAX_CHARS, 1024 * 1024)
        self.assertEqual(R.body_size_label(R.PRETTY_MAX_CHARS), '1.0 MB')


class UnformatEdit(unittest.TestCase):
    """Edits made in the pretty display land in the ORIGINAL layout."""
    SRC = '{"a":1,"b":[2,3],"c":"x y"}'

    def edited(self, change):
        shown = P(self.SRC, 'json')
        return R._unformat_edit(self.SRC, shown, change(shown))

    def test_unedited(self):
        self.assertEqual(self.edited(lambda t: t), self.SRC)

    def test_value_change(self):
        self.assertEqual(self.edited(lambda t: t.replace('"a": 1', '"a": 42')),
                         '{"a":42,"b":[2,3],"c":"x y"}')

    def test_marker_insertion(self):
        self.assertEqual(self.edited(lambda t: t.replace('"x y"', '§"x y"§')),
                         '{"a":1,"b":[2,3],"c":§"x y"§}')

    def test_untouched_formatter_whitespace_stays_out(self):
        out = self.edited(lambda t: t.replace('"c": "x y"', '"c": "x y z"'))
        self.assertEqual(out, '{"a":1,"b":[2,3],"c":"x y z"}')

    def test_whitespace_edits_are_sent_verbatim(self):
        out = self.edited(lambda t: t.replace('"a": 1,', '"a": 1,\n\n'))
        self.assertEqual(re.sub(r'\s', '', out), re.sub(r'\s', '', self.SRC))
        self.assertIn('\n\n', out)                       # the user's edit, kept

    def test_token_edit_with_spaces_kept(self):
        self.assertEqual(self.edited(lambda t: t.replace('"x y"', '"x  y z"')),
                         '{"a":1,"b":[2,3],"c":"x  y z"}')

    def test_not_a_pretty_pair(self):
        self.assertIsNone(R._unformat_edit('abc', 'xyz', 'xyz!'))


@unittest.skipIf(_root is None, 'no display')
class Boxes(unittest.TestCase):
    def setUp(self):
        # never touch the user's settings file: the global switch is mocked
        self.pretty = True
        p = mock.patch.object(R, 'pretty_enabled', side_effect=lambda: self.pretty)
        p.start()
        self.addCleanup(p.stop)
        self.top = R.tk.Toplevel(_root)
        (self.cont, self.rq, self.bd, self.rs,
         self.rb) = R._build_req_resp_fixed(self.top, resp_editable=True)
        self.cont.pack(fill='both', expand=True)
        self.ro_head = R.Text95(self.top)
        self.ro = R.Text95(self.top)
        self.ro.pack()
        R.attach_syntax(self.ro_head, 'head')
        R.attach_syntax(self.ro, 'body', head=self.ro_head)
        self.ro_head.set_content('HTTP/1.1 200 OK\nContent-Type: application/json\n')
        self.rs.set_content('HTTP/1.1 200 OK\nContent-Type: application/json\n')

    def tearDown(self):
        self.top.destroy()
        settle()

    def test_no_stripe_above_body_boxes(self):
        R.fill_body(self.rb, b'\x00\x01{"a":1}', {'Content-Type': 'application/json'})
        _root.update()
        host = self.rb.master
        self.assertEqual([w for w in host.pack_slaves()
                          if w not in (self.rb,) and not isinstance(w, R.tk.Scrollbar)], [])

    def test_global_switch_rerenders(self):
        self.ro.set_content('{"a":1,"b":[2,3]}')
        self.assertGreater(int(self.ro.index('end-1c').split('.')[0]), 1)
        self.assertIn('pretty-printed JSON', R.body_note(self.ro))
        self.pretty = False
        R._refresh_body_boxes()
        self.assertEqual(self.ro.get('1.0', 'end-1c'), '{"a":1,"b":[2,3]}')
        self.assertEqual(R.body_note(self.ro), '')

    def test_editable_unedited_reads_original_bytes(self):
        raw = b'{"a":[1,2,{"b":"c"}]}'
        R.fill_body(self.rb, raw, {'Content-Type': 'application/json'})
        self.assertIn('\n', self.rb.get('1.0', 'end-1c'))   # shown formatted
        self.assertEqual(R.read_body(self.rb), raw)          # forwards original

    def test_edit_in_pretty_view_lands_in_original_layout(self):
        R.fill_body(self.rb, b'{"a":1,"b":[2,3]}', {'Content-Type': 'application/json'})
        cur = self.rb.get('1.0', 'end-1c')
        self.rb.delete('1.0', 'end')
        self.rb.insert('1.0', cur.replace('"a": 1', '"a": 7'))
        self.assertEqual(R.read_body(self.rb), b'{"a":7,"b":[2,3]}')
        self.assertEqual(R.body_source_text(self.rb), '{"a":7,"b":[2,3]}')

    def test_editable_plain_set_content_not_formatted(self):
        self.rb.set_content('{"a":1}')                        # e.g. Repeater editor
        self.assertEqual(self.rb.get('1.0', 'end-1c'), '{"a":1}')

    def test_binary_never_formatted(self):
        R.fill_body(self.rb, b'{"a":\x00\xff1}', {'Content-Type': 'application/json'})
        self.assertEqual(R.read_body(self.rb), b'{"a":\x00\xff1}')
        self.assertNotIn('pretty', R.body_note(self.rb))


if __name__ == '__main__':
    unittest.main()
