"""Options ▸ View ▸ Decode HTML entities (its own checkbox, independent of
Pretty-print bodies) decodes HTML character references (&#39; → ') in EVERY
body box — read-only (History, Node Inspector, responses) and editable (Proxy
intercept, Repeater, Fuzzer) — and in Compare. Display only: an unedited box
sends its original bytes; an edited one keeps the references the user did not
touch and sends what the user typed verbatim. Settings are mocked."""
import unittest
from unittest import mock

from _bootstrap import mitmagick as R
from _tk import root, settle

_root = root()
HTML = (b"<html><body><div>That doesn&#39;t look &amp; &lt;ok&gt; "
        b"&copy;</div></body></html>")
HDRS = {'Content-Type': 'text/html; charset=utf-8'}


class Pure(unittest.TestCase):
    def test_decode_map(self):
        dec, spans = R.entity_decode_map('a&#39;b&amp;c&#x27;')
        self.assertEqual(dec, "a'b&c'")
        self.assertEqual(len(spans), 3)

    def test_form_body_untouched(self):
        for t in ('a=1&copy=2&lt=3', 'x=&amp', '&#0;', '&#1;', '&bogus;'):
            self.assertEqual(R.entity_decode(t), t)

    def test_undecode_roundtrip_unedited(self):
        src = 'x &#39;y&#39; &amp; z'
        dec, spans = R.entity_decode_map(src)
        self.assertEqual(R.entity_undecode_edit(src, dec, dec, spans), src)

    def test_undecode_keeps_untouched_entities(self):
        src = 'doesn&#39;t &amp; more'
        dec, spans = R.entity_decode_map(src)
        edited = dec.replace('more', 'less')
        self.assertEqual(R.entity_undecode_edit(src, dec, edited, spans),
                         'doesn&#39;t &amp; less')

    def test_undecode_typed_text_verbatim(self):
        src = 'a&#39;b'
        dec, spans = R.entity_decode_map(src)
        self.assertEqual(R.entity_undecode_edit(src, dec, dec + "'c", spans),
                         "a&#39;b'c")
        # deleting the decoded char deletes the whole reference
        self.assertEqual(R.entity_undecode_edit(src, dec, 'ab', spans), 'ab')

    def test_history_diff_decodes_when_pretty(self):
        a = {'id': 1, 'resp_head': 'HTTP/1.1 200 OK\nContent-Type: text/html',
             'resp_body': '<p>doesn&#39;t</p>'}
        b = dict(a, id=2, resp_body='<p>does</p>')
        on = '\n'.join(R.history_diff(a, b, 'response', pretty=True))
        off = '\n'.join(R.history_diff(a, b, 'response', pretty=False))
        self.assertIn("doesn't", on)
        self.assertNotIn('&#39;', on)
        self.assertIn('&#39;', off)


@unittest.skipIf(_root is None, 'no display')
class Boxes(unittest.TestCase):
    def setUp(self):
        self.pretty = True
        self.entities = True
        for name, fn in (('pretty_enabled', lambda: self.pretty),
                         ('entities_enabled', lambda: self.entities)):
            p = mock.patch.object(R, name, side_effect=fn)
            p.start()
            self.addCleanup(p.stop)
        self.top = R.tk.Toplevel(_root)
        # request side editable (Proxy intercept / Repeater), response read-only
        (self.cont, self.rq, self.bd, self.rs,
         self.rb) = R._build_req_resp_fixed(self.top)
        self.cont.pack(fill='both', expand=True)
        self.rq.set_content('POST /t HTTP/1.1\nContent-Type: text/html\n')
        self.rs.set_content('HTTP/1.1 200 OK\nContent-Type: text/html\n')

    def tearDown(self):
        self.top.destroy()
        settle()

    def text(self, box):
        return box.get('1.0', 'end-1c')

    def test_both_boxes_decode(self):
        for box in (self.bd, self.rb):
            R.fill_body(box, HTML, HDRS)
            t = self.text(box)
            self.assertIn("doesn't", t)
            self.assertIn('&', t)
            self.assertIn('©', t)
            for ref in ('&#39;', '&amp;', '&lt;', '&copy;'):
                self.assertNotIn(ref, t)
            self.assertIn('decoded HTML entities', R.body_note(box))

    def test_entities_off_shows_references(self):
        self.entities = False
        for box in (self.bd, self.rb):
            R.fill_body(box, HTML, HDRS)
            self.assertIn('&#39;', self.text(box))
            self.assertNotIn('decoded HTML entities', R.body_note(box))
        self.assertEqual(R.wire_body(self.bd), HTML)

    def test_entities_decoded_with_pretty_off(self):
        # Decoding is its own checkbox: Pretty-print off still decodes.
        self.pretty = False
        R.fill_body(self.rb, HTML, HDRS)
        self.assertIn("doesn't", self.text(self.rb))
        self.assertNotIn('pretty-printed', R.body_note(self.rb))

    def test_editable_unedited_sends_original(self):
        R.fill_body(self.bd, HTML, HDRS)
        self.assertEqual(R.read_body(self.bd), HTML)
        self.assertEqual(R.wire_body(self.bd), HTML)

    def test_editable_edit_keeps_untouched_references(self):
        R.fill_body(self.bd, HTML, HDRS)
        t = self.text(self.bd)
        i = t.index('look')
        self.bd.delete('1.0+%dc' % i, '1.0+%dc' % (i + 4))
        self.bd.insert('1.0+%dc' % i, "seem's")
        self.assertEqual(
            R.read_body(self.bd),
            HTML.replace(b'look', b"seem's"))

    def test_plain_set_content_editable(self):
        self.bd.set_content('q=doesn&#39;t')
        self.assertEqual(self.text(self.bd), "q=doesn't")
        self.assertEqual(R.body_source_text(self.bd), 'q=doesn&#39;t')
        self.bd.insert('end', '!')
        self.assertEqual(R.body_source_text(self.bd), 'q=doesn&#39;t!')


if __name__ == '__main__':
    unittest.main()
