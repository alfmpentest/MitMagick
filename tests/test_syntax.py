"""ZAP-style syntax highlighting backend (mitmagick/syntax.py).

Contract (backend):
  detect_lang(ctype, text) -> 'http-headers'|'js'|'json'|'html'|'xml'|'css'|'form'|'text'
  highlight_spans(text, lang) -> [(tag, start, end)] char offsets, sorted,
      non-overlapping, start<end; [] when len(text) > SYNTAX_MAX_CHARS.
  SYNTAX_TAGS == SYNTAX_COLORS keys; SYNTAX_COLORS[tag] = {foreground, font_style}.
  Aliases: 'javascript' -> js, 'http' -> http-headers.
"""
import re
import time
import unittest

from _bootstrap import mitmagick

LANDED = hasattr(mitmagick, "highlight_spans")
need_syntax = unittest.skipUnless(LANDED, "mitmagick/syntax.py not landed yet")

LANGS = ("http-headers", "js", "json", "html", "xml", "css", "form", "text")


def spans(text, lang):
    return mitmagick.highlight_spans(text, lang)


def tagged(text, lang, tag):
    """Texts of every span carrying `tag`."""
    return [text[s:e] for t, s, e in spans(text, lang) if t == tag]


def tag_at(text, lang, start, end):
    """Tags of spans overlapping [start, end)."""
    return [t for t, s, e in spans(text, lang) if s < end and e > start]


SAMPLES = {
    "js": 'var foo = "x"; // c\nfunction f(a){ return /re+/g.test(a) ? 1.5e3 : null; }\n'
          "/* block\n comment */ let s = 'it\\'s'; const t = `tpl ${a}`;",
    "json": '{"name": "bob", "age": 3, "ok": true, "x": null, "arr": [1, -2.5e3, "s"],'
            ' "nested": {"k\\"q": "v"}}',
    "html": '<!DOCTYPE html><html><!-- c --><a href="/x" class=y data-z=\'q\'>hi</a>'
            "<script>var a = 1;</script><br/></html>",
    "xml": '<?xml version="1.0"?><root a="1"><!-- c --><![CDATA[x<y]]><b>t</b></root>',
    "css": "body { color: #fff; margin: 0 1px; } /* c */ .a:hover{content:\"x\"}",
    "form": "a=1&b=2&c=%20x+y&empty=&flag",
    "http-headers": "POST /api/x?y=1 HTTP/1.1\r\nHost: ex.com\r\nContent-Type: "
                    "application/json\r\nX-Empty:\r\n\r\n",
    "text": "just some plain text, var function 123",
}
RESPONSE_HEAD = "HTTP/1.1 404 Not Found\nContent-Type: text/html\nSet-Cookie: a=b; Path=/"


@need_syntax
class Invariants(unittest.TestCase):
    def _check(self, text, lang):
        out = spans(text, lang)
        self.assertIsInstance(out, list)
        prev_end = 0
        for item in out:
            self.assertEqual(len(item), 3, item)
            tag, s, e = item
            self.assertIn(tag, mitmagick.SYNTAX_TAGS, item)
            self.assertIsInstance(s, int)
            self.assertIsInstance(e, int)
            self.assertTrue(0 <= s < e <= len(text), (item, len(text)))
            self.assertGreaterEqual(s, prev_end, f"overlap/unsorted at {item}")
            prev_end = e

    def test_samples(self):
        for lang, text in SAMPLES.items():
            with self.subTest(lang=lang):
                self._check(text, lang)
        self._check(RESPONSE_HEAD, "http-headers")

    def test_every_lang_on_every_sample(self):
        """Mismatched lang/text must still produce valid spans, not crash."""
        for lang in LANGS:
            for name, text in SAMPLES.items():
                with self.subTest(lang=lang, sample=name):
                    self._check(text, lang)

    def test_empty_text(self):
        for lang in LANGS:
            with self.subTest(lang=lang):
                self.assertEqual(spans("", lang), [])

    def test_unknown_lang(self):
        self.assertEqual(spans("var a = 1;", "brainfuck"), [])
        self.assertEqual(spans("var a = 1;", "text"), [])

    def test_aliases(self):
        self.assertEqual(spans(SAMPLES["js"], "javascript"), spans(SAMPLES["js"], "js"))
        self.assertEqual(spans(RESPONSE_HEAD, "http"), spans(RESPONSE_HEAD, "http-headers"))

    def test_unterminated_constructs(self):
        cases = [("js", 'var s = "abc'), ("js", "/* never closed"),
                 ("js", "`tpl"), ("json", '{"a": "b'), ("html", "<a href=\"x"),
                 ("html", "<!-- open"), ("css", "a { color: red"),
                 ("xml", "<![CDATA[ x"), ("http-headers", "GET")]
        for lang, text in cases:
            with self.subTest(lang=lang, text=text):
                self._check(text, lang)

    def test_unicode_offsets_are_chars(self):
        text = 'var é = "ü✓"; // ñ'
        self.assertEqual(tagged(text, "js", "string"), ['"ü✓"'])
        self.assertEqual(tagged(text, "js", "comment"), ["// ñ"])


@need_syntax
class Colors(unittest.TestCase):
    def test_tags_equal_color_keys(self):
        self.assertEqual(set(mitmagick.SYNTAX_TAGS), set(mitmagick.SYNTAX_COLORS))
        self.assertEqual(len(set(mitmagick.SYNTAX_TAGS)), len(mitmagick.SYNTAX_TAGS))

    def test_expected_tag_vocabulary(self):
        expected = {"keyword", "string", "number", "comment", "punct", "tag", "attr",
                    "attrval", "header_name", "header_value", "status", "method",
                    "url", "json_key", "boolean_null", "regex"}
        self.assertTrue(expected <= set(mitmagick.SYNTAX_TAGS),
                        expected - set(mitmagick.SYNTAX_TAGS))

    def test_color_shape(self):
        for tag, spec in mitmagick.SYNTAX_COLORS.items():
            with self.subTest(tag=tag):
                self.assertRegex(spec["foreground"], r"^#[0-9A-Fa-f]{6}$")
                self.assertIn(spec["font_style"],
                              ("normal", "bold", "italic", "bold italic"))

    def test_key_vs_value_distinguishable(self):
        c = mitmagick.SYNTAX_COLORS
        self.assertNotEqual(c["json_key"], c["string"])
        self.assertNotEqual(c["header_name"], c["header_value"])
        self.assertNotEqual(c["keyword"], c["string"])


@need_syntax
class JavaScript(unittest.TestCase):
    def test_pm_example(self):
        text = 'var foo = "x"; // c'
        out = spans(text, "js")
        self.assertIn(("keyword", 0, 3), out)
        self.assertEqual(tag_at(text, "js", 4, 7), [], "identifier 'foo' must stay plain")
        self.assertEqual(tagged(text, "js", "string"), ['"x"'])
        self.assertEqual(tagged(text, "js", "comment"), ["// c"])

    def test_backend_example(self):
        text = "var foo = 1;"
        out = spans(text, "js")
        self.assertIn(("keyword", 0, 3), out)
        self.assertIn(("number", 10, 11), out)
        self.assertEqual(tag_at(text, "js", 4, 7), [])

    def test_keyword_inside_identifier_not_tagged(self):
        text = "variable = format + newValue;"
        self.assertEqual(tagged(text, "js", "keyword"), [])

    def test_keyword_inside_string_and_comment(self):
        text = 'x = "var if return"; // function'
        self.assertEqual(tagged(text, "js", "keyword"), [])
        self.assertEqual(tagged(text, "js", "string"), ['"var if return"'])

    def test_quote_inside_comment_does_not_open_string(self):
        text = "// don't\nvar a = 1;"
        self.assertEqual(tagged(text, "js", "string"), [])
        self.assertIn("var", tagged(text, "js", "keyword"))

    def test_escaped_quotes(self):
        text = r"s = 'it\'s'; t = 1;"
        self.assertEqual(tagged(text, "js", "string"), [r"'it\'s'"])
        self.assertEqual(tagged(text, "js", "number"), ["1"])

    def test_block_comment_multiline(self):
        text = "/* a\nb */ let x;"
        self.assertEqual(tagged(text, "js", "comment"), ["/* a\nb */"])
        self.assertEqual(tagged(text, "js", "keyword"), ["let"])

    def test_number_in_identifier_not_tagged(self):
        self.assertEqual(tagged("a1 = b2c;", "js", "number"), [])

    def test_common_keywords(self):
        text = ("function f(){ if (a) { return new X(); } else { for (const k of o)"
                " { while (true) break; } } }")
        kws = set(tagged(text, "js", "keyword"))
        self.assertTrue({"function", "if", "return", "new", "else", "for",
                         "const", "while", "break"} <= kws, kws)


@need_syntax
class Json(unittest.TestCase):
    TEXT = '{"name": "bob", "age": 3, "ok": true, "x": null, "f": false}'

    def test_keys_vs_values(self):
        keys = [k.strip('"') for k in tagged(self.TEXT, "json", "json_key")]
        self.assertEqual(keys, ["name", "age", "ok", "x", "f"])
        self.assertEqual(tagged(self.TEXT, "json", "string"), ['"bob"'])
        self.assertEqual(tagged(self.TEXT, "json", "number"), ["3"])
        self.assertEqual(tagged(self.TEXT, "json", "boolean_null"),
                         ["true", "null", "false"])

    def test_key_not_also_string(self):
        for t, s, e in spans(self.TEXT, "json"):
            if self.TEXT[s:e].strip('"') == "name":
                self.assertEqual(t, "json_key")

    def test_string_in_array_is_value(self):
        text = '{"a": ["x", "y"], "b": {"c": "d"}}'
        keys = [k.strip('"') for k in tagged(text, "json", "json_key")]
        self.assertEqual(keys, ["a", "b", "c"])
        self.assertEqual(tagged(text, "json", "string"), ['"x"', '"y"', '"d"'])

    def test_negative_and_exponent_numbers(self):
        nums = tagged('[-1, 2.5, 3e10, -4.2E-3]', "json", "number")
        self.assertEqual(nums, ["-1", "2.5", "3e10", "-4.2E-3"])

    def test_escaped_quote_in_key(self):
        text = '{"a\\"b": 1}'
        self.assertEqual(tagged(text, "json", "json_key"), ['"a\\"b"'])
        self.assertEqual(tagged(text, "json", "number"), ["1"])

    def test_colon_inside_string_value(self):
        text = '{"url": "http://x:8080/"}'
        self.assertEqual(len(tagged(text, "json", "json_key")), 1)
        self.assertEqual(tagged(text, "json", "string"), ['"http://x:8080/"'])


@need_syntax
class Html(unittest.TestCase):
    def test_tags_attrs_values(self):
        text = '<a href="/x" class=y>hi</a><!-- c -->'
        tags = " ".join(tagged(text, "html", "tag"))
        self.assertIn("a", tags)
        self.assertEqual(tagged(text, "html", "attr"), ["href", "class"])
        vals = [v.strip("\"'") for v in tagged(text, "html", "attrval")]
        self.assertEqual(vals, ["/x", "y"])
        self.assertEqual(tagged(text, "html", "comment"), ["<!-- c -->"])
        hi = text.index("hi")
        self.assertEqual(tag_at(text, "html", hi, hi + 2), [], "text content stays plain")

    def test_attr_not_tagged_in_text(self):
        text = "<p>href=x class</p>"
        self.assertEqual(tagged(text, "html", "attr"), [])

    def test_comment_hides_tags(self):
        text = "<!-- <b>x</b> -->"
        self.assertEqual(tagged(text, "html", "comment"), [text])
        self.assertEqual(tagged(text, "html", "tag"), [])

    def test_single_quoted_and_dashed_attr(self):
        text = "<div data-x='1' aria-label=\"q\"></div>"
        self.assertEqual(tagged(text, "html", "attr"), ["data-x", "aria-label"])

    def test_xml(self):
        text = '<root a="1"><!-- c --><b>t</b></root>'
        self.assertIn("a", tagged(text, "xml", "attr"))
        self.assertEqual(tagged(text, "xml", "comment"), ["<!-- c -->"])
        self.assertTrue(tagged(text, "xml", "tag"))


@need_syntax
class HttpHeaders(unittest.TestCase):
    def test_request(self):
        text = "GET /path?q=1 HTTP/1.1\nHost: ex.com\nX-A: b c"
        self.assertEqual(tagged(text, "http-headers", "method"), ["GET"])
        self.assertEqual(tagged(text, "http-headers", "url"), ["/path?q=1"])
        self.assertEqual(tagged(text, "http-headers", "header_name"), ["Host", "X-A"])
        vals = [v.strip() for v in tagged(text, "http-headers", "header_value")]
        self.assertEqual(vals, ["ex.com", "b c"])

    def test_response_status(self):
        st = " ".join(tagged(RESPONSE_HEAD, "http-headers", "status"))
        self.assertIn("404", st)
        self.assertEqual(tagged(RESPONSE_HEAD, "http-headers", "header_name"),
                         ["Content-Type", "Set-Cookie"])

    def test_crlf_offsets(self):
        text = "GET / HTTP/1.1\r\nHost: ex.com\r\n"
        self.assertEqual(tagged(text, "http-headers", "header_name"), ["Host"])
        for v in tagged(text, "http-headers", "header_value"):
            self.assertNotIn("\r", v)

    def test_colon_in_value(self):
        text = "GET / HTTP/1.1\nReferer: http://a:1/b"
        self.assertEqual(tagged(text, "http-headers", "header_name"), ["Referer"])
        vals = [v.strip() for v in tagged(text, "http-headers", "header_value")]
        self.assertEqual(vals, ["http://a:1/b"])

    def test_body_after_blank_line_not_headers(self):
        text = "HTTP/1.1 200 OK\nA: b\n\nNot: a header"
        self.assertEqual(tagged(text, "http-headers", "header_name"), ["A"])


@need_syntax
class Css(unittest.TestCase):
    def test_word_value_is_attrval(self):
        text = "a{color:red}"
        self.assertEqual(tagged(text, "css", "attr"), ["color"])
        self.assertEqual(tagged(text, "css", "attrval"), ["red"])

    def test_number_and_word_values(self):
        text = "p { margin: 0 auto; }"
        self.assertEqual(tagged(text, "css", "number"), ["0"])
        self.assertEqual(tagged(text, "css", "attrval"), ["auto"])
        self.assertEqual(tagged(text, "css", "attr"), ["margin"])

    def test_media_query_word(self):
        text = "@media screen { a { color: blue } }"
        self.assertIn("screen", tagged(text, "css", "attrval"))
        self.assertIn("blue", tagged(text, "css", "attrval"))

    def test_property_name_not_attrval(self):
        text = "a{color:red;background-color:white}"
        self.assertNotIn("color", tagged(text, "css", "attrval"))
        self.assertEqual(tagged(text, "css", "attr"), ["color", "background-color"])


@need_syntax
class Form(unittest.TestCase):
    def test_pairs(self):
        text = "a=1&b=2"
        self.assertEqual(tagged(text, "form", "attr"), ["a", "b"])
        self.assertEqual(tagged(text, "form", "attrval"), ["1", "2"])
        self.assertIn("&", tagged(text, "form", "punct"))


@need_syntax
class DetectLang(unittest.TestCase):
    def test_by_ctype(self):
        cases = [("application/javascript", "js"), ("text/javascript; charset=utf-8", "js"),
                 ("application/json", "json"), ("application/problem+json", "json"),
                 ("text/html", "html"), ("application/xhtml+xml", ("html", "xml")),
                 ("application/xml", "xml"), ("text/xml", "xml"),
                 ("text/css", "css"),
                 ("application/x-www-form-urlencoded", "form"),
                 ("text/plain", "text")]
        for ctype, lang in cases:
            with self.subTest(ctype=ctype):
                got = mitmagick.detect_lang(ctype, "")
                if isinstance(lang, tuple):
                    self.assertIn(got, lang)
                else:
                    self.assertEqual(got, lang)

    def test_sniff_without_ctype(self):
        cases = [('{"a": 1}', "json"), ("[1, 2]", "json"),
                 ("<!DOCTYPE html><html></html>", "html"),
                 ('<?xml version="1.0"?><a/>', "xml"),
                 ("GET / HTTP/1.1\nHost: x", "http-headers"),
                 ("HTTP/1.1 200 OK\nA: b", "http-headers")]
        for text, lang in cases:
            with self.subTest(text=text):
                self.assertEqual(mitmagick.detect_lang("", text), lang)

    def test_never_empty(self):
        for ctype, text in (("", ""), (None, ""), ("application/octet-stream", "\x00\x01"),
                            ("", "hello")):
            with self.subTest(ctype=ctype, text=text):
                self.assertIn(mitmagick.detect_lang(ctype, text), LANGS)


@need_syntax
class CapAndPerformance(unittest.TestCase):
    def test_cap_constant(self):
        self.assertEqual(mitmagick.SYNTAX_MAX_CHARS, 1_000_000)
        self.assertEqual(mitmagick.MAX_HIGHLIGHT_CHARS, mitmagick.SYNTAX_MAX_CHARS)

    def test_over_cap_empty(self):
        text = "var a = 1;\n" * (mitmagick.SYNTAX_MAX_CHARS // 11 + 1)
        self.assertGreater(len(text), mitmagick.SYNTAX_MAX_CHARS)
        t0 = time.perf_counter()
        self.assertEqual(spans(text, "js"), [])
        self.assertLess(time.perf_counter() - t0, 0.5)

    def _timed(self, text, lang, budget):
        t0 = time.perf_counter()
        out = spans(text, lang)
        dt = time.perf_counter() - t0
        self.assertLess(dt, budget, f"{lang} {len(text)} chars took {dt:.2f}s")
        return out

    def test_large_inputs_under_cap(self):
        n = 300_000
        cases = {
            "js": (SAMPLES["js"] + "\n") * (n // len(SAMPLES["js"])),
            "json": "[" + ",".join(['{"k": "v", "n": 1, "b": true}'] * (n // 30)) + "]",
            "html": SAMPLES["html"] * (n // len(SAMPLES["html"])),
            "css": SAMPLES["css"] * (n // len(SAMPLES["css"])),
            "http-headers": "GET / HTTP/1.1\n" + "X-H: v\n" * (n // 7),
        }
        for lang, text in cases.items():
            with self.subTest(lang=lang):
                self.assertTrue(self._timed(text, lang, 5.0))

    def test_pathological_no_backtracking(self):
        """Inputs that blow up naive regexes (catastrophic backtracking)."""
        cases = [("js", '"' + "\\" * 50_001), ("js", "/*" + "*" * 100_000),
                 ("js", "/" * 100_000), ("json", '{"' + "a" * 200_000),
                 ("html", "<" * 100_000), ("html", "<a " + "b=" * 50_000),
                 ("css", "{" * 100_000), ("form", "&=" * 100_000),
                 ("http-headers", ":" * 100_000)]
        for lang, text in cases:
            with self.subTest(lang=lang, head=text[:6]):
                self._timed(text, lang, 3.0)


if __name__ == "__main__":
    unittest.main()
