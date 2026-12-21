"""The deobfuscator engine. It is static: these only inspect its output text. The
deob_obf_* fixtures are tests/fixtures/deob_obf_source.js run through
javascript-obfuscator with different options."""
import pathlib
import re
import unittest

from _bootstrap import mitmagick as R

FIX = pathlib.Path(__file__).parent / 'fixtures'


def run(src, kind='auto'):
    return R.deobfuscate(src, kind)


def squash(text):
    return re.sub(r'\s', '', text)


class LoginPage(unittest.TestCase):
    """A real obfuscated login page: the HTML stays, the script reads plainly."""

    @classmethod
    def setUpClass(cls):
        cls.r = run((FIX / 'deob_login.html').read_text())

    def test_strings_resolve_with_the_rotation_applied(self):
        for want in ("document.getElementById('pass').value",
                     "checkpass.substring(0, 8)=='academy{'",
                     "checkpass.substring(8, 16)=='not_this'",
                     "checkpass.substring(16, 24)=='_again_6'",
                     "checkpass.substring(24, 32)=='40f59}'",
                     "alert('Password Verified')",
                     "alert('Incorrect password')"):
            self.assertIn(want, self.r.text)

    def test_machinery_is_gone(self):
        for gone in ('_0x', 'push', 'shift', '0x1b3'):
            self.assertNotIn(gone, self.r.text)

    def test_markup_stays(self):
        self.assertIn('<title>Secure Login Portal V2.0</title>', self.r.text)
        self.assertIn('src="md5.js"', self.r.text)
        self.assertIn('onclick="verify(); return false;"', self.r.text)

    def test_notes_say_what_happened(self):
        joined = ' '.join(self.r.notes)
        self.assertIn('Rotated string array by 5', joined)
        self.assertIn('Removed the decoder', joined)


class RealObfuscatorOutput(unittest.TestCase):
    """Every encoding and rotation style of javascript-obfuscator."""
    STRINGS = ("'s3cr3t-π-value'", "'/api/v1/users'", "'granted'", "'Hello, '")

    def _check(self, name):
        out = run((FIX / ('deob_obf_%s.js' % name)).read_text()).text
        for s in self.STRINGS:
            self.assertIn(s, out, name)
        self.assertNotIn('parseInt', out, name)
        self.assertNotIn('_0x', out, name)
        return out

    def test_checksum_rotation(self):
        out = self._check('default')
        self.assertIn('console.log(greet(\'world\', 3))', out)

    def test_rc4(self):
        self._check('rc4')

    def test_base64(self):
        self._check('base64')

    def test_function_wrappers(self):
        self._check('wrappers_fn')

    def test_declarator_lists(self):
        self._check('simplify')

    def test_high_preset_decodes_strings_and_owns_up_to_the_rest(self):
        r = run((FIX / 'deob_obf_high.js').read_text())
        for s in self.STRINGS:
            self.assertIn(s, r.text)
        self.assertTrue(any('not undone' in n for n in r.notes), r.notes)


class Passes(unittest.TestCase):
    def test_packer(self):
        src = (r"""eval(function(p,a,c,k,e,d){while(c--){if(k[c]){p=p.replace("""
               r"""new RegExp('\\b'+c.toString(a)+'\\b','g'),k[c])}}return p}"""
               r"""('0.1("2 3");',4,4,'console|log|hello|world'.split('|'),0,{}))""")
        self.assertEqual(run(src).text.strip(), 'console.log("hello world");')

    def test_eval_of_a_constant_is_inlined(self):
        self.assertEqual(run("eval(atob('YWxlcnQoMSk7'));").text.strip(), 'alert(1);')

    def test_function_constructor_is_inlined(self):
        self.assertEqual(run("new Function('alert(1)')();").text.strip(), 'alert(1);')

    def test_eval_of_a_variable_stays(self):
        self.assertIn('eval(x)', run('eval(x);').text)

    def test_constant_calls(self):
        self.assertIn("'hi'", run('s=String.fromCharCode(104,105);').text)
        self.assertIn("'ab'", run("s=['a','b'].join('');").text)
        self.assertIn("'A B'", run("s=unescape('A%20B');").text)

    def test_literals(self):
        self.assertIn("'A\\n'", run(r"s='\x41\n';").text)
        self.assertIn('x=31', run('x=0x1f;').text)
        self.assertIn('a=true', run('a=!0;').text)
        self.assertIn('b=false', run('b=!1;').text)
        self.assertIn('c=undefined', run('c=void 0;').text)
        self.assertIn('d=true', run('d=!![];').text)
        self.assertIn('e=false', run('e=![];').text)

    def test_array_methods_on_a_negated_array_are_left(self):
        self.assertIn('![].length', run('f=![].length;').text)

    def test_three_part_concat(self):
        self.assertIn("'abc'", run("x='a'+'b'+'c';").text)

    def test_folding_respects_precedence(self):
        self.assertIn('y=7', run('y=1+2*3;').text)
        self.assertIn('z=a-1+2', run('z=a-1+2;').text)
        self.assertIn('w=a/2*3', run('w=a/2*3;').text)
        self.assertIn('n=-1', run('n=2-3;').text)
        self.assertIn("'b'.length", run("m='a'+'b'.length;").text)
        self.assertIn('q=7/2', run('q=7/2;').text)

    def test_bracket_access(self):
        self.assertIn('z.e', run("z['e'];").text)
        self.assertIn("y['c-d']", run("y['c-d'];").text)
        self.assertIn("return ['b']", run("function f(){return ['b'];}").text)
        self.assertIn("x=['a']", run("x=['a'];").text)

    def test_strings_comments_and_regexes_are_not_tokens_to_rewrite(self):
        out = run("""s='0x10 !0 _0xabc'; // 0x10 !0
r=/0x10['"]/g; d=a/b/c;""").text
        self.assertIn("'0x10 !0 _0xabc'", out)
        self.assertIn('// 0x10 !0', out)
        self.assertIn("/0x10['\"]/g", out)
        self.assertIn('d=a/b/c', out)

    def test_templates_are_left_alone(self):
        self.assertIn("`x${'b'+'c'}y`", run("a=`x${'b'+'c'}y`;").text)

    def test_identifier_rename_avoids_names_in_use(self):
        out = run('var _0xabc=v1; g(_0xabc);').text
        self.assertIn('v2=v1', out)
        self.assertIn('g(v2)', out)


class NumberPropagation(unittest.TestCase):
    def test_single_assignment(self):
        self.assertIn('f(8)', run('split=4; f(split*2);').text)

    def test_not_when_written_twice(self):
        self.assertIn('f(n*2)', run('n=4; n=5; f(n*2);').text)

    def test_not_when_incremented(self):
        self.assertIn('f(n*2)', run('n=4; n++; f(n*2);').text)

    def test_not_when_read_first(self):
        self.assertIn('n*2', run('function a(){return n*2} n=3; a();').text)

    def test_not_when_a_parameter_shares_the_name(self):
        self.assertIn('split*2', run('split=4; function f(split){return split*2}').text)

    def test_properties_and_keys_are_not_the_variable(self):
        out = run('n=4; o.n; p={n:1}; q={n}; f(n);').text
        self.assertIn('o.n', out)
        self.assertIn('n:1', out)
        self.assertRegex(out, r'q=\{\s*n\s*\}')
        self.assertIn('f(4)', out)


class LooksLikeADecoderButIsNot(unittest.TestCase):
    def test_a_function_with_side_effects_is_kept(self):
        out = run("var names=['a','b']; function show(i){console.log(names[i]);} show(0);").text
        self.assertIn("names=['a', 'b']", out)
        self.assertIn('show(0)', out)

    def test_a_function_reading_outside_names_is_kept(self):
        out = run("var names=['a','b']; function get(i){return names[i]+other;} get(1);").text
        self.assertIn('get(1)', out)

    def test_short_alias_in_two_scopes_is_not_an_alias(self):
        src = ("var _0xa=['x','y'];var _0xd=function(i){i=i-0;var v=_0xa[i];return v;};"
               "function f(){var a=_0xd;return a(0);}function g(a){return a(1);}")
        out = run(src).text
        self.assertIn('return a(1)', out)    # g's own parameter, not the decoder
        self.assertIn('a(0)', out)           # so `a` is not trusted as an alias


class Partial(unittest.TestCase):
    def test_unresolvable_index_keeps_the_machinery_and_says_so(self):
        src = ("var _0xa=['x','y'];var _0xd=function(i){i=i-0;var v=_0xa[i];return v;};"
               "f(_0xd(0));g(_0xd(k));")
        r = run(src)
        self.assertIn("f('x')", r.text)
        self.assertIn("'x', 'y'", r.text)      # still needed by the unresolved call
        self.assertTrue(any('could not be resolved' in n for n in r.notes), r.notes)

    def test_decoder_shared_between_script_blocks(self):
        page = ("<html><script>var _0xa=['x','y'];var _0xd=function(i){i=i-0;var v=_0xa[i];"
                "return v;};</script><p>hi</p><script>f(_0xd(1));</script></html>")
        out = run(page).text
        self.assertIn("f('y')", out)
        self.assertNotIn('_0x', out)
        self.assertIn('<p>hi</p>', out)


class WholeScriptEncodings(unittest.TestCase):
    """deob_enc_* are deob_enc_source.js through each real encoder; every one was
    run in Node and printed the same as the source before being saved here."""
    SOURCE = (FIX / 'deob_enc_source.js').read_text().strip()

    def _check(self, name, kind):
        src = (FIX / ('deob_enc_%s.js' % name)).read_text()
        for k in (kind, 'auto'):
            r = run(src, k)
            self.assertEqual(squash(r.text), squash(self.SOURCE), '%s as %s' % (name, k))
            self.assertTrue(r.found)

    def test_jsfuck(self):
        self._check('jsfuck', 'jsfuck')

    def test_jsfuck_wrapped_in_eval(self):
        self._check('jsfuck_eval', 'jsfuck')

    def test_aaencode(self):
        self._check('aaencode', 'aaencode')

    def test_jjencode(self):
        self._check('jjencode', 'jjencode')

    def test_jjencode_other_variable_name(self):
        self._check('jjencode_name', 'jjencode')

    def test_every_printable_character_through_jsfuck(self):
        src = (FIX / 'deob_enc_jsfuck_ascii.js').read_text()
        out = run(src, 'jsfuck').text
        for ch in 'azAZ09!#$%&()*+,-./:;<=>?@[]^_`{|}~':
            self.assertIn(ch, out)


class Kinds(unittest.TestCase):
    """Each dropdown type does its own job and says when there is nothing to do."""
    OBF = (FIX / 'deob_obf_default.js')

    def test_every_kind_runs(self):
        self.assertEqual(len({k for k, _l in R.DEOB_KINDS}), len(R.DEOB_KINDS))
        for key, _label in R.DEOB_KINDS:
            r = run("var _0xa=1; s='\\x41'+'b'; eval('x');", key)
            self.assertTrue(r.notes, key)

    def test_string_array_only_touches_the_string_array(self):
        out = run(self.OBF.read_text(), 'stringarray').text
        self.assertIn("'s3cr3t-π-value'", out)
        self.assertNotIn('_0x', out)

    def test_string_array_leaves_eval_alone(self):
        self.assertIn('eval', run("eval('x');", 'stringarray').text)

    def test_packer_only(self):
        src = (r"""eval(function(p,a,c,k,e,d){return p}('0.1(2);x=0x10;',3,3,"""
               r"""'a|b|c'.split('|'),0,{}))""")
        r = run(src, 'packer')
        self.assertIn('a.b(c)', r.text)
        self.assertIn('0x10', r.text)      # no literal clean-up in this mode

    def test_eval_only(self):
        self.assertEqual(run("eval(atob('YSgxKTs='));", 'eval').text.strip(), 'a(1);')

    def test_calls_only(self):
        r = run("s=String.fromCharCode(104,105);t=0x10;", 'calls')
        self.assertIn("'hi'", r.text)
        self.assertIn('0x10', r.text)

    def test_constant_folding_only(self):
        r = run("x=0x10+1;y=_0xabc;", 'fold')
        self.assertIn('x=17', r.text)
        self.assertIn('_0xabc', r.text)

    def test_rename_only(self):
        r = run("x=0x10;y=_0xabc;", 'rename')
        self.assertIn('0x10', r.text)
        self.assertNotIn('_0xabc', r.text)

    def test_beautify_only_changes_whitespace(self):
        src = "function f(){return 0x10+'\\x41';}"
        r = run(src, 'beautify')
        self.assertEqual(squash(r.text), squash(src))
        self.assertGreater(r.text.count('\n'), 0)
        self.assertTrue(r.found)

    def test_text_encodings(self):
        self.assertIn('alert(1)', run('alert%281%29', 'url').text)
        self.assertIn('alert(1)', run('YWxlcnQoMSk=', 'base64').text)
        self.assertIn('alert(1)', run('YWxlcnQoMSk', 'base64').text)
        self.assertIn('<b>', run('&lt;b&gt;', 'html').text)
        self.assertIn('hello', run('uryyb', 'rot13').text)
        self.assertIn('AAB', run(r'\x41\u0041\102', 'escapes').text)

    def test_invalid_base64_says_so(self):
        r = run('not base64 at all!', 'base64')
        self.assertFalse(r.found)
        self.assertIn('not valid', r.notes[0])
        self.assertEqual(r.text, 'not base64 at all!')

    def test_wrong_kind_is_reported_as_not_found(self):
        for kind, label in (('jsfuck', 'JSFuck'), ('aaencode', 'AAEncode'),
                            ('jjencode', 'JJEncode'), ('packer', 'packer'),
                            ('url', 'URL'), ('escapes', 'escapes')):
            r = run('function f(a) { return a; }', kind)
            self.assertFalse(r.found, kind)
            self.assertIn(label, r.notes[0])

    def test_html_page_with_an_encoded_script(self):
        js = (FIX / 'deob_enc_jjencode.js').read_text()
        out = run('<html><body><p>hi</p><script>%s</script></body></html>' % js, 'jjencode').text
        self.assertIn('<p>hi</p>', out)
        self.assertIn('console.log', out)


class Identify(unittest.TestCase):
    def test_each_sample(self):
        for name, key in (('deob_obf_default.js', 'stringarray'),
                          ('deob_obf_rc4.js', 'stringarray'),
                          ('deob_enc_jsfuck.js', 'jsfuck'),
                          ('deob_enc_aaencode.js', 'aaencode'),
                          ('deob_enc_jjencode.js', 'jjencode'),
                          ('deob_login.html', 'stringarray')):
            self.assertEqual(R.deob_identify((FIX / name).read_text())[0], key, name)

    def test_small_inputs(self):
        self.assertIn('eval', R.deob_identify("eval('a(1)');"))
        self.assertIn('calls', R.deob_identify('s=String.fromCharCode(104);'))
        self.assertIn('escapes', R.deob_identify(r"s='\\x41';"))
        self.assertIn('url', R.deob_identify('alert%281%29'))
        self.assertIn('base64', R.deob_identify('YWxlcnQoMSk='))
        self.assertIn('html', R.deob_identify('&lt;b&gt;'))

    def test_several_can_apply(self):
        self.assertGreater(len(R.deob_identify(r"eval('\\x41');")), 1)

    def test_plain_code_and_empty(self):
        self.assertEqual(R.deob_identify('function f(a) { return a; }'), [])
        self.assertEqual(R.deob_identify('  '), [])


class Input(unittest.TestCase):
    def test_empty(self):
        self.assertIn('empty', run('   ').notes[0])
        self.assertIn('empty', run(None).notes[0])

    def test_too_big_is_returned_untouched(self):
        src = 'x' * (R.DEOB_MAX_CHARS + 1)
        r = run(src)
        self.assertEqual(r.text, src)
        self.assertIn('over', r.notes[0])

    def test_html_without_scripts(self):
        r = run('<html><body><p>hi</p></body></html>')
        self.assertIn('<p>hi</p>', r.text)
        self.assertIn('No inline script', r.notes[0])

    def test_non_js_script_block_is_left(self):
        page = '<html><script type="application/json">{"a":"\\x41"}</script></html>'
        self.assertIn('\\x41', run(page).text)

    def test_broken_jsfuck_is_named_and_left_alone(self):
        src = '[]+!![]+(![]+[])' * 20
        r = run(src)
        self.assertIn('JSFuck', r.notes[0])
        self.assertFalse(r.found)
        self.assertEqual(r.text.strip(), src)

    def test_nothing_obfuscated_says_so(self):
        self.assertIn('No known obfuscation', run('function f(a) { return a; }').notes[0])

    def test_broken_code_does_not_raise(self):
        for src in ("function( { 'abc", '/*', '`', "'", ')]}', 'a=/', "<script>'"):
            run(src)

    def test_never_runs_code(self):
        # Nothing here may reach a process or a socket: the engine only rewrites text.
        code = (pathlib.Path(R.__file__).parent / 'deobfuscate.py').read_text()
        for banned in ('subprocess', 'socket', 'requests', 'exec(', 'os.system', 'webdriver'):
            self.assertNotIn(banned, code)


if __name__ == '__main__':
    unittest.main()
