"""The Wizard "model file": the bundled persona + MitMagick operating manual
(mitmagick_wizard.md) is applied to EVERY AI backend at runtime as the leading
system message, and the AI is grounded in MitMagick's own Examples + Cheat
sheets (TipsKnowledge) as well as the PortSwigger base. So any model — a raw
local GGUF or the Claude CLI — knows exactly how to guide the operator through
MitMagick's real UI."""
import json
import os
import tempfile
import unittest

from _bootstrap import mitmagick as R


class ModelFileTest(unittest.TestCase):
    def setUp(self):
        R._WIZARD_SYSTEM_CACHE[0] = None     # reload from disk each test
        self.addCleanup(lambda: R._WIZARD_SYSTEM_CACHE.__setitem__(0, None))

    def test_bundled_file_exists(self):
        self.assertTrue(os.path.exists(R.resource_path(R.WIZARD_MODEL_FILE)))

    def test_prompt_names_every_tool_and_the_hard_rule(self):
        sp = R.wizard_system_prompt()
        self.assertGreater(len(sp), 1500)
        # Knows the real tools and menu paths.
        for token in ('Repeater', 'Fuzzer', 'Servitor', '§FUZZ§', '§SERV§',
                      'Send to Repeater', 'Send to Fuzzer', 'Send to CSRFer',
                      'Clickjacker', 'Intercept', 'Sign', 'Crack', 'Deobfuscator',
                      'Site Structure', 'Node Inspector', 'Open Browser'):
            self.assertIn(token, sp, token)
        # The hard rule: operate inside MitMagick, never external commands.
        self.assertIn('INSIDE MitMagick', sp)
        self.assertIn('curl', sp)           # named as something NOT to tell users

    def test_maintainer_note_is_stripped(self):
        sp = R.wizard_system_prompt()
        # The leading doc comment (before the first --- rule) must not reach the
        # model; the body starts at the persona.
        self.assertNotIn('Loaded by', sp)
        self.assertTrue(sp.lstrip().startswith('You are the **Wizard**'))

    def test_missing_file_degrades_to_empty(self):
        R._WIZARD_SYSTEM_CACHE[0] = None
        orig = R.resource_path
        try:
            R.__dict__['resource_path'] = lambda *p: '/no/such/wizard.md'
            # aiclient captured resource_path in its namespace; patch there too.
            self.assertEqual(R.wizard_system_prompt(), '')
        finally:
            R.__dict__['resource_path'] = orig
            R._WIZARD_SYSTEM_CACHE[0] = None

    def test_cached_after_first_read(self):
        a = R.wizard_system_prompt()
        b = R.wizard_system_prompt()
        self.assertEqual(a, b)
        self.assertIsNotNone(R._WIZARD_SYSTEM_CACHE[0])


class TipsKnowledgeTest(unittest.TestCase):
    def test_loads_examples_and_cheatsheets_only(self):
        tk = R.TipsKnowledge()
        self.assertTrue(tk.available())
        cats = {c for c, _t, _b in tk._pages}
        self.assertEqual(cats, set(R.TipsKnowledge.CATEGORIES))
        self.assertGreater(len(tk._pages), 100)

    def test_relevant_returns_mitmagick_walkthrough(self):
        tk = R.TipsKnowledge()
        hits = tk.relevant('steal cookies cross-site scripting repeater proxy')
        self.assertTrue(hits)
        self.assertIn('Examples', hits)         # drawn from the walkthroughs
        # The Examples are rewritten in MitMagick's own UI (not Burp).
        self.assertIn('MitMagick', hits)
        self.assertNotIn('Burp', hits)

    def test_relevant_empty_on_no_match(self):
        tk = R.TipsKnowledge()
        self.assertEqual(tk.relevant('zzzqqq-nonexistent-term-xyzzy'), '')
        self.assertEqual(tk.relevant(''), '')

    def test_index_text_is_one_short_line(self):
        tk = R.TipsKnowledge()
        idx = tk.index_text()
        self.assertIn('MitMagick', idx)
        self.assertLessEqual(len(idx), 600)

    def test_page_text_flattens_blocks(self):
        item = {'title': 'x', 'blocks': [
            {'k': 'p', 's': 'intro'},
            {'k': 'li', 's': 'step one'},
            {'k': 'code', 'seg': [["payload'OR 1=1--", '']]},
            {'k': 'row', 'cells': ['a', 'b']}]}
        txt = R.TipsKnowledge._page_text(item)
        self.assertIn('intro', txt)
        self.assertIn('step one', txt)
        self.assertIn("payload'OR 1=1--", txt)
        self.assertIn('a | b', txt)

    def test_unavailable_base_is_safe(self):
        with tempfile.TemporaryDirectory() as d:
            tk = R.TipsKnowledge(path=os.path.join(d, 'missing.json'))
            self.assertFalse(tk.available())
            self.assertEqual(tk.relevant('xss'), '')
            self.assertEqual(tk.index_text(), '')


class BackendSystemMessageTest(unittest.TestCase):
    """messages[0] is the model file for every backend: Ollama/openai pass it
    through; the Claude backend lifts it into --append-system-prompt and keeps
    it out of the flattened turn prompt."""
    def setUp(self):
        self.sp = R.wizard_system_prompt()
        self.msgs = (
            [{'role': 'system', 'content': self.sp}]
            + [{'role': 'user', 'content': '(KB grounding)'},
               {'role': 'assistant', 'content': 'Understood'}]
            + [{'role': 'user', 'content': 'test for reflected xss'}])

    def test_ollama_passes_system_first(self):
        _m, passed, _o = R.ollama(model='x').request(self.msgs)
        self.assertEqual(passed[0]['role'], 'system')
        self.assertEqual(passed[0]['content'], self.sp)

    def test_openai_local_passes_system_first(self):
        body = R.openai_local(model='x', engine='llamacpp').payload(self.msgs)
        self.assertEqual(body['messages'][0]['role'], 'system')

    def test_claude_lifts_system_and_excludes_from_turn(self):
        c = R.claude_cli(model='default')
        self.assertEqual(c._system_text(self.msgs), self.sp.strip())
        turn = c._turn_prompt(self.msgs)
        self.assertNotIn(self.sp[:60], turn)        # not duplicated in the turn
        self.assertIn('test for reflected xss', turn)
        args = c._args(c._system_text(self.msgs), 'default')
        self.assertIn('--append-system-prompt', args)
        self.assertIn(self.sp.strip(), args)


class BackendsExposeTipsKbTest(unittest.TestCase):
    def test_both_backends_build_a_tips_kb(self):
        self.assertIsInstance(R.ollama().tips_kb, R.TipsKnowledge)
        self.assertIsInstance(R.claude_cli().tips_kb, R.TipsKnowledge)


if __name__ == '__main__':
    unittest.main()
