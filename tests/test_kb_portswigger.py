"""The Wizard's knowledge base: it teaches web security (concept definitions +
the cleaned Tips data), and for each request the sections that best match it
reach the model — never as a guide to a course or its labs. Plus the bundled
PortSwigger data itself (labs, cheat-sheet .txt lists, their PS- copies in the
attack wordlists)."""
import json
import re
import os
import tempfile
import unittest

from _bootstrap import mitmagick as R

# A tiny PortSwigger-shaped base (flat modules > sections). The 'practice'
# section exercises EXCLUDE_CATEGORIES pruning.
PS = {'metadata': {'source': 'PortSwigger Web Security Academy'}, 'modules': [
    {'module': 'Labs — SQL injection', 'sections': [
        {'section': 'lab-retrieve-hidden-data', 'title':
         'SQL injection vulnerability in WHERE clause allowing retrieval of '
         'hidden data', 'content': "Solution:\n- Set category to `'+OR+1=1--`"},
        {'section': 'practice', 'title': 'Practice', 'content': 'dropped'}]},
    {'module': 'Labs — Clickjacking', 'sections': [
        {'section': 'lab-basic-csrf-protected', 'title':
         'Basic clickjacking with CSRF token protection',
         'content': 'Use an iframe with opacity 0.0001.'}]}]}


def _write(d, name, data):
    p = os.path.join(d, name)
    with open(p, 'w', encoding='utf-8') as f:
        json.dump(data, f)
    return p


class LoadAndSearchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ps = _write(self.tmp.name, 'ps.json', PS)

    def kb(self, path=None):
        return R.KnowledgeBase(path=path or self.ps)

    def test_loads_the_portswigger_base(self):
        kb = self.kb()
        self.assertTrue(kb.available())
        self.assertEqual(kb.error, '')
        self.assertEqual(kb.module_names(),
                         ['Labs — SQL injection', 'Labs — Clickjacking'])
        self.assertEqual(kb.data['metadata']['source'],
                         'PortSwigger Web Security Academy')

    def test_practice_sections_are_pruned(self):
        self.assertEqual(
            [c['title'] for c in self.kb().sections('Labs — SQL injection')],
            ['SQL injection vulnerability in WHERE clause allowing retrieval '
             'of hidden data'])

    def test_missing_base_is_unavailable(self):
        kb = self.kb(path=os.path.join(self.tmp.name, 'nope.json'))
        self.assertFalse(kb.available())
        self.assertTrue(kb.error)

    def test_relevant_returns_matching_content(self):
        kb = self.kb()
        hit = kb.relevant('how do I retrieve hidden data with SQL injection?')
        self.assertIn("'+OR+1=1--", hit)            # the lab's solution text
        self.assertNotIn('opacity', hit.split('###')[1])   # best hit first
        self.assertIn('opacity', kb.relevant('clickjacking iframe'))
        self.assertEqual(kb.relevant('zzzz qqqq'), '')

    def test_relevant_respects_budget(self):
        big = dict(PS, modules=[{'module': 'Labs — Big', 'sections': [
            {'title': 'Huge sqli lab %d' % i, 'content': 'sqli ' * 4000}
            for i in range(5)]}])
        kb = self.kb(path=_write(self.tmp.name, 'big.json', big))
        self.assertLessEqual(len(kb.relevant('sqli', budget=1500)), 1700)

    def test_index_is_compact(self):
        idx = self.kb().index_text()
        self.assertIn('Labs — SQL injection', idx)
        self.assertNotIn('PortSwigger', idx)        # topics, not a source
        self.assertLessEqual(len(idx), 1500)


class WizardContextTest(unittest.TestCase):
    """_kb_context_messages carries the per-request hits."""

    def test_hits_in_context(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        kb = R.KnowledgeBase(path=_write(tmp.name, 'p.json', PS))
        stub = type('W', (), {})()
        stub.kb = kb
        msgs = R.WizardAssistantDialog._kb_context_messages(
            stub, 'clickjacking with a CSRF token')
        self.assertEqual([m['role'] for m in msgs], ['user', 'assistant'])
        self.assertIn('NOTES FOR THIS QUESTION', msgs[0]['content'])
        self.assertIn('opacity 0.0001', msgs[0]['content'])
        msgs = R.WizardAssistantDialog._kb_context_messages(stub, '')
        self.assertNotIn('NOTES FOR THIS QUESTION', msgs[0]['content'])

    def test_told_to_teach_the_subject(self):
        stub = type('W', (), {})()
        stub.kb = R.KnowledgeBase()
        block = R.WizardAssistantDialog._kb_context_messages(
            stub, 'what is a null byte?')[0]['content']
        self.assertTrue(block.startswith(R.KB_HEAD))
        self.assertIn('Answer the question directly', block)
        self.assertNotIn('PortSwigger', block)
        self.assertIn('character with value 0', block)


class TeachingBaseTest(unittest.TestCase):
    """The shipped base: concepts, theory, cheat sheets, techniques."""
    @classmethod
    def setUpClass(cls):
        cls.kb = R.KnowledgeBase()

    def titles(self, query):
        return re.findall(r'^### (.*)', self.kb.relevant(query), re.M)

    def test_definition_leads(self):
        for q, want in (
                ('what is a null byte?', 'Null byte'),
                ('Explain CSRF', 'CSRF'),
                ('what is xss', 'XSS'),
                ('what is the same-origin policy', 'Same-origin policy'),
                ('what are cookies', 'Cookies and cookie attributes'),
                ('how does request smuggling work?', 'HTTP request smuggling'),
                ('whats an IDOR', 'IDOR'),
                ('what is a padding oracle',
                 'CBC bit-flipping and padding oracle')):
            self.assertEqual(self.titles(q)[0], want, q)

    def test_definitions_never_come_from_a_walkthrough(self):
        walk = [s['content'][:200]
                for s in self.kb.sections(self.kb.TECHNIQUES)]
        self.assertGreater(len(walk), 200)          # they are in the base …
        hit = self.kb.relevant('what is a null byte?')
        self.assertFalse([w for w in walk if w in hit])     # … but not here

    def test_no_course_or_vendor_narration(self):
        rx = re.compile(r'(?i)portswigger|\bacademy\b|\blabs?\b')
        bad = [(m['module'], s['title']) for m in self.kb._module_dicts()
               for s in m['sections']
               if rx.search(m['module'] + s['title'] + ' ' + s['content'])]
        self.assertEqual(bad, [])

    def test_clean_keeps_the_teaching(self):
        clean = R.KnowledgeBase._clean
        self.assertEqual(clean('Stored data LABS'), 'Stored data')
        self.assertEqual(clean('A null byte ends a C string. Try it in the '
                               'next lab. It is written %00.'),
                         'A null byte ends a C string. It is written %00.')

    def test_small_talk_gets_no_notes(self):
        self.assertEqual(self.kb.relevant('hello'), '')

    def test_concepts_survive_a_missing_data_file(self):
        kb = R.KnowledgeBase()
        kb.path = '/no/such/file.json'
        self.assertIn('### Null byte', kb.relevant('what is a null byte?'))


class ClaudeTurnTest(unittest.TestCase):
    def test_resumed_turn_carries_the_matching_notes(self):
        c = R.claude_cli(model='default')
        c._started = True
        msgs = [{'role': 'user', 'content': R.KB_HEAD + ' … notes)'},
                {'role': 'assistant', 'content': 'Understood.'},
                {'role': 'user', 'content': '(MEMORY …)'},
                {'role': 'user', 'content': 'old question'},
                {'role': 'assistant', 'content': 'old answer'},
                {'role': 'user', 'content': 'what is a null byte?'}]
        self.assertEqual(c._turn_prompt(msgs), R.KB_HEAD
                         + ' … notes)\n\nwhat is a null byte?')
        self.assertEqual(c._turn_prompt(msgs[-1:]), 'what is a null byte?')


ROOT = R.resource_path()


@unittest.skipUnless(os.path.exists(os.path.join(
    ROOT, 'kb-source', 'kb.json')), 'KB data not built')
class BundledDataTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, 'kb-source', 'kb.json'),
                  encoding='utf-8') as f:
            self.kb = json.load(f)

    def test_every_lab_has_a_solution(self):
        labs = [s for m in self.kb['modules'] if m['module'].startswith('Labs')
                for s in m['sections']]
        self.assertGreaterEqual(len(labs), 250)
        self.assertEqual(len(labs), self.kb['metadata']['labs'])
        # Every lab carries its solution(s) — or says there is no published
        # solution (the newest AI-scanner labs).
        missing = [s['title'] for s in labs
                   if not re.search(r'^Solution( \(|:)', s['content'], re.M)]
        self.assertEqual(missing, [])
        unpublished = [s for s in labs if 'no published solution' in s['content']]
        self.assertLessEqual(len(unpublished), 10)

    def test_cheat_sheet_lists_are_payloads_only(self):
        d = os.path.join(ROOT, 'kb-source', 'cheat-sheets')
        # One subfolder per vulnerability type, listed in index.json.
        with open(os.path.join(d, 'index.json'), encoding='utf-8') as f:
            idx = json.load(f)
        self.assertEqual(idx['category'], 'Cheat sheets')
        slugs = [t['slug'] for t in idx['types']]
        for want in ('xss', 'sqli', 'url-validation-bypass'):
            self.assertIn(want, slugs)
        for t in idx['types']:
            sub = os.path.join(d, t['slug'])
            self.assertTrue(os.path.isdir(sub), t['slug'])
            files = [n for n in sorted(os.listdir(sub)) if n.endswith('.txt')]
            self.assertEqual(len(files), t['files'], t['slug'])
            self.assertTrue(files, t['slug'])
            for n in files:
                self.assertTrue(n.startswith(t['slug'] + '-'), n)
                with open(os.path.join(sub, n), encoding='utf-8',
                          newline='') as f:
                    raw = f.read()
                self.assertNotIn('\r', raw, n)    # a CR would split a payload
                lines = raw.split('\n')
                self.assertEqual(lines[-1], '', n)           # ends with newline
                body = lines[:-1]
                self.assertTrue(body, n)
                self.assertEqual(len(body), len(set(body)), n)   # no duplicates
                self.assertTrue(all(ln.strip() for ln in body), n)

    def test_ps_copies_in_attack_wordlists(self):
        att = os.path.join(ROOT, 'mitmagick', 'wordlists', 'attacks')
        for sub, prefix in (('client-side/xss', 'PS-xss-'),
                            ('injection/sqli', 'PS-sqli-'),
                            ('server-side/ssrf', 'PS-url-validation-bypass-'),
                            ('client-side/open-redirect',
                             'PS-url-validation-bypass-')):
            files = os.listdir(os.path.join(att, sub))
            self.assertTrue(any(f.startswith(prefix) for f in files), sub)
        with open(os.path.join(att, 'index.json'), encoding='utf-8') as f:
            idx = json.load(f)
        slugs = [t['slug'] for c in idx['classes'] for t in c['types']]
        self.assertIn('server-side/ssrf', slugs)


if __name__ == '__main__':
    unittest.main()
