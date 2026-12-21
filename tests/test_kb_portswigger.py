"""The Wizard's knowledge base: the bundled PortSwigger base (every Academy lab
+ the cheat-sheet payloads) is the sole knowledge base, and for each request the
sections that best match it reach the model — not just a title index. Plus the
bundled data itself (labs, cheat-sheet .txt lists, their PS- copies in the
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
        self.assertIn('Labs — SQL injection', hit)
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
        self.assertIn('Labs — SQL injection (1)', idx)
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
        self.assertIn('MOST RELEVANT ENTRIES', msgs[0]['content'])
        self.assertIn('opacity 0.0001', msgs[0]['content'])
        msgs = R.WizardAssistantDialog._kb_context_messages(stub, '')
        self.assertNotIn('MOST RELEVANT', msgs[0]['content'])


ROOT = R.resource_path()


@unittest.skipUnless(os.path.exists(os.path.join(
    ROOT, 'portswigger', 'portswigger_kb.json')), 'PortSwigger data not built')
class BundledDataTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, 'portswigger', 'portswigger_kb.json'),
                  encoding='utf-8') as f:
            self.kb = json.load(f)

    def test_every_lab_has_a_solution(self):
        labs = [s for m in self.kb['modules'] if m['module'].startswith('Labs')
                for s in m['sections']]
        self.assertGreaterEqual(len(labs), 250)
        self.assertEqual(len(labs), self.kb['metadata']['labs'])
        # Every lab carries its solution(s) — or says PortSwigger has not
        # published one (the newest AI-scanner labs).
        missing = [s['title'] for s in labs
                   if not re.search(r'^Solution( \(|:)', s['content'], re.M)]
        self.assertEqual(missing, [])
        unpublished = [s for s in labs if 'has not published' in s['content']]
        self.assertLessEqual(len(unpublished), 10)

    def test_cheat_sheet_lists_are_payloads_only(self):
        d = os.path.join(ROOT, 'portswigger', 'cheat-sheets')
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
