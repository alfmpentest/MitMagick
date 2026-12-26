"""Tips popup: the bundled learning-paths file loads with the Academy's
category ▸ subcategory ▸ page hierarchy (theory pages hold the theory; the worked
labs are consolidated into the pinned Examples index category, not embedded on
the theory pages — see test_examples.py; no links, no third-party tool names),
the popup's tree mirrors it, pages render as coloured blocks (headings,
inline code, code samples with syntax colours, Note/Warning boxes), both search
bars find content, and a missing data file shows an error instead of crashing.
Popup tests need a display."""
import json
import os
import re
import tempfile
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

# The appended cheat-sheet category holds VERBATIM upstream payloads, which may
# The last category is MitMagick's curated "Cheat sheets" (build-cheat-sheets.py):
# payloads plus one-line notes, MitMagick-worded. The count / structure-fingerprint
# invariants below describe the 30 learning-path categories only, so they exclude
# it; the MitMagick-only (no third-party tool / no link) checks DO cover it, so the
# cheat sheets stay as clean as the rest. Its own shape is checked in
# TestCheatSheetsInTips.
CHEAT_CAT = 'Cheat sheets'


def _learning_paths(data):
    """`data` with the pinned non-theory categories removed: the curated Cheat
    sheets, and the Examples index (the worked labs, consolidated out of the
    theory pages into their own category — see build-examples.py)."""
    return {**data, 'categories': [c for c in data['categories']
                                   if c.get('title') not in (CHEAT_CAT, 'Examples')]}


class TestTipsData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = R.resource_path(R.TIPS_FILE)
        cls.data = R.load_tips(cls.path)
        with open(cls.path, encoding='utf-8') as fh:
            cls.raw = fh.read()

    def test_hierarchy(self):
        cats = self.data['categories']
        lp = _learning_paths(self.data)
        self.assertEqual(len(lp['categories']), 30)
        self.assertEqual(len(R.tips_pages(lp)), 1025)
        self.assertEqual(cats[0]['title'], CHEAT_CAT)    # cheat sheets pinned first
        for cat in cats:
            self.assertTrue(cat['title'] and cat['subcategories'])
            self.assertNotIn('url', cat)
            for sub in cat['subcategories']:
                self.assertTrue(sub['title'] and sub['items'])
                for it in sub['items']:
                    self.assertTrue(it['blocks'], it['title'])
                    self.assertNotIn('url', it)
                    self.assertTrue(R.tips_item_text(it).strip())

    def test_theory_pages_are_consolidated(self):
        # The worked labs are CONSOLIDATED: each lab's solution lives only in the
        # pinned "Examples" index (well-formedness covered by test_examples.py),
        # NOT embedded as an "Example:" section on the theory page. So no theory
        # page carries an embedded "Example:" heading, no page is itself a lab,
        # and no page title is "Lab:".
        for _iid, _c, _s, it in R.tips_pages(self.data):
            self.assertNotEqual(it.get('type'), 'lab')
            self.assertFalse(it['title'].startswith('Lab:'), it['title'])
            embedded = [b['s'] for b in it['blocks']
                        if b['k'] == 'h' and b.get('s', '').startswith('Example:')]
            self.assertEqual(embedded, [],
                             'theory page still embeds examples: ' + it['title'])

    def test_no_third_party_tool_names_or_links(self):
        raw = _tips_all_text(self.data).lower()    # learning-path prose only
        for word in ('portswigger.net', 'burp', 'bapp', 'oastify',
                     'dom invader', 'clickbandit', 'turbo intruder',
                     'param miner', 'extension store'):
            self.assertNotIn(word, raw)
        self.assertNotIn('"links"', self.raw)

    def test_no_level_keys(self):
        # Tip level markers were removed: no "level" key anywhere in the file.
        self.assertNotIn('"level"', self.raw)

        def walk(node):
            if isinstance(node, dict):
                self.assertNotIn('level', node, node.get('title'))
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
        walk(json.loads(self.raw))

    def test_bad_file_raises(self):
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as fh:
            json.dump({'nope': 1}, fh)
        try:
            with self.assertRaises(ValueError):
                R.load_tips(fh.name)
        finally:
            os.unlink(fh.name)

    def test_plain_text_strips_markup(self):
        self.assertEqual(R.tips_plain('use `OR 1=1` and **bold** text'),
                         'use OR 1=1 and bold text')


def _tips_shape(data):
    """Structure fingerprint: per category, per section, per page the sequence
    of block kinds (titles and text excluded, so rewording keeps it). Appended
    "Example:" sections (lab walkthroughs re-added as examples) are excluded, so
    the fingerprint tracks only the original theory structure and stays stable
    as examples are added path by path."""
    def theory(blocks):
        cut = len(blocks)
        for i, b in enumerate(blocks):
            if b['k'] == 'h' and b.get('s', '').startswith('Example:'):
                cut = i
                break
        return [b['k'] for b in blocks[:cut]]
    return [[[theory(it['blocks']) for it in sub['items']]
             for sub in cat['subcategories']] for cat in data['categories']]


class TestTipsStructureKept(unittest.TestCase):
    """The MitMagick-adaptation rewrite of the tips text keeps the structure
    taken from the file before the rewrite (2026-11-16): same categories, same
    section / page counts, same block kinds on every page. Categories are now
    sorted alphabetically (Cheat sheets pinned first), so the checks compare by
    title, independent of order."""
    CATEGORIES = [
        'Web cache deception', 'WebSockets vulnerabilities',
        'Authentication vulnerabilities',
        'Server-side request forgery (SSRF) attacks', 'Prototype pollution',
        'Clickjacking (UI redressing)', 'GraphQL API vulnerabilities',
        'Cross-origin resource sharing (CORS)', 'Path traversal',
        'NoSQL injection', 'Race conditions', 'File upload vulnerabilities',
        'API testing', 'Server-side vulnerabilities', 'SQL injection',
        'Web LLM attacks', 'Cross-site request forgery (CSRF)',
        'Cross-site scripting (XSS)', 'HTTP request smuggling',
        'Web cache poisoning', 'Business logic vulnerabilities',
        'Insecure deserialization', 'XML external entity (XXE) injection',
        'JWT attacks', 'Server-side template injection',
        'HTTP Host header attacks', 'DOM-based vulnerabilities',
        'OAuth authentication', 'Information disclosure', 'Essential skills']
    SECTIONS = [10, 7, 8, 6, 10, 10, 9, 5, 4, 7, 11, 13, 12, 7, 18, 10, 17,
                11, 12, 3, 2, 2, 3, 2, 2, 3, 18, 4, 2, 4]
    PAGES = [32, 16, 43, 18, 56, 14, 24, 18, 8, 20, 24, 29, 25, 37, 36, 23, 35,
             185, 82, 29, 15, 20, 25, 22, 12, 20, 87, 31, 16, 23]
    # 2026-11-23: 13 topics added as new learning-path categories (XSS through
    # Essential skills), each with scraped theory pages + appended lab Examples.
    # The hash covers the THEORY structure only (Example blocks excluded by
    # _tips_shape), so it stays stable as more examples are added.
    # Hash of the theory block-kind shape with categories sorted by title, so it
    # is independent of the categories' display order.
    # 2026-12-24: Burp/PortSwigger/Academy brand mentions stripped from the
    # data (mapped to MitMagick equivalents); this removed 74 narration/credit
    # paragraphs and 2 headings (no code/list/table content), dropping two
    # Academy-platform pages from Essential skills (25 → 23 pages).
    BLOCK_KINDS_SHA256 = ('82f9e10d376a08dbeef0c9e2bc6574d4'
                          '142ad3db6d43db210a8cfd3d8c137922')

    @classmethod
    def setUpClass(cls):
        path = R.resource_path(R.TIPS_FILE)
        with open(path, encoding='utf-8') as fh:
            cls.data = _learning_paths(json.load(fh))   # valid JSON, paths only
        R.load_tips(path)                          # and loadable by the app

    def test_categories_and_counts(self):
        cats = self.data['categories']
        self.assertEqual({c['title'] for c in cats}, set(self.CATEGORIES))
        self.assertEqual({c['title']: len(c['subcategories']) for c in cats},
                         dict(zip(self.CATEGORIES, self.SECTIONS)))
        self.assertEqual(
            {c['title']: sum(len(s['items']) for s in c['subcategories'])
             for c in cats}, dict(zip(self.CATEGORIES, self.PAGES)))

    def test_block_kinds_intact(self):
        import hashlib
        canon = {**self.data, 'categories': sorted(
            self.data['categories'], key=lambda c: c['title'])}
        got = hashlib.sha256(json.dumps(_tips_shape(canon)).encode()).hexdigest()
        self.assertEqual(got, self.BLOCK_KINDS_SHA256)

    def test_block_fields_intact(self):
        allowed = {'k', 's', 'seg', 'cells', 'hdr', 'n', 'd', 'box'}
        for _iid, _c, _s, it in R.tips_pages(self.data):
            for b in it['blocks']:
                self.assertLessEqual(set(b), allowed, it['title'])
                self.assertIn(b['k'], {'p', 'li', 'code', 'h', 'row'})


def _tips_all_text(data):
    """Every title and every text run (s / seg / cells) in the tips file,
    cheat sheets included: they are MitMagick-worded, so they are held to the
    same no-third-party-tool / no-link standard as the learning paths."""
    out = []
    for cat in data['categories']:
        out.append(cat['title'])
        out.append(cat.get('description', ''))
        for sub in cat['subcategories']:
            out.append(sub['title'])
            for it in sub['items']:
                out.append(it['title'])
                for b in it['blocks']:
                    out.append(b.get('s', ''))
                    out += [seg[0] for seg in b.get('seg', ())]
                    out += list(b.get('cells', ()))
    return '\n'.join(out)


def _source_string_literals(src_dir):
    """Every string literal in the app's .py files (f-string parts included),
    minus docstrings — so a UI label only counts if code uses it, not when a
    comment or docstring mentions it."""
    import ast
    out = []
    for name in sorted(os.listdir(src_dir)):
        if not name.endswith('.py'):
            continue
        with open(os.path.join(src_dir, name), encoding='utf-8') as fh:
            tree = ast.parse(fh.read())
        docs = set()
        for node in ast.walk(tree):
            body = getattr(node, 'body', None)
            if (isinstance(body, list) and body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                docs.add(id(body[0].value))
        out += [n.value for n in ast.walk(tree)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and id(n) not in docs]
    return out


class TestTipsMitMagickOnly(unittest.TestCase):
    """The tips describe MitMagick, not Burp Suite: no Burp-only tool, tab or
    workflow (docs/mitmagick-feature-map.md marks these absent), and the
    MitMagick UI labels the tips cite exist in the source."""
    # Burp-only names / UI / workflows (case-insensitive regexes).
    DENY = [
        r'\bburp', r'pencil icon', r'turbo intruder',
        r'\bintruder\b', r'\bbapps?\b', r'montoya api',
        r'(?<![Cc]arlos[ ~+\-])\bmontoya\b',               # 'carlos~montoya' is a lab user
        r'\bextensions? store', r'engagement tools', r'\bsequencer\b',
        r'\bcomparer\b', r'decoder tab', r'generate csrf poc',
        r'csrf poc generator', r'\btab group', r'send group',
        r'group (?:of )?tabs', r'repeater tabs?\b', r'with repeater\b',
        r'websockets history', r'http history', r'proxy\s*>',
        r'\bsite map\b', r'intercept tab', r'intercept server responses',
        r'custom actions?\b', r'trigger race conditions', r'hackvertor',
        r'param miner', r'dom invader', r'logger\+\+', r'collaborator server',
        r'collaborator client', r'oastify', r'clickbandit',
        r'message editor', r'\braw\*?\*? tab', r'\bhex\*?\*? tab',
        r'scanner (?:reports|raises)', r'issue list',
        r'save as new node',                     # not a label: it's Save in Site Structure
        r'intercepting and modifying websocket',  # frames can't be held/edited
        r'requestengine', r'opengate', r'engine\.queue', r'\bgate\s*=',
        r'race-single-packet-attack',
    ]
    # MitMagick UI label cited in the tips -> text that must be in the source.
    LABELS = {
        'Send to Repeater': 'Send to Repeater',
        'Send to Fuzzer': 'Send to Fuzzer',
        'Send to Deobfuscator': 'Send to Deobfuscator',
        'New payload': 'New payload',
        '§SERV§': 'Insert §SERV§',
        'Load Wordlist': 'Load Wordlist',
        'Pretty-print bodies': 'Pretty-print bodies',
        'Open Browser': 'Open Browser',
        'Open Console': 'Open Console',
        'Intercept: ON': 'Intercept: ON',
        'Cluster bomb': 'Cluster bomb',
        'Processors': 'Processors',
        'Match/Filter': 'Match/Filter',
        'Time (ms)': 'Time (ms)',
        'URL ~': 'URL ~',
        'Scan Settings': 'Scan Settings',
        'Analyze Node': 'Analyze Node',
        'Servitor': 'Servitor',
        'Save in Site Structure': 'Save in Site Structure',
        'Thread pool': 'Thread pool',
        'Last-byte sync': 'Last-byte sync',
        'Single-packet': 'Single-packet',
        'Copies': 'Copies',
        'Modes ▾': 'Modes',
    }

    @classmethod
    def setUpClass(cls):
        with open(R.resource_path(R.TIPS_FILE), encoding='utf-8') as fh:
            cls.text = _tips_all_text(json.load(fh))
        cls.literals = _source_string_literals(R.resource_path('mitmagick'))

    def test_no_burp_only_terms(self):
        hits = []
        for pat in self.DENY:
            for m in re.finditer(pat, self.text, re.I):
                a = max(0, m.start() - 40)
                hits.append('%s: …%s…' % (pat, self.text[a:m.end() + 40]
                                         .replace('\n', ' ')))
        self.assertEqual(hits, [])

    def test_carlos_montoya_kept(self):
        # The lab username is data, not the Burp API: it must survive.
        self.assertIn('carlos~montoya', self.text)

    def test_cited_ui_labels_exist(self):
        missing = []
        for label, needle in self.LABELS.items():
            if label not in self.text:
                continue                      # no longer cited: nothing to check
            if not any(needle in lit for lit in self.literals):
                missing.append(label)
        self.assertEqual(missing, [])


class TestCodeSpans(unittest.TestCase):
    def test_sql(self):
        text = "SELECT * FROM users WHERE name = 'x'--"
        tags = {(t, text[a:b]) for t, a, b in R.tips_code_spans(text)}
        self.assertIn(('keyword', 'SELECT'), tags)
        self.assertIn(('string', "'x'"), tags)
        self.assertIn(('comment', '--'), tags)

    def test_http_request(self):
        text = 'GET /a HTTP/1.1\nHost: example.com\n\n{"a": 1}'
        tags = {t for t, _a, _b in R.tips_code_spans(text)}
        self.assertIn('method', tags)
        self.assertIn('header_name', tags)
        self.assertIn('json_key', tags)

    def test_url_params(self):
        text = "https://insecure-website.com/products?category=Gifts'--"
        got = {(t, text[a:b]) for t, a, b in R.tips_code_spans(text)}
        self.assertIn(('attr', 'category'), got)
        self.assertIn(('attrval', "Gifts'--"), got)

    def test_plain_text_has_no_spans(self):
        self.assertEqual(R.tips_code_spans('just some words'), [])


import copy

LEVEL_WORDS = re.compile(r'apprentice|practitioner|expert', re.I)

SAMPLE = {'categories': [
    {'title': 'SQL injection', 'level': 'PRACTITIONER', 'description': 'About SQLi.',
     'subcategories': [
         {'title': 'What is SQLi?', 'items': [
             {'title': 'What is SQLi?', 'level': 'APPRENTICE', 'blocks': [
                 {'k': 'p', 's': 'Injecting into `queries` is **bad**.'},
                 {'k': 'h', 's': 'Example'},
                 {'k': 'code', 'seg': [["SELECT * FROM t WHERE a = '", ''],
                                       ['x', 'red'], ["'", '']]},
                 {'k': 'li', 's': 'first point', 'n': 0, 'd': 0},
                 {'k': 'li', 's': 'step one', 'n': 1, 'd': 0},
                 {'k': 'h', 's': 'Warning', 'box': 1},
                 {'k': 'p', 's': 'Careful.', 'box': 1},
                 {'k': 'row', 'cells': ['A', 'B'], 'hdr': True}]},
             {'title': 'Union attacks', 'level': 'PRACTITIONER', 'blocks': [
                 {'k': 'p', 's': 'Use UNION SELECT to extract data.'}]}]}]}]}


def _strip_levels(node):
    if isinstance(node, dict):
        return {k: _strip_levels(v) for k, v in node.items() if k != 'level'}
    if isinstance(node, list):
        return [_strip_levels(v) for v in node]
    return node


# The same sample without any 'level' key (the new data format).
SAMPLE_NO_LEVEL = _strip_levels(copy.deepcopy(SAMPLE))


@unittest.skipIf(_root is None, 'no display')
class TestTipsDialog(unittest.TestCase):
    def setUp(self):
        self.d = R.TipsDialog(_root, data=SAMPLE)
        self.d.update_idletasks()

    def tearDown(self):
        self.d.destroy()
        settle()

    def _text(self):
        return self.d.txt.get('1.0', 'end')

    def _tagged(self, tag):
        r = self.d.txt.tag_ranges(tag)
        return [self.d.txt.get(r[i], r[i + 1]) for i in range(0, len(r), 2)]

    def test_tree_mirrors_hierarchy(self):
        t = self.d.tree
        self.assertEqual(t.get_children(''), ('c0',))
        self.assertEqual(t.item('c0', 'text'), 'SQL injection')
        self.assertFalse(any(tag.startswith('cat_')
                             for tag in t.item('c0', 'tags')),
                         t.item('c0', 'tags'))
        self.assertEqual(t.get_children('c0'), ('c0s0',))
        self.assertIn('sub', t.item('c0s0', 'tags'))
        self.assertEqual(t.get_children('c0s0'), ('c0s0p0', 'c0s0p1'))

    def test_page_rendered_with_colour_tags(self):
        txt = self._text()
        self.assertIn('Injecting into queries is bad.', txt)
        self.assertNotIn('`', txt)
        self.assertNotIn('**', txt)
        self.assertIn('SQL injection  ▸  What is SQLi?', self.d._crumb.cget('text'))
        self.assertEqual(self._tagged('h1'), ['What is SQLi?\n'])
        self.assertIn('queries', self._tagged('icode'))
        self.assertIn('bad', self._tagged('bold'))
        self.assertIn('Example\n', self._tagged('h'))
        self.assertEqual(self._tagged('em_red'), ['x'])
        self.assertIn('SELECT', self._tagged('syn_keyword'))
        self.assertTrue(any('SELECT' in s for s in self._tagged('code')))
        self.assertIn('Warning\n', self._tagged('boxh_err'))
        self.assertTrue(any('Careful.' in s for s in self._tagged('box')))
        self.assertIn('1. ', txt)
        self.assertIn('• ', txt)
        self.assertTrue(any('A  │  B' in s for s in self._tagged('row_hdr')))

    def test_colours_follow_the_active_style(self):
        self.assertEqual(self.d.txt.tag_cget('h1', 'foreground'), R.C['accent'])
        self.assertEqual(self.d.txt.tag_cget('code', 'background'), R.C['code_bg'])
        self.assertEqual(self.d.txt.tag_cget('boxh_err', 'foreground'), R.C['err'])

    def test_live_style_switch_recolours(self):
        old = R.C['style']
        other = next(n for n in R.STYLES if n != old)
        try:
            R.restyle_app(_root, other)
            self.assertEqual(self.d.txt.tag_cget('h1', 'foreground'),
                             R.STYLES[other]['accent'])
            self.assertIn('What is SQLi?', self.d.txt.get('1.0', 'end'))
        finally:
            R.restyle_app(_root, old)

    def test_no_browser_button(self):
        def walk(w):
            for c in w.winfo_children():
                yield c
                yield from walk(c)
        texts = [str(w.cget('text')) for w in walk(self.d)
                 if isinstance(w, tk.Button)]
        self.assertFalse(any('browser' in t.lower() for t in texts), texts)

    def test_category_and_subcategory_overviews(self):
        self.d.select('c0')
        txt = self._text()
        self.assertIn('About SQLi.', txt)
        self.assertIn('1 sections · 2 pages', txt)
        self.assertNotIn('lab', txt.lower())
        self.d.select('c0s0')
        self.assertIn('Union attacks', self._text())

    def test_search_all_finds_page_text(self):
        ctl, _why = self.d.search_hub.controller_for(self.d.tree, 'all')
        n = ctl.search('union select')
        self.assertEqual(n, 1)
        self.assertEqual(self.d.tree.selection(), ('c0s0p1',))
        self.assertIn('UNION SELECT', self._text())

    def test_search_in_selected_page_only(self):
        self.d.select('c0s0p1')
        ctl, _why = self.d.search_hub.controller_for(self.d.tree, 'one')
        self.assertEqual(ctl.search('union attacks'), 1)
        self.assertEqual(self.d.tree.selection(), ('c0s0p1',))
        self.d.select('c0')                    # a category, not that page
        ctl, _why = self.d.search_hub.controller_for(self.d.tree, 'one')
        self.assertEqual(ctl.search('union select'), 0)

    def test_missing_file_shows_error(self):
        with unittest.mock.patch.object(R, 'load_tips',
                                        side_effect=OSError('gone')):
            d = R.TipsDialog(_root)
        try:
            self.assertIn('could not be loaded', d.txt.get('1.0', 'end'))
            self.assertEqual(d.tree.get_children(''), ())
        finally:
            d.destroy()

    def test_every_bundled_page_renders(self):
        d = R.TipsDialog(_root)
        try:
            for iid, *_x in R.tips_pages(d.data):
                d.select(iid)
                self.assertTrue(d.txt.get('1.0', 'end').strip(), iid)
        finally:
            d.destroy()


@unittest.skipIf(_root is None, 'no display')
class TestNoLevelMarkers(unittest.TestCase):
    """Tip level markers ([Apprentice], [Practitioner], [Expert]) are gone:
    tree labels are the bare titles, no cat_<level> tags, and no level words
    on rendered pages / overviews — whether or not the data has 'level'."""

    def _check(self, data):
        d = R.TipsDialog(_root, data=data)
        try:
            d.update_idletasks()
            t = d.tree
            labels = {'c0': 'SQL injection', 'c0s0': 'What is SQLi?',
                      'c0s0p0': 'What is SQLi?', 'c0s0p1': 'Union attacks'}
            for iid, title in labels.items():
                text = t.item(iid, 'text')
                self.assertEqual(text.strip(), title, iid)
                self.assertNotRegex(text, r'\[.*\]')
                self.assertFalse(any(str(tag).startswith('cat_')
                                     for tag in t.item(iid, 'tags')), iid)
            for iid in labels:
                d.select(iid)
                body = d.txt.get('1.0', 'end')
                self.assertTrue(body.strip(), iid)
                self.assertIsNone(LEVEL_WORDS.search(body), (iid, body))
                self.assertIsNone(LEVEL_WORDS.search(str(d._crumb.cget('text'))))
        finally:
            d.destroy()
            settle()

    def test_level_key_in_data_is_ignored(self):
        self._check(SAMPLE)

    def test_data_without_level_key(self):
        self._check(SAMPLE_NO_LEVEL)

    def test_no_level_tags_in_source(self):
        import inspect
        src = inspect.getsource(inspect.getmodule(R.TipsDialog))
        for lvl in ('apprentice', 'practitioner', 'expert'):
            self.assertNotIn(f'cat_{lvl}', src)

    def test_bundled_tree_labels_have_no_markers(self):
        d = R.TipsDialog(_root)
        try:
            def walk(iid):
                for c in d.tree.get_children(iid):
                    text = d.tree.item(c, 'text')
                    self.assertNotRegex(
                        text, r'(?i)\[\s*(apprentice|practitioner|expert)\s*\]')
                    self.assertIsNone(LEVEL_WORDS.fullmatch(text.strip()))
                    walk(c)
            walk('')
        finally:
            d.destroy()
            settle()


def _all_nodes(tree, iid=''):
    for c in tree.get_children(iid):
        yield c
        yield from _all_nodes(tree, c)


def _open_count(tree):
    return sum(1 for n in _all_nodes(tree) if tree.item(n, 'open'))


@unittest.skipIf(_root is None, 'no display')
class TestTipsOptionsMenu(unittest.TestCase):
    """Tips popup: Options ▾ at the top right holds only Expand all / Collapse
    all; right-click opens the same menu (no Copy / Paste folded in); the
    button's bottom edge meets the 'Learning paths' caption's top edge; the
    popup opens with every tree node collapsed."""

    def setUp(self):
        self.d = R.TipsDialog(_root)
        self.d.geometry('900x600')
        self.d.update()

    def tearDown(self):
        self.d.destroy()
        settle()

    def _caption(self):
        def walk(w):
            for c in w.winfo_children():
                yield c
                yield from walk(c)
        return next(w for w in walk(self.d) if isinstance(w, tk.Label)
                    and str(w.cget('text')) == 'Learning paths')

    def test_options_items(self):
        self.assertEqual([t for t, _c in self.d._opt_items()],
                         ['Expand all', 'Collapse all', R.divider('Search'),
                          'Search', 'Search all',
                          R.divider('Clipboard'), 'Copy', 'Paste'])

    def test_expand_and_collapse_all(self):
        t = self.d.tree
        parents = [n for n in _all_nodes(t) if t.get_children(n)]
        self.assertTrue(parents)
        items = dict(self.d._opt_items())
        items['Expand all']()
        self.assertEqual(_open_count(t), len(parents))
        items['Collapse all']()
        self.assertEqual(_open_count(t), 0)

    def test_opens_collapsed_with_first_page_shown(self):
        t = self.d.tree
        self.assertEqual(_open_count(t), 0)
        first = R.tips_pages(self.d.data)[0][0]
        self.assertEqual(t.selection(), (first,))
        self.assertTrue(self.d.txt.get('1.0', 'end').strip())

    def _check_caption_row(self):
        import tkinter.font as tkfont
        self.d.update()
        btn, cap, crumb = self.d._opt_btn, self._caption(), self.d._crumb
        reading, treebox = self.d.txt.master, self.d.tree.master
        bottom = lambda w: w.winfo_rooty() + w.winfo_height()
        right = lambda w: w.winfo_rootx() + w.winfo_width()

        def text_bottom(lbl):
            descent = tkfont.Font(font=lbl.cget('font')).metrics('descent')
            return bottom(lbl) - (int(lbl.cget('bd')) + int(lbl.cget('pady'))
                                  + int(lbl.cget('highlightthickness'))
                                  + descent)
        self.assertEqual(btn._dd_label, 'Options')
        line = bottom(btn)
        # Button bottom lands on the text line by construction (see _align_opt);
        # font-baseline rounding can still differ by up to 1px across Tk / font
        # setups, so allow that slack on the text-line alignments.
        near = lambda a, b, m: self.assertLessEqual(abs(a - b), 1, m)
        near(text_bottom(crumb), line, 'crumb text on button bottom line')
        near(text_bottom(cap), line, 'caption text on button bottom line')
        gap = reading.winfo_rooty() - line
        self.assertGreater(gap, 0)
        near(reading.winfo_rooty() - text_bottom(crumb), gap,
             'reading-pane gap matches crumb text gap')
        near(treebox.winfo_rooty() - text_bottom(cap), gap,
             'tree-box gap matches caption text gap')
        self.assertEqual(right(btn), right(reading))
        self.assertGreater(btn.winfo_rootx(), crumb.winfo_rootx())

    def test_button_on_caption_row_aligned(self):
        """Options ▾ sits right-aligned on the caption row with its bottom on
        the breadcrumb's (and 'Learning paths') TEXT line, so its gap down to
        the reading box equals the text's gap; its right edge is the reading
        box's right edge. Holds in the current style and after a switch."""
        self.d.geometry('1100x640')
        self._check_caption_row()
        old = R.C['style']
        other = 'Cyberpunk' if old != 'Cyberpunk' and 'Cyberpunk' in R.STYLES \
            else next(n for n in R.STYLES if n != old)
        try:
            R.restyle_app(_root, other)
            self._check_caption_row()
        finally:
            R.restyle_app(_root, old)

    def _rightclick_rows(self, w):
        import inspect
        mod = inspect.getmodule(R.scroll_menu)
        seen = {}

        def fake_pick(_w, texts, _pick, **kw):
            seen['texts'] = list(texts)
        with unittest.mock.patch.object(mod, 'scroll_pick', fake_pick):
            w.event_generate('<Button-3>', x=5, y=5)
            self.d.update()
        return seen.get('texts')

    def test_rightclick_shows_single_clipboard_section(self):
        # The right-click menu carries ONE Clipboard section (Copy / Paste for
        # the reading pane), the same rows the Options ▾ dropdown shows — folded
        # in once, not duplicated by scroll_menu's own auto-fold.
        for w in [self.d.txt]:
            rows = self._rightclick_rows(w)
            self.assertEqual(rows[:3], [R.divider('Clipboard'), 'Copy', 'Paste'])
            self.assertEqual(rows.count('Copy'), 1, rows)
            self.assertEqual(rows.count('Paste'), 1, rows)
            self.assertEqual(sum('Clipboard' in r for r in rows), 1, rows)
            # the reader's own rows remain, after the clipboard section
            for r in ['Collapse all', 'Expand all', R.divider('Search'),
                      'Search', 'Search all']:
                self.assertIn(r, rows, w)

    def test_clipboard_items_under_clipboard_divider(self):
        rows = R.clipboard_items(self.d.txt)
        self.assertEqual([t for t, _c in rows],
                         [R.divider('Clipboard'), 'Copy', 'Paste'])


@unittest.skipIf(_root is None, 'no display')
class TestTipsInOptionsMenus(unittest.TestCase):
    """Tips is no longer a button in the AI (Wizard) popup or on the toolbar — it
    sits in the Guidance section of every Options ▾ dropdown, beside AI-Helper
    (helpers.guidance_rows)."""

    def tearDown(self):
        if R._TIPS_WIN is not None:
            R._TIPS_WIN.destroy()
            R._TIPS_WIN = None
        settle()

    def test_not_a_wizard_button(self):
        from test_wizard_disable import _agent, _Stub
        win = R.WizardAssistantDialog(_root, _agent(), _Stub(),
                                      character_enabled=False)
        self.addCleanup(win.destroy)
        win.update()
        self.assertFalse(hasattr(win, 'tips_btn'))

    def test_guidance_section_has_tips_and_ai_helper(self):
        rows = R.guidance_rows()
        self.assertEqual([t for t, _c in rows],
                         [R.divider('Guidance'), 'Tips',
                          R.subdivider('AI-Helper'), 'Manage AI', 'Wizard'])

    def test_ai_helper_rows_call_the_live_app(self):
        from unittest import mock
        calls = []
        app = type('App', (), {
            '_open_manage_ai': lambda self: calls.append('manage'),
            '_open_wizard': lambda self: calls.append('wizard')})()
        rows = dict(R.guidance_rows())
        with mock.patch.dict(R.guidance_rows.__globals__, _LIVE_APP=app):
            rows['Manage AI']()
            rows['Wizard']()
        self.assertEqual(calls, ['manage', 'wizard'])

    def test_no_manage_ai_button_in_wizard(self):
        from test_wizard_disable import _agent, _Stub
        win = R.WizardAssistantDialog(_root, _agent(), _Stub(),
                                      character_enabled=False)
        self.addCleanup(win.destroy)
        win.update()
        texts = []

        def walk(w):
            for c in w.winfo_children():
                try:
                    texts.append(c.cget('text'))
                except Exception:
                    pass
                walk(c)
        walk(win)
        self.assertNotIn('Manage AI', texts)

    def test_tips_row_opens_tips(self):
        tips = dict(R.guidance_rows())['Tips']
        tips()
        self.assertIsInstance(R._TIPS_WIN, R.TipsDialog)

    def test_not_on_main_toolbar(self):
        import inspect
        self.assertNotIn('open_tips', inspect.getsource(R.gui.build_toolbar))


if __name__ == '__main__':
    unittest.main()


class TestCheatSheetsInTips(unittest.TestCase):
    """MitMagick's curated "Cheat sheets" category (build-cheat-sheets.py) is the
    FIRST Tips category: one subcategory per vulnerability class, and every
    payload is a `code` block immediately followed by a one-line description
    paragraph."""

    def setUp(self):
        self.data = R.load_tips(R.resource_path(R.TIPS_FILE))

    def test_cheat_sheets_are_the_first_category(self):
        cats = self.data['categories']
        self.assertEqual(cats[0]['title'], 'Cheat sheets')
        # exactly one such category (the build replaces, never duplicates)
        self.assertEqual(sum(c['title'] == 'Cheat sheets' for c in cats), 1)

    def test_categories_alphabetical_after_cheat_sheets(self):
        titles = [c['title'] for c in self.data['categories']]
        # Cheat sheets then the Examples index are pinned to the front; the
        # learning paths follow them, alphabetical.
        self.assertEqual(titles[:2], ['Cheat sheets', 'Examples'])
        rest = titles[2:]
        self.assertEqual(rest, sorted(rest, key=str.lower))

    def test_covers_every_vuln_in_tips(self):
        cats = self.data['categories']
        cs = cats[0]
        sheet_titles = {s['title'] for s in cs['subcategories']}
        # One cheat sheet per learning-path category (a sheet for every vuln).
        # Count the learning paths only: Cheat sheets and the Examples index are
        # not vulnerability classes.
        learning_paths = [c for c in cats
                          if c['title'] not in ('Cheat sheets', 'Examples')]
        self.assertEqual(len(cs['subcategories']), len(learning_paths))
        # The core payload-driven classes are present and clearly named.
        for want in ('SQL injection', 'Cross-site scripting (XSS)',
                     'Server-side request forgery (SSRF)',
                     'XML external entity (XXE) injection',
                     'Server-side template injection', 'Path traversal',
                     'NoSQL injection', 'JWT attacks', 'Prototype pollution',
                     'GraphQL API vulnerabilities'):
            self.assertIn(want, sheet_titles)

    def test_every_payload_has_a_one_line_description(self):
        cs = self.data['categories'][0]
        payloads = 0
        for sub in cs['subcategories']:
            self.assertTrue(sub['items'], sub['title'])
            for it in sub['items']:
                blocks = it['blocks']
                self.assertTrue(blocks, it['title'])
                # Blocks come in (code, description) pairs.
                self.assertEqual(len(blocks) % 2, 0, it['title'])
                for i in range(0, len(blocks), 2):
                    code, desc = blocks[i], blocks[i + 1]
                    self.assertEqual(code['k'], 'code', it['title'])
                    self.assertTrue(code['seg'][0][0].strip(), it['title'])
                    self.assertEqual(desc['k'], 'p', it['title'])
                    d = desc.get('s', '').strip()
                    self.assertTrue(d, it['title'])          # a real description
                    self.assertEqual(d.count('\n'), 0, d)    # one line
                    payloads += 1
        self.assertGreaterEqual(payloads, 200)

    def test_no_burp_or_third_party_names_in_cheat_sheets(self):
        cs = self.data['categories'][0]
        text = _tips_all_text({'categories': [cs]}).lower()
        for word in ('burp', 'portswigger', 'collaborator', 'oastify',
                     'intruder', 'repeater', 'dom invader', 'clickbandit'):
            self.assertNotIn(word, text)

    def test_pages_are_reachable(self):
        pages = R.tips_pages(self.data)
        self.assertTrue(any(c.get('title') == 'Cheat sheets'
                            for _iid, c, _s, _it in pages))
