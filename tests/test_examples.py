"""The Tips "Examples" index — the worked PortSwigger labs, CONSOLIDATED out of
the theory pages' own (already MitMagick-worded) "Example:" sections into one
browsable category pinned right after "Cheat sheets". Each lab lives in one place:
the theory page keeps its theory, the Examples index holds the walk-through.

Covers build-examples.py's gathering (split per "Example:" heading, one
subcategory per topic), the consolidation (_strip_examples / consolidate lift the
examples out of the theory pages), the reader's pin order (tips._pin_order /
load_tips), and the shipped mitmagick_tips.json artifact (Examples present, all
topics/labs, no embedded examples left on the theory pages, no third-party tool
names or links — the same policy the theory pages meet).
"""
import importlib.util
import json
import os
import re
import unittest

from _bootstrap import mitmagick as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TIPS = os.path.join(ROOT, 'mitmagick_tips.json')

# The no-third-party-tool / no-link words test_tips.py forbids in the reader.
FORBIDDEN = re.compile(
    r'portswigger\.net|\bburp\b|\bbapp\b|oastify|dom invader|clickbandit|'
    r'turbo intruder|param miner|extension store', re.I)


def _load_builder():
    spec = importlib.util.spec_from_file_location(
        'build_examples', os.path.join(ROOT, 'build-examples.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # defines only; main() is __main__-guarded
    return mod


BE = _load_builder()


class SplitExamplesTest(unittest.TestCase):
    def test_splits_each_example_drops_theory(self):
        blocks = [
            {'k': 'p', 's': 'theory intro, not an example'},
            {'k': 'h', 's': 'Example: First lab'},
            {'k': 'p', 's': '**Solution**'},
            {'k': 'li', 's': 'do a thing'},
            {'k': 'h', 's': 'Example: Second lab'},
            {'k': 'li', 's': 'do another thing'},
        ]
        got = BE._split_examples(blocks)
        self.assertEqual([t for t, _ in got], ['First lab', 'Second lab'])
        # theory before the first Example heading is dropped
        self.assertNotIn('theory intro, not an example',
                         [b.get('s') for _, body in got for b in body])
        # the Example heading itself is not kept in the body
        self.assertTrue(all(not b.get('s', '').startswith('Example:')
                            for _, body in got for b in body))

    def test_page_with_no_examples_yields_nothing(self):
        self.assertEqual(BE._split_examples(
            [{'k': 'p', 's': 'just theory'}]), [])

    def test_strip_keeps_theory_drops_examples(self):
        blocks = [
            {'k': 'p', 's': 'theory intro'},
            {'k': 'h', 's': 'Example: First lab'},
            {'k': 'li', 's': 'step'},
            {'k': 'h', 's': 'Example: Second lab'},
            {'k': 'li', 's': 'step'},
        ]
        got = BE._strip_examples(blocks)
        self.assertEqual(got, [{'k': 'p', 's': 'theory intro'}])

    def test_strip_leaves_an_example_free_page_untouched(self):
        page = [{'k': 'p', 's': 'all theory'}, {'k': 'li', 's': 'point'}]
        self.assertEqual(BE._strip_examples(page), page)


class ConsolidateTest(unittest.TestCase):
    def _data(self):
        return {'categories': [
            {'title': 'Cheat sheets', 'subcategories': [
                {'title': 'x', 'items': [{'title': 'p', 'blocks': [
                    {'k': 'h', 's': 'Example: keep me'}, {'k': 'li', 's': 'v'}]}]}]},
            {'title': 'SQL injection', 'subcategories': [
                {'title': 'intro', 'items': [{'title': 'theory', 'blocks': [
                    {'k': 'p', 's': 'the theory'},
                    {'k': 'h', 's': 'Example: Blind SQLi'},
                    {'k': 'li', 's': 'step'}]}]}]},
        ]}

    def test_consolidate_strips_theory_pages_only(self):
        data = self._data()
        moved = BE.consolidate(data)
        self.assertEqual(moved, 1)
        # the theory page keeps only its theory
        sqli = data['categories'][1]['subcategories'][0]['items'][0]
        self.assertEqual(sqli['blocks'], [{'k': 'p', 's': 'the theory'}])
        # pinned categories (Cheat sheets) are left untouched
        cs = data['categories'][0]['subcategories'][0]['items'][0]
        self.assertEqual(len(cs['blocks']), 2)

    def test_build_then_consolidate_moves_each_lab_once(self):
        data = self._data()
        cat = BE.build_category(data)
        BE.consolidate(data)
        # the lab is in the Examples category…
        self.assertEqual(cat['subcategories'][0]['items'][0]['title'], 'Blind SQLi')
        # …and gone from the theory page
        sqli = data['categories'][1]['subcategories'][0]['items'][0]
        self.assertFalse(any(b.get('s', '').startswith('Example:')
                             for b in sqli['blocks']))


class BuildCategoryTest(unittest.TestCase):
    def test_gathers_per_topic_skips_pinned(self):
        data = {'categories': [
            {'title': 'Cheat sheets', 'subcategories': [
                {'title': 'x', 'items': [{'title': 'p', 'blocks': [
                    {'k': 'h', 's': 'Example: should be skipped'},
                    {'k': 'li', 's': 'nope'}]}]}]},
            {'title': 'SQL injection', 'subcategories': [
                {'title': 'intro', 'items': [{'title': 'theory', 'blocks': [
                    {'k': 'h', 's': 'Example: Blind SQLi'},
                    {'k': 'li', 's': 'step'}]}]}]},
        ]}
        cat = BE.build_category(data)
        self.assertEqual(cat['title'], 'Examples')
        self.assertEqual([s['title'] for s in cat['subcategories']],
                         ['SQL injection'])          # Cheat sheets skipped
        self.assertEqual(cat['subcategories'][0]['items'][0]['title'],
                         'Blind SQLi')


class PinOrderTest(unittest.TestCase):
    def test_pin_order_puts_examples_after_cheat_sheets(self):
        cats = [{'title': 'Authentication'}, {'title': 'Examples'},
                {'title': 'Cheat sheets'}, {'title': 'API testing'}]
        out = [c['title'] for c in R._pin_order(cats)]
        self.assertEqual(out[:2], ['Cheat sheets', 'Examples'])
        self.assertEqual(out[2:], ['Authentication', 'API testing'])  # rest in order

    def test_load_tips_applies_the_pin(self):
        titles = [c['title'] for c in R.load_tips(TIPS)['categories']]
        self.assertEqual(titles[:2], ['Cheat sheets', 'Examples'])


class BundledExamplesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(TIPS, encoding='utf-8') as f:
            data = json.load(f)
        ex = [c for c in data['categories'] if c['title'] == 'Examples']
        cls.ex = ex[0] if ex else None

    def test_examples_category_exists(self):
        self.assertIsNotNone(self.ex)

    def test_all_topics_and_labs_present(self):
        self.assertGreaterEqual(len(self.ex['subcategories']), 25)
        labs = sum(len(s['items']) for s in self.ex['subcategories'])
        self.assertGreaterEqual(labs, 250)

    def test_every_lab_page_has_blocks_and_a_clean_title(self):
        for s in self.ex['subcategories']:
            for it in s['items']:
                self.assertTrue(it['blocks'], it['title'])
                self.assertFalse(it['title'].startswith('Example:'), it['title'])

    def test_theory_pages_carry_no_embedded_examples(self):
        # Consolidated: the worked labs live ONLY in the Examples index, never
        # embedded as "Example:" sections on the theory pages.
        with open(TIPS, encoding='utf-8') as f:
            data = json.load(f)
        for cat in data['categories']:
            if cat['title'] in ('Cheat sheets', 'Examples'):
                continue
            for sub in cat.get('subcategories', []):
                for it in sub.get('items', []):
                    embedded = [b['s'] for b in it['blocks']
                                if b['k'] == 'h'
                                and b.get('s', '').startswith('Example:')]
                    self.assertEqual(embedded, [], it['title'])

    def test_no_third_party_tool_names_or_links(self):
        hits = []
        for s in self.ex['subcategories']:
            for it in s['items']:
                parts = [it['title']]
                for b in it['blocks']:
                    parts.append(b.get('s', ''))
                    parts += [seg[0] for seg in b.get('seg', ())]
                    parts += list(b.get('cells', ()))
                hits += [(it['title'], p[:50]) for p in parts if FORBIDDEN.search(p)]
        self.assertEqual(hits, [])


if __name__ == '__main__':
    unittest.main()
