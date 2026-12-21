"""Shared text search (TextSearchController — Repeater, Proxy, Fuzzer, History,
Node Inspector, Deobfuscator, Disassembler): matches found in Python and tagged
in batches must land on EXACTLY the positions Tk's own search finds (emoji count
as two Tk columns on Tk 8.6), stay fast with thousands of matches, and the
current match must be marked distinctly from the other matches in every style."""
import random
import time
import unittest

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _tk_positions(text, q):
    """Reference positions from Tk itself: its CASE-SENSITIVE search over a
    lowercased copy. (Tk 8.6's `search -nocase` segfaults on text holding an
    emoji — one reason the controller no longer uses it.)"""
    ref = tk.Text(_root)
    try:
        ref.insert('1.0', text.lower())
        out, idx = [], '1.0'
        while True:
            p = ref.search(q.lower(), idx, stopindex='end')
            if not p:
                return out
            out.append(ref.index(p))
            idx = '%s+%dc' % (p, len(q))
    finally:
        ref.destroy()


@unittest.skipIf(_root is None, 'no display for Tk')
class SameAsTkSearch(unittest.TestCase):
    def setUp(self):
        self.t = tk.Text(_root)

    def tearDown(self):
        self.t.destroy()
        settle()

    def _check(self, text, q):
        self.t.delete('1.0', 'end')
        self.t.insert('1.0', text)
        c = R.TextSearchController([self.t])
        c._q = q
        hits = c._rebuild()
        got = [self.t.index(a) for _w, a, _b in hits]
        self.assertEqual(got, _tk_positions(text, q), (text[:60], q))
        for _w, a, b in hits:
            self.assertEqual(self.t.get(a, b).lower(), q.lower())

    def test_emoji_accents_case_multiline(self):
        text = ('ab😀cd needle x\n🙂🙂 é needle\nnoemoji needle\n'
                'ΣΣ NEEDLE ẞ needle\n😀needle😀needle\n\nNeEdLe')
        for q in ('needle', 'e', 'd', 'ne', 'needle\n'):
            self._check(text, q)

    def test_random_texts(self):
        rnd = random.Random(7)
        alphabet = 'abcAB e\n\t😀é<>"=/'
        for _ in range(40):
            text = ''.join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 300)))
            for q in ('a', 'ab', 'e ', 'b\na'):
                self._check(text, q)

    def test_thousands_of_matches_are_fast(self):
        text = ('<div class="row">lorem ipsum dolor sit amet</div>\n' * 3000)
        self.t.insert('1.0', text)
        c = R.TextSearchController([self.t])
        t0 = time.time()
        n = c.search('e')
        dt = time.time() - t0
        self.assertGreater(n, 5000)
        self.assertLess(dt, 0.5, f'{n} matches took {dt:.2f}s')


@unittest.skipIf(_root is None, 'no display for Tk')
class CurrentMatchStandsOut(unittest.TestCase):
    def test_raised_border_and_jump(self):
        t = tk.Text(_root, height=5)
        t.pack()
        t.insert('1.0', 'x\n' * 200 + 'target here\n')
        c = R.TextSearchController([t])
        self.assertEqual(c.search('target'), 1)
        _root.update()
        self.assertEqual(str(t.tag_cget('mm_search_cur', 'relief')), 'raised')
        self.assertIsNotNone(t.bbox('201.0'), 'did not scroll to the match')
        t.destroy()
        settle()

    def test_every_style_distinguishes_current_from_other_matches(self):
        def lum(h):
            h = h.lstrip('#')
            r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
            f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
            return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)

        def ratio(a, b):
            la, lb = sorted((lum(a), lum(b)), reverse=True)
            return (la + 0.05) / (lb + 0.05)

        def hue_gap(a, b):
            import colorsys
            ha = colorsys.rgb_to_hsv(*(int(a[i:i + 2], 16) / 255 for i in (1, 3, 5)))[0]
            hb = colorsys.rgb_to_hsv(*(int(b[i:i + 2], 16) / 255 for i in (1, 3, 5)))[0]
            d = abs(ha - hb)
            return min(d, 1 - d)
        for name, s in R.STYLES.items():
            cur, hit = s['cur_bg'], s['hit_bg']
            self.assertTrue(ratio(cur, hit) >= 1.25 or hue_gap(cur, hit) >= 0.15,
                            f'{name}: current match {cur} ~ other matches {hit}')


if __name__ == '__main__':
    unittest.main()
