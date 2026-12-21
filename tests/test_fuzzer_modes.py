"""Fuzzer Modes ▾: the attack modes (Sniper / Cluster bomb / Pitchfork) sit at
the top with no '— Mode —' header, then a '— Parallel —' section holding exactly
Thread pool / Last-byte sync / Single-packet. All six rows are ONE radio group
on mode_var: exactly one ● at any time, whichever group the pick is in."""
import unittest
import unittest.mock

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

ATTACK = ['Sniper', 'Cluster bomb', 'Pitchfork']
PARALLEL = ['Thread pool', 'Last-byte sync', 'Single-packet']


def _name(label):
    return label[2:] if label[:2] in ('● ', '○ ') else label


@unittest.skipIf(_root is None, 'no display for Tk')
class FuzzerModes(unittest.TestCase):
    def setUp(self):
        self.d = R.FuzzerDialog(_root, R.SiteNode('http://a.test/x', 'page'))
        self.d.update_idletasks()
        # Picking reopens the menu; keep the popup off for the test.
        self._p = unittest.mock.patch.object(self.d.mode_btn, 'open_menu',
                                             lambda *a, **k: None)
        self._p.start()

    def tearDown(self):
        self._p.stop()
        self.d.destroy()
        settle()

    def _labels(self):
        return [t for t, _c in self.d._mode_items()]

    def _marked(self):
        return [_name(t) for t, c in self.d._mode_items()
                if c is not None and t.startswith('● ')]

    def _pick(self, name):
        cmd = next(c for t, c in self.d._mode_items()
                   if c is not None and _name(t) == name)
        cmd()

    def test_layout(self):
        labels = self._labels()
        self.assertNotIn(R.divider('Mode'), labels)
        dividers = [t for t, c in self.d._mode_items() if c is None]
        self.assertEqual(dividers, [R.divider('Parallel')])
        i = labels.index(R.divider('Parallel'))
        # Attack rows above, as plain root rows; exactly the 3 parallel rows
        # below, as the Parallel subsection.
        self.assertEqual([_name(t) for t in labels[:i]], ATTACK)
        self.assertEqual([_name(t) for t in labels[i + 1:]], PARALLEL)
        self.assertTrue(all(t[:2] in ('● ', '○ ') for t in labels
                            if t != R.divider('Parallel')))

    def test_one_mark_across_both_groups(self):
        self.assertEqual(len(self._marked()), 1)
        for name in ATTACK + PARALLEL + ['Pitchfork', 'Single-packet', 'Sniper']:
            self._pick(name)
            self.assertEqual(self._marked(), [name])
            self.assertEqual(self.d.mode_var.get(), name)

    def test_parallel_pick_clears_attack_mark_and_back(self):
        self._pick('Cluster bomb')
        self._pick('Last-byte sync')
        marked = self._marked()
        self.assertEqual(marked, ['Last-byte sync'])
        self.assertFalse(set(marked) & set(ATTACK))
        self._pick('Sniper')
        self.assertEqual(self._marked(), ['Sniper'])


if __name__ == '__main__':
    unittest.main()
