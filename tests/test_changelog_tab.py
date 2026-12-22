"""Settings ▸ Change log: a tab right before About holding one read-only text
box (the Logs tab's widget) with one 'vX.Y.Z: <change>' line per feature / fix,
ordered by version number. Needs a display; skipped otherwise."""
import re
import unittest

from _bootstrap import mitmagick as R
from _tk import root as _tk_root, settle

_root = _tk_root()


class ChangelogText(unittest.TestCase):
    def test_one_line_per_change_in_version_order(self):
        text = R.changelog_text((
            ('1.10.0', ('ten',)),
            ('1.2.0', ('two a', 'two b')),
            ('1.0.0', ('first',)),
        ))
        self.assertEqual(text.splitlines(), [
            'v1.0.0: first',
            'v1.2.0: two a',
            'v1.2.0: two b',
            'v1.10.0: ten',          # numeric order, not text order
        ])

    def test_shipped_changelog_format(self):
        lines = R.changelog_text().splitlines()
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r'^v\d+\.\d+\.\d+: \S')
            self.assertNotIn('\n', line)
        versions = [tuple(map(int, re.match(r'v(\d+)\.(\d+)\.(\d+)', l).groups()))
                    for l in lines]
        self.assertEqual(versions, sorted(versions))
        self.assertIn('v1.0.0: First release.', lines)
        self.assertTrue(any(l.startswith('v1.1.1: ') for l in lines))


class ChangelogTab(unittest.TestCase):
    def setUp(self):
        self.d = R.SettingsDialog(_root, dict(R.load_settings()),
                                  on_apply=lambda patch: None)
        self.d.update_idletasks()

    def tearDown(self):
        self.d.destroy()
        settle()

    def test_tab_sits_right_before_about(self):
        names = [self.d._nb.tab(t, 'text') for t in self.d._nb.tabs()]
        self.assertEqual(names[-2:], ['Change log', 'About'])

    def test_text_box_shows_the_changelog_read_only(self):
        txt = self.d._changelog_txt
        self.assertIsInstance(txt, R.Text95)
        self.assertEqual(txt.get('1.0', 'end-1c'), R.changelog_text())
        self.assertTrue(txt._readonly)


if __name__ == '__main__':
    unittest.main()
