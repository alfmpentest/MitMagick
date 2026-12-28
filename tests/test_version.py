"""Version is 1.0 wherever the app states it: the HAR `creator.version`
(including the app's own export call, which passes no version). The About page
shows the app version, 1.1.10, next to the name. No leftover 2.x version string anywhere in the
shipped source/docs."""
import os
import re
import unittest

from _bootstrap import mitmagick as R

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_OLD = re.compile(r'\bv2\.\d\b|\bversion\W{0,4}2\.\d\b', re.I)


def _shipped_files():
    yield os.path.join(_REPO, 'README.md')
    yield os.path.join(_REPO, 'install.sh')
    pkg = os.path.join(_REPO, 'mitmagick')
    for name in sorted(os.listdir(pkg)):
        if name.endswith('.py'):
            yield os.path.join(pkg, name)


class VersionTest(unittest.TestCase):
    def test_har_creator_default_is_1_0(self):
        self.assertEqual(R.build_har([])['log']['creator'],
                         {'name': 'MitMagick', 'version': '1.0'})

    def test_about_shows_version_and_content(self):
        """The About tab shows the title with the version (1.1.10), the
        description and 'Tools used:' (widget-level check: test_about_tab.py)."""
        with open(os.path.join(_REPO, 'mitmagick', 'dialogs.py'),
                  encoding='utf-8') as f:
            src = f.read()
        about = src[src.index('def _tab_about'):]
        about = about[:about.index('\n    def ', 1)]
        self.assertEqual(R.APP_VERSION, '1.1.10')
        self.assertIn("'v' + APP_VERSION", about)
        for text in ("'MITMAGICK'", "'AI-powered MitM proxy tool.'",
                     "'Tools used:'"):
            self.assertIn(text, about)

    def test_no_leftover_2x_version(self):
        hits = []
        for path in _shipped_files():
            if not os.path.exists(path):
                continue
            with open(path, encoding='utf-8', errors='replace') as f:
                for i, line in enumerate(f, 1):
                    if _OLD.search(line):
                        hits.append(f'{os.path.relpath(path, _REPO)}:{i}: '
                                    f'{line.strip()[:80]}')
        self.assertEqual(hits, [])


if __name__ == '__main__':
    unittest.main()
