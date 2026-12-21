"""Pure rename to MitMagick: the previous product name appears NOWHERE in the
repo — no file content (text or binary) and no file/dir name — outside .git/
and .claude/. tests/ included, this file too: the name is only ever built from
pieces at runtime, so the scan can't match itself.

Scanned set = `git ls-files -co --exclude-standard` (tracked + untracked, minus
ignored build junk such as __pycache__/*.pyc, which embeds the checkout's
absolute path — the checkout DIRECTORY name is outside the repo's control).

Also here: the test-run sandbox guard (tests/_bootstrap.py) — tests must never
write the user's real ~/.mitmagick.
"""
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import mitmagick as R, TEST_DATA_DIR

REPO = Path(__file__).resolve().parent.parent
OLD = ('rec' + 'onner').encode()          # never spelled out in this file
SKIP_TOP = {'.git', '.claude'}
_G = R.ai_badge_state.__globals__


def _repo_files():
    try:
        out = subprocess.run(
            ['git', '-C', str(REPO), 'ls-files', '-co', '--exclude-standard', '-z'],
            capture_output=True, check=True, timeout=30).stdout
        rels = [r for r in out.decode('utf-8', 'surrogateescape').split('\0') if r]
    except (OSError, subprocess.SubprocessError):
        rels = []
        for dp, dns, fns in os.walk(REPO):
            rel_dp = os.path.relpath(dp, REPO)
            if rel_dp == '.':
                dns[:] = [d for d in dns if d not in SKIP_TOP]
            dns[:] = [d for d in dns if d != '__pycache__']
            rels += [os.path.normpath(os.path.join(rel_dp, f)) for f in fns]
    return sorted(r for r in rels if r.split('/', 1)[0] not in SKIP_TOP)


class NoOldNameTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = _repo_files()

    def test_scan_covers_the_repo(self):
        for must in ('install.sh', 'README.md', 'mitmagick/app.py',
                     'tests/test_no_old_name.py', 'mitmagick-icons/mitmagick-ico.png'):
            self.assertIn(must, self.files)

    def test_no_file_or_dir_name(self):
        hits = [f for f in self.files if OLD in f.lower().encode()]
        self.assertEqual(hits, [])

    def test_no_content(self):
        hits = []
        for rel in self.files:
            p = REPO / rel
            if not p.is_file():
                continue          # deleted-but-tracked, or a dangling link
            data = p.read_bytes()
            if OLD not in data.lower():
                continue
            for n, line in enumerate(data.split(b'\n'), 1):
                if OLD in line.lower():
                    hits.append('%s:%d: %s' % (
                        rel, n, line.strip()[:100].decode('utf-8', 'replace')))
        self.assertEqual(hits, [], '\n' + '\n'.join(hits[:60]))

    def test_this_file_does_not_match_itself(self):
        self.assertNotIn(OLD, Path(__file__).read_bytes().lower())


class TestSandboxGuardTest(unittest.TestCase):
    """Tests must never write the user's real ~/.mitmagick (tests/_bootstrap.py
    redirects the two writers — popup geometry and the proxy CA)."""

    def test_writers_point_at_test_dir(self):
        for name in ('_POPUP_GEOM_FILE', 'PROXY_CA_DIR', 'PROXY_CA_CERT',
                     'PROXY_CA_KEY'):
            self.assertTrue(str(_G[name]).startswith(str(TEST_DATA_DIR)), name)

    def test_popup_flush_never_mkdirs_settings_dir(self):
        made = []
        with mock.patch.object(Path, 'mkdir', autospec=True,
                               side_effect=lambda p, *a, **k: made.append(p)):
            _G['_popup_geom_flush']()
        self.assertNotIn(_G['SETTINGS_DIR'], made)

    def test_data_dir_is_mitmagick(self):
        self.assertEqual(_G['SETTINGS_DIR'], Path.home() / '.mitmagick')


if __name__ == '__main__':
    unittest.main()
