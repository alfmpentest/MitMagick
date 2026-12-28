"""Settings ▸ About shows ONLY: a title row (wizard hat icon + 'MITMAGICK' +
the version 'v1.1.5' on the same line), the one-line description, 'Tools used:' and the tool bullets (TOOLS) in 2 grid
columns (order kept, column-major) — nothing else (no links,
buttons). A missing hat file falls back to the text-only title.
SettingsDialog._tab_about only touches the notebook, so it is driven with a
bare self. Needs a display; skipped otherwise."""
import contextlib
import os
import shutil
import tempfile
import types
import unittest
import unittest.mock
from tkinter import ttk

from _bootstrap import mitmagick as R
from _tk import tk, root as _tk_root, settle

_root = _tk_root()

TOOLS = ['Selenium', 'Requests', 'BeautifulSoup4', 'Cryptography',
         'Pillow', 'NetworkX', 'Matplotlib', 'h2', 'PySocks', 'requests-ntlm',
         'Ollama', 'Firefox ESR', 'certutil (NSS)',
         'WhatWeb', 'Nmap', 'wafw00f', 'httpx', 'Tor', 'hashcat', 'hashid',
         'bcrypt',
         'python-Wappalyzer', 'dnspython', 'python-whois']
PER_COL = (len(TOOLS) + 1) // 2      # column-major, 2 columns
VERSION = 'v1.1.10'


D = R            # modules share one namespace (see mitmagick/__init__.py)


@contextlib.contextmanager
def icon_dir(files=None):
    """Point dialogs' icon lookup at a temp dir holding `files` {name: bytes}
    (empty → mitmagick-ico.png missing)."""
    tmp = tempfile.mkdtemp()
    try:
        for name, data in (files or {}).items():
            with open(os.path.join(tmp, name), 'wb') as fh:
                fh.write(data)
        with unittest.mock.patch.object(D, '_node_icon_dir', lambda: tmp):
            yield tmp
    finally:
        shutil.rmtree(tmp, True)


def walk(w):
    for c in w.winfo_children():
        yield c
        yield from walk(c)


def ordered_children(w):
    """Children in layout order (pack order, else grid row/column)."""
    packed = w.pack_slaves()
    if packed:
        return list(packed)
    return sorted(w.grid_slaves(), key=lambda c: (int(c.grid_info()['row']),
                                                  int(c.grid_info()['column'])))


def has_image(lbl):
    return bool(str(lbl.cget('image')))


@unittest.skipIf(_root is None, 'no display for Tk')
class AboutTabTest(unittest.TestCase):
    def build(self, ctx=None):
        self.frame = tk.Frame(_root)
        self.nb = ttk.Notebook(self.frame)
        with ctx or contextlib.nullcontext():
            R.SettingsDialog._tab_about(types.SimpleNamespace(), self.nb)
        self.page = self.nb.nametowidget(self.nb.tabs()[-1])
        _root.update_idletasks()

    def setUp(self):
        self.build()

    def tearDown(self):
        self.frame.destroy()
        settle()

    def labels(self):
        return [w for w in walk(self.page) if isinstance(w, tk.Label)]

    def texts(self):
        return [w.cget('text') for w in self.labels() if w.cget('text')]

    def title_label(self):
        hits = [w for w in self.labels() if w.cget('text') == 'MITMAGICK']
        self.assertEqual(len(hits), 1)
        return hits[0]

    def bullets(self):
        return [w for w in self.labels()
                if str(w.cget('text')).startswith('•  ')]

    def test_tab_title(self):
        self.assertEqual(self.nb.tab(self.nb.tabs()[-1], 'text').strip(),
                         'About')

    def test_version_same_size_as_title(self):
        ver = [w for w in self.labels() if w.cget('text') == VERSION]
        self.assertEqual(len(ver), 1)
        size = lambda w: tk.font.Font(font=w.cget('font')).actual('size')
        self.assertEqual(size(ver[0]), size(self.title_label()))

    def test_only_expected_widgets(self):
        for w in walk(self.page):
            self.assertIsInstance(w, (tk.Label, tk.Frame),
                                  type(w).__name__)
        texts = self.texts()
        # 4 header texts + the tool bullets + one attribution line.
        self.assertEqual(len(texts), 5 + len(TOOLS), texts)
        self.assertIn('Tips, Cheat Sheets and Examples from BurpSuite Academy',
                      texts)
        self.assertEqual(sorted(texts[:4]),
                         sorted(['MITMAGICK', VERSION,
                                 'AI-powered MitM proxy tool.',
                                 'Tools used:']))
        imgs = [w for w in self.labels() if has_image(w)]
        self.assertEqual(len(imgs), 1, 'exactly one image: the hat')

    def test_page_order(self):
        top = ordered_children(self.page)
        flat = []
        for w in top:
            t = [x.cget('text') for x in ([w] + list(walk(w)))
                 if isinstance(x, tk.Label) and x.cget('text')]
            flat.append(t)
        joined = [t for ts in flat for t in ts]
        self.assertEqual(joined[0], 'MITMAGICK')
        self.assertEqual(joined[1], VERSION)
        self.assertEqual(joined[2], 'AI-powered MitM proxy tool.')
        self.assertEqual(joined[3], 'Tools used:')

    def test_version_on_title_line(self):
        """The version sits right of 'MITMAGICK', in the same row."""
        title = self.title_label()
        ver = [w for w in self.labels() if w.cget('text') == VERSION]
        self.assertEqual(len(ver), 1)
        self.assertIs(ver[0].master, title.master)
        row = ordered_children(title.master)
        self.assertLess(row.index(title), row.index(ver[0]))
        self.assertEqual(VERSION, 'v' + R.APP_VERSION)

    def test_tools_two_columns_column_major(self):
        b = self.bullets()
        self.assertEqual(len(b), len(TOOLS))
        names = [w.cget('text')[3:] for w in b]
        self.assertEqual(sorted(names), sorted(TOOLS))
        parents = {str(w.master) for w in b}
        self.assertEqual(len(parents), 1, 'all bullets in one grid')
        info = {w.cget('text')[3:]: w.grid_info() for w in b}
        self.assertTrue(all(i for i in info.values()), 'bullets not gridded')
        cols = {}
        for name, i in info.items():
            cols.setdefault(int(i['column']), []).append(
                (int(i['row']), name))
        self.assertEqual(len(cols), 2, cols.keys())
        c0, c1 = (sorted(cols[k]) for k in sorted(cols))
        self.assertEqual([n for _, n in c0], TOOLS[:PER_COL])
        self.assertEqual([n for _, n in c1], TOOLS[PER_COL:])

    def test_hat_first_on_title_row(self):
        """The hat is drawn left of the text on the title row: either the
        title label's own image (compound='left') or a separate image label
        placed before it on the same row."""
        self.assertTrue(os.path.isfile(os.path.join(D._node_icon_dir(),
                                                    'mitmagick-ico.png')))
        title = self.title_label()
        if has_image(title):
            self.assertEqual(str(title.cget('compound')), 'left')
            hat = title
        else:
            row = ordered_children(title.master)
            hat = row[0]
            self.assertTrue(has_image(hat), 'first item is not the hat image')
            self.assertIs(row[1], title)
        gi = title.grid_info() or {}
        if gi:
            self.assertEqual(int(gi['row']), 0)
            self.assertEqual(int(gi['column']), 0)
        img = str(hat.cget('image'))
        h = int(_root.tk.call('image', 'height', img))
        self.assertTrue(8 <= h <= 48, f'hat height {h}px')

    def test_grid_positions(self):
        pos = {w.cget('text'): (int(w.grid_info()['row']),
                                int(w.grid_info()['column']))
               for w in self.labels() if w.grid_info()}
        head = self.title_label().master
        self.assertEqual((int(head.grid_info()['row']),
                          int(head.grid_info()['column'])), (0, 0))
        self.assertEqual(pos['AI-powered MitM proxy tool.'], (1, 0))
        self.assertEqual(pos['Tools used:'], (2, 0))
        for i, t in enumerate(TOOLS):
            self.assertEqual(pos['•  ' + t], (3 + i % PER_COL, i // PER_COL), t)

    def test_hat_image_survives_gc(self):
        import gc
        gc.collect()
        hat = [w for w in self.labels() if has_image(w)][0]
        img = str(hat.cget('image'))
        self.assertIn(img, _root.tk.call('image', 'names'))

    def _assert_text_only(self):
        self.assertEqual([w for w in self.labels() if has_image(w)], [])
        title = self.title_label()
        self.assertEqual(title.cget('text'), 'MITMAGICK')
        self.assertEqual(self.texts()[0], 'MITMAGICK')
        self.assertEqual(len(self.bullets()), len(TOOLS))

    def test_missing_hat_falls_back_to_text(self):
        self.frame.destroy()
        self.build(icon_dir())
        self._assert_text_only()

    def test_corrupt_hat_falls_back_to_text(self):
        self.frame.destroy()
        self.build(icon_dir({'mitmagick-ico.png': b'not a png'}))
        self._assert_text_only()

    def test_uses_the_app_icon(self):
        """Same image as the window icon, not the old hat."""
        seen = []
        real_isfile = os.path.isfile

        def spy(p):
            seen.append(os.path.basename(p))
            return real_isfile(p)
        with unittest.mock.patch.object(D.os.path, 'isfile', spy):
            self.assertIsNotNone(D._about_hat_photo())
        self.assertIn('mitmagick-ico.png', seen)
        self.assertNotIn('merlin-hat.png', seen)

    def test_loader_returns_none_when_missing(self):
        with icon_dir():
            self.assertIsNone(D._about_hat_photo())

# pip name (lower-case) -> its About label, where they differ only by more
# than letter case. Unlisted names are matched case-insensitively.
PIP_TO_ABOUT = {'beautifulsoup4': 'BeautifulSoup4', 'pillow': 'Pillow',
                'pysocks': 'PySocks', 'networkx': 'NetworkX'}


def required_pip_names(path):
    """The uncommented requirement names in requirements.txt (optional deps
    are the commented-out lines, so they are skipped)."""
    import re
    names = []
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            line = line.split('#', 1)[0].strip()
            if line:
                names.append(re.split(r'[<>=!~\[; ]', line, 1)[0])
    return names


@unittest.skipIf(_root is None, 'no display for Tk')
class AboutListsEveryRequirement(unittest.TestCase):
    """Regression guard: every required Python dependency in requirements.txt
    is credited in Settings ▸ About 'Tools used' (external tools and optional
    deps are not checked)."""

    def test_every_required_dep_in_about(self):
        frame = tk.Frame(_root)
        nb = ttk.Notebook(frame)
        try:
            R.SettingsDialog._tab_about(types.SimpleNamespace(), nb)
            page = nb.nametowidget(nb.tabs()[-1])
            about = [str(w.cget('text'))[3:] for w in walk(page)
                     if isinstance(w, tk.Label)
                     and str(w.cget('text')).startswith('•  ')]
        finally:
            frame.destroy()
            settle()
        lower = {a.lower() for a in about}
        reqs = required_pip_names(R.resource_path('requirements.txt'))
        self.assertTrue(reqs)
        missing = []
        for pip in reqs:
            label = PIP_TO_ABOUT.get(pip.lower(), pip)
            if label not in about and label.lower() not in lower:
                missing.append('%s (as %r)' % (pip, label))
        self.assertEqual(missing, [], 'add these to the About tools tuple')


if __name__ == '__main__':
    unittest.main()
