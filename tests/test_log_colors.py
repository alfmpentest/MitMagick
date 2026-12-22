"""Log colouring (logstyle.py), shared by the startup splash, Settings ▸ Logs and
the main window's status line: timestamp dim, message by kind (err / warn / ok /
normal text), continuation lines inherit; each style has readable log colours.
The splash no longer prints '↳ took N s' lines."""
import os
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from tkinter import ttk

from _bootstrap import mitmagick as R, _REPO_ROOT
from _tk import tk, root as _tk_root, settle

_root = _tk_root()


def _lum(h):
    h = h.lstrip('#')
    r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def _ratio(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


class Classify(unittest.TestCase):
    CASES = {
        'err': ['Proxy: proxy bind failed on :8080 — [Errno 98] in use',
                'Scan failed — see status log.', 'Auth dialog error: boom',
                'WS upstream connect failed: timed out',
                'Proxy history: could not record https://x/ — KeyError: 1',
                '[12:00:00]  ERROR: boom'],
        'warn': ['  optional libraries missing (features disabled): x',
                 'Scan stopped — 3 nodes.', 'out of scope (blocked): https://x/',
                 'SOCKS/Control ports must be numbers.', 'Proxy: proxy stopped'],
        'ok': ['MitMagick is ready.', 'Scan complete — 42 nodes.',
               'Saved 12 nodes to /tmp/x.json', 'Settings applied.',
               'Proxy: proxy listening on 127.0.0.1:8080', '  loaded 0 contexts'],
        'info': ['Starting MitMagick…', 'Loading module deps…',
                 '  importing networkx…', 'Selected: https://x/login',
                 'Scanning subdomain: a.x', '[12:00:00]  Building panels…'],
    }

    def test_kinds(self):
        for kind, msgs in self.CASES.items():
            for m in msgs:
                self.assertEqual(R.log_kind(m), kind, m)

    def test_continuation_lines_inherit(self):
        lines = ['[12:00:01]  ERROR: boom', 'Traceback (most recent call last):',
                 '  File "x.py", line 1', '[12:00:02]  Building panels…', 'more']
        kinds = [k for _l, _n, k in R.log_line_kinds(lines)]
        self.assertEqual(kinds, ['err', 'err', 'err', 'info', 'info'])


class Palettes(unittest.TestCase):
    def test_every_style_has_readable_log_colours(self):
        for name, s in R.STYLES.items():
            for key, need in (('log_ts', 3.0), ('log_ok', 4.5),
                              ('log_warn', 4.5), ('log_err', 4.5)):
                self.assertIn(key, s, name)
                for bg in ('window', 'bg'):
                    self.assertGreaterEqual(
                        _ratio(s[key], s[bg]), need - 0.05,
                        f'{name}: {key} on {bg}')


@unittest.skipIf(_root is None, 'no display for Tk')
class Views(unittest.TestCase):
    def tearDown(self):
        settle()

    def _tags_at(self, txt, idx):
        return set(txt.tag_names(idx))

    def test_log_insert_tags(self):
        t = tk.Text(_root)
        R.log_insert(t, '[10:00:00]  Scan failed — x\n  detail\n'
                        '[10:00:01]  Saved 1 nodes', R.C)
        self.assertIn('log_ts', self._tags_at(t, '1.0'))
        self.assertIn('log_err', self._tags_at(t, '1.14'))
        self.assertIn('log_err', self._tags_at(t, '2.3'))       # inherits
        self.assertIn('log_ok', self._tags_at(t, '3.14'))
        self.assertEqual(str(t.tag_cget('log_err', 'foreground')), R.C['log_err'])
        t.destroy()

    def test_settings_logs_tab_is_coloured(self):
        frame = tk.Frame(_root)
        nb = ttk.Notebook(frame)
        ns = types.SimpleNamespace(
            get_log=lambda: '[10:00:00]  Proxy: proxy bind failed\n'
                            '[10:00:01]  MitMagick is ready.',
            clear_log=None, _clear_logs=lambda: None)
        # The Logs tab now has a Verbose toggle / Open-log-file button whose
        # commands are the dialog's own methods; bind them onto the stub.
        ns._refresh_logs = R.SettingsDialog._refresh_logs.__get__(ns)
        ns._open_log_file = R.SettingsDialog._open_log_file.__get__(ns)
        R.SettingsDialog._tab_logs(ns, nb)
        txt = ns._log_txt
        self.assertIn('log_ts', self._tags_at(txt, '1.2'))
        self.assertIn('log_err', self._tags_at(txt, '1.15'))
        self.assertIn('log_ok', self._tags_at(txt, '2.15'))
        frame.destroy()

    def test_status_line_colour_follows_kind(self):
        lbl = tk.Label(_root)
        fake = types.SimpleNamespace(status_lbl=lbl,
                                     status_var=tk.StringVar(master=_root))
        for line, key in (('[1]  Scan failed', 'log_err'),
                          ('[1]  Scan stopped — 2', 'log_warn'),
                          ('[1]  MitMagick is ready.', 'log_ok'),
                          ('[1]  Selected: x', 'black')):
            fake._status_full = line
            R.app._render_status(fake)
            self.assertEqual(str(lbl.cget('fg')), R.C[key], line)
        lbl.destroy()

    def test_status_line_stays_one_line(self):
        # A multi-line message (e.g. an AI error) is shown on ONE line in the
        # status bar, so the bar never grows; the full text is untouched.
        lbl = tk.Label(_root)
        fake = types.SimpleNamespace(status_lbl=lbl,
                                     status_var=tk.StringVar(master=_root))
        full = ('[08:30:57]  ✖ AI: 1 validation error for ChatRequest\nmodel\n'
                '  String should have at least 1 character\r\n  more')
        fake._status_full = full
        R.app._render_status(fake)
        shown = fake.status_var.get()
        self.assertNotIn('\n', shown)
        self.assertNotIn('\r', shown)
        self.assertTrue(shown.startswith(
            '[08:30:57] ✖ AI: 1 validation error for ChatRequest model String'))
        self.assertEqual(fake._status_full, full)
        lbl.destroy()


_SPLASH = textwrap.dedent('''
    import importlib.util, sys, time
    from pathlib import Path
    spec = importlib.util.spec_from_file_location('mitmagick_splash', 'mitmagick/splash.py')
    m = importlib.util.module_from_spec(spec); sys.modules['mitmagick_splash'] = m
    spec.loader.exec_module(m)
    m.LOG_FILE = Path(sys.argv[1]) / 'startup.log'
    s = m.Splash(expected_steps=4)
    m.boot('Loading module deps…'); time.sleep(0.7)      # a slow step
    m.boot('  optional libraries missing (features disabled): x', advance=0)
    s.success()
    t = s.text
    def kinds(line):
        return sorted(n for n in t.tag_names(f'{line}.14') if n.startswith('log_'))
    print('TS', sorted(n for n in t.tag_names('1.1') if n.startswith('log_')))
    print('L2', kinds(2)); print('L3', kinds(3)); print('L4', kinds(4))
    s.root.destroy()
''')


@unittest.skipUnless(os.environ.get('DISPLAY'), 'needs a display')
class Splash(unittest.TestCase):
    def test_coloured_and_no_took_lines(self):
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, '-c', _SPLASH, d],
                                 cwd=_REPO_ROOT, capture_output=True, text=True,
                                 timeout=60)
            self.assertEqual(out.returncode, 0, out.stderr)
            with open(os.path.join(d, 'startup.log'), encoding='utf-8') as f:
                log = f.read()
        self.assertNotIn('took', log)
        self.assertIn("TS ['log_ts']", out.stdout)
        self.assertIn("L2 ['log_info']", out.stdout)       # Loading module deps…
        self.assertIn("L3 ['log_warn']", out.stdout)       # libraries missing
        self.assertIn("L4 ['log_ok']", out.stdout)         # MitMagick is ready.


if __name__ == '__main__':
    unittest.main()
