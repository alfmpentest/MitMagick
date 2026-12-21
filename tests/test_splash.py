"""Startup splash (mitmagick/splash.py): standalone load, boot log, success
auto-close and fail-stays-open. Each case runs in a subprocess because the
splash owns its own Tk root (the shared test root must stay the only one here)."""
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

from _bootstrap import mitmagick, _REPO_ROOT

_SCRIPT = textwrap.dedent('''
    import importlib.util, sys
    from pathlib import Path
    spec = importlib.util.spec_from_file_location('mitmagick_splash', 'mitmagick/splash.py')
    m = importlib.util.module_from_spec(spec); sys.modules['mitmagick_splash'] = m
    spec.loader.exec_module(m)
    m.LOG_FILE = Path(sys.argv[2]) / 'startup.log'
    m.AUTO_CLOSE_MS = 200
    s = m.Splash(icon_path='mitmagick-icons/mitmagick-ico.png', expected_steps=4)
    assert 'mitmagick' not in sys.modules, 'splash must not import the package'
    m.boot('step one'); m.boot('step two')
    if sys.argv[1] == 'ok':
        done = []
        s.success(on_done=lambda: (done.append(1), s.root.quit()))
        s.root.after(3000, s.root.quit)
        s.root.mainloop()
        print('RESULT', s.state, s._closed, bool(done))
    else:
        try:
            raise RuntimeError('boom')
        except RuntimeError as e:
            s.fail(e)
        s.root.after(600, s.root.quit)
        s.root.mainloop()
        print('RESULT', s.state, s._closed)
    m.boot('after')   # no-op once finished
''')


@unittest.skipUnless(os.environ.get('DISPLAY'), 'needs a display')
class SplashTest(unittest.TestCase):
    def _run(self, mode):
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, '-c', _SCRIPT, mode, d],
                                 cwd=_REPO_ROOT, capture_output=True, text=True,
                                 timeout=60)
            self.assertEqual(out.returncode, 0, out.stderr)
            with open(os.path.join(d, 'startup.log'), encoding='utf-8') as f:
                log = f.read()
        return out.stdout, log

    def test_success_closes_and_hands_over(self):
        stdout, log = self._run('ok')
        self.assertIn('RESULT ok True True', stdout)
        self.assertIn('step two', log)
        self.assertIn('MitMagick is ready.', log)
        self.assertNotIn('after', log)

    def test_failure_stays_open_with_traceback(self):
        stdout, log = self._run('fail')
        self.assertIn('RESULT fail False', stdout)
        self.assertIn('RuntimeError: boom', log)


_BAR_SCRIPT = textwrap.dedent('''
    import importlib.util, sys
    from pathlib import Path
    spec = importlib.util.spec_from_file_location('mitmagick_splash', 'mitmagick/splash.py')
    m = importlib.util.module_from_spec(spec); sys.modules['mitmagick_splash'] = m
    spec.loader.exec_module(m)
    m.LOG_FILE = Path(sys.argv[1]) / 'startup.log'
    s = m.Splash(expected_steps=4)
    from PIL import ImageGrab
    ok = s.c['ok'].lstrip('#')
    okrgb = tuple(int(ok[i:i + 2], 16) for i in (0, 2, 4))
    for width in (500, 517, 523, 640, 701):
        s.win.geometry(f'{width}x360')
        for _ in range(5):
            s.root.update(); s.root.after(30); s.root.update()
        s._draw_bar(1.0); s.root.update()
        cv = s.bar; bd = s._BD
        x, y = cv.winfo_rootx() + bd, cv.winfo_rooty() + bd
        w, h = cv.winfo_width() - 2 * bd, cv.winfo_height() - 2 * bd
        im = ImageGrab.grab((x, y, x + w, y + h)).convert('RGB')
        cols = [i for i in range(w)
                if any(im.getpixel((i, j)) == okrgb for j in range(h))]
        rows = [j for j in range(h)
                if any(im.getpixel((i, j)) == okrgb for i in range(w))]
        print('MARGINS', width, cols[0], w - 1 - cols[-1], rows[0],
              h - 1 - rows[-1])
    s.root.destroy()
''')


@unittest.skipUnless(os.environ.get('DISPLAY'), 'needs a display')
class SplashBarFitTest(unittest.TestCase):
    """A full bar ends with the same gap to the right border as the first block
    has to the left one (and top/bottom), whatever the window width."""

    def test_equal_margins(self):
        try:
            from PIL import ImageGrab
            ImageGrab.grab((0, 0, 1, 1))
        except Exception as e:      # e.g. WSLg can't grab the screen
            self.skipTest(f'screen grab unavailable: {e}')
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, '-c', _BAR_SCRIPT, d],
                                 cwd=_REPO_ROOT, capture_output=True, text=True,
                                 timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        rows = [l.split()[1:] for l in out.stdout.splitlines()
                if l.startswith('MARGINS')]
        self.assertEqual(len(rows), 5, out.stdout)
        for width, left, right, top, bottom in rows:
            self.assertEqual(left, right, f'window {width}: {rows}')
            self.assertEqual(left, top, f'window {width}: {rows}')
            self.assertEqual(top, bottom, f'window {width}: {rows}')


class SplashStyleTest(unittest.TestCase):
    """The splash uses the in-app style from settings.json, with the palette
    parsed from style.py (no duplicate copy of the colours)."""

    def _style(self, saved):
        import importlib.util
        from pathlib import Path
        spec = importlib.util.spec_from_file_location(
            'splash_style_probe', os.path.join(_REPO_ROOT, 'mitmagick', 'splash.py'))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        with tempfile.TemporaryDirectory() as d:
            m.SETTINGS_FILE = Path(d) / 'settings.json'
            if saved is not None:
                m.SETTINGS_FILE.write_text(saved, encoding='utf-8')
            return m.load_style()

    def test_every_app_style_matches_style_py(self):
        import json
        for name, spec in mitmagick.STYLES.items():
            got, pal, size = self._style(json.dumps({'ui_style': name,
                                                     'font_size': 10}))
            self.assertEqual(got, name)
            self.assertEqual(size, 10)
            for key in ('bg', 'window', 'black', 'ok', 'err'):
                self.assertEqual(pal[key], spec[key], (name, key))

    def test_missing_or_bad_settings_fall_back_to_classic(self):
        for saved in (None, '{not json', '{"ui_style": "Nope"}'):
            got, pal, _size = self._style(saved)
            self.assertEqual(got, 'Classic')
            self.assertEqual(pal['bg'], mitmagick.STYLES['Classic']['bg'])


class BootHookTest(unittest.TestCase):
    def test_boot_is_noop_without_splash(self):
        self.assertNotIn('mitmagick_splash', sys.modules)
        mitmagick._boot('nothing listens')        # must not raise


if __name__ == '__main__':
    unittest.main()


_NOWRAP_SCRIPT = textwrap.dedent('''
    import importlib.util, sys
    from pathlib import Path
    spec = importlib.util.spec_from_file_location('mitmagick_splash', 'mitmagick/splash.py')
    m = importlib.util.module_from_spec(spec); sys.modules['mitmagick_splash'] = m
    spec.loader.exec_module(m)
    m.LOG_FILE = Path(sys.argv[1]) / 'startup.log'
    s = m.Splash(expected_steps=4)
    m.boot('  optional libraries missing (features disabled): ' + ', '.join(
        ['python-Wappalyzer', 'requests_ntlm', 'dnspython'] * 6), advance=0)
    s.root.update()
    t = s.text
    print('WRAP', t.cget('wrap'))
    print('HSCROLL', hasattr(t, '_stable_hscroll'))
    assert 'mitmagick' not in sys.modules, 'splash must not import the package'
    # display lines of the long entry == logical lines (1): no soft wrap
    print('DLINES', t.count('2.0', '3.0', 'displaylines')[0])
    s.root.destroy()
''')


@unittest.skipUnless(os.environ.get('DISPLAY'), 'needs a display')
class SplashNoWrapTest(unittest.TestCase):
    """A long log entry stays on one line (scrolls sideways), like Settings ▸ Logs."""

    def test_long_line_not_wrapped(self):
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, '-c', _NOWRAP_SCRIPT, d],
                                 cwd=_REPO_ROOT, capture_output=True, text=True,
                                 timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('WRAP none', out.stdout)
        self.assertIn('DLINES 1', out.stdout)
        self.assertIn('HSCROLL True', out.stdout)   # same sideways scroll as the app
