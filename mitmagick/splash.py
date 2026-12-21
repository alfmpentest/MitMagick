"""MitMagick — startup splash (boot log + progress + status).

STANDALONE on purpose: this file is NOT one of the modules ``mitmagick/__init__.py``
execs into the shared namespace, and it imports only tkinter + the stdlib (Pillow
optionally, for a smooth banner icon). The launcher (``mitmagick.py``) loads it by
file path BEFORE ``import mitmagick`` — that import pulls in matplotlib, selenium,
cryptography, … and takes seconds, so the splash has to be on screen first.

Flow (driven by the launcher):
  * ``Splash()`` creates the ONE Tk root (withdrawn — it becomes the main window
    later; a second ``tk.Tk()`` would break images/variables) and shows the splash
    as a Toplevel: banner, read-only log box, loading bar and a status box.
  * Loading code reports progress with the module-level ``boot(msg)`` — a no-op
    when no splash is active (tests, ``--gen-icons``). Each call logs a
    timestamped line, advances the bar and repaints.
  * ``success(on_done)`` draws a green check and, 1.5 s later, closes the splash
    and calls ``on_done`` (which shows the main window).
  * ``fail(exc)`` logs the traceback, draws a red X and stays open; closing it
    exits the program.
The lines are kept in ``lines`` (handed to the app's Settings ▸ Logs) and written
to ``~/.mitmagick/startup.log`` so a failed start can still be read afterwards.
"""
import os
import sys
import traceback
import tkinter as tk
from datetime import datetime
from pathlib import Path

import ast
import json

# Fallback when the palette can't be read: Classic (Chicago 95).
_CLASSIC = {'bg': '#c0c0c0', 'window': '#ffffff', 'black': '#000000',
            'ok': '#2e7d32', 'err': '#b71c1c', 'font_stack': ('MS Sans Serif',),
            'mono_stack': ('Courier',)}
_HERE = Path(__file__).resolve().parent
SETTINGS_FILE = Path.home() / '.mitmagick' / 'settings.json'

AUTO_CLOSE_MS = 1500                 # success → main window after 1.5 s
LOG_FILE = Path.home() / '.mitmagick' / 'startup.log'

_active = None                       # the live Splash, if any


def boot(msg, advance=1):
    """Report a startup step to the active splash (no-op without one)."""
    if _active is not None:
        _active.log(msg, advance)


def load_style():
    """(name, palette, font_size) of the style chosen in Settings ▸ Interface.

    The package isn't loaded yet (that's what the splash covers), so this reads
    settings.json directly and takes the palettes from style.py's STYLES literal
    by parsing — not executing — the file: one source of truth for the colours,
    at a cost of milliseconds. Anything unreadable falls back to Classic."""
    name, size = 'Classic', 8
    try:
        saved = json.loads(SETTINGS_FILE.read_text(encoding='utf-8'))
        name = saved.get('ui_style') or name
        size = max(7, min(14, int(saved.get('font_size', size))))
    except Exception:
        pass
    try:
        tree = ast.parse((_HERE / 'style.py').read_text(encoding='utf-8'))
        for node in tree.body:
            if (isinstance(node, ast.Assign)
                    and getattr(node.targets[0], 'id', '') == 'STYLES'):
                styles = ast.literal_eval(node.value)
                if name not in styles:
                    name = 'Classic'
                return name, dict(styles[name]), size
    except Exception:
        pass
    return 'Classic', dict(_CLASSIC), size


def _first_family(root, stack):
    """First installed family of `stack` (same rule as style.py)."""
    try:
        from tkinter import font as _tkfont
        have = {f.lower() for f in _tkfont.families(root)}
    except Exception:
        return stack[0]
    for fam in stack:
        if fam.lower() in have:
            return fam
    return stack[-1]


# Option-database roles, as style.apply_option_db seeds them for non-Classic
# styles (Classic keeps Tk's own defaults, exactly like the app).
_OPTION_ROLES = (
    ('*background', 'tk_bg'), ('*foreground', 'black'),
    ('*activeBackground', 'active_bg'), ('*activeForeground', 'black'),
    ('*highlightBackground', 'tk_bg'), ('*highlightColor', 'black'),
    ('*selectBackground', 'select_bg'), ('*selectForeground', 'black'),
    ('*inactiveSelectBackground', 'select_bg'),
    ('*insertBackground', 'black'), ('*troughColor', 'trough'),
    ('*Text.background', 'window'))


def _load_pure(name):
    """A pure package file (mitmagick/<name>.py) loaded by path — the package
    isn't imported yet."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'mitmagick_' + name, str(_HERE / (name + '.py')))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_logstyle():
    """logstyle.py: same colouring rules as Settings ▸ Logs and the status line."""
    return _load_pure('logstyle')


def _pointer_monitor(win):
    """(x, y, w, h) of the monitor under the pointer, from `xrandr
    --listmonitors` (the package's monitor helpers aren't loaded yet); the whole
    screen when that can't be read."""
    import re
    import subprocess
    full = (0, 0, win.winfo_screenwidth(), win.winfo_screenheight())
    try:
        px, py = win.winfo_pointerxy()
        out = subprocess.run(['xrandr', '--display', win.winfo_screen(),
                              '--listmonitors'], capture_output=True, text=True,
                             timeout=2).stdout
    except Exception:
        return full
    rects = [tuple(int(g) for g in (m.group(3), m.group(4), m.group(1), m.group(2)))
             for m in re.finditer(r'^\s*\d+:\s+\S+\s+(\d+)(?:/\d+)?x(\d+)(?:/\d+)?'
                                  r'\+(-?\d+)\+(-?\d+)', out, re.M)]
    for x, y, w, h in sorted(rects, key=lambda r: r[2] * r[3]):
        if x <= px < x + w and y <= py < y + h:
            return x, y, w, h
    return full


class Splash:
    """The startup popup. Owns the (withdrawn) Tk root the app will reuse."""

    def __init__(self, icon_path=None, expected_steps=50):
        global _active
        self.root = tk.Tk()
        self.root.withdraw()             # the main window, shown once built
        self.lines = []
        self._steps = 0
        self._expected = max(1, expected_steps)
        self._closed = False
        self.state = 'loading'           # 'loading' / 'ok' / 'fail'
        self._logstyle = _load_logstyle()

        # The in-app style (colours + fonts) from Settings ▸ Interface.
        style, pal, size = load_style()
        self.c = c = dict(_CLASSIC, **pal)
        if style != 'Classic':
            for pattern, key in _OPTION_ROLES:
                if key in c:
                    self.root.option_add(pattern, c[key])
        mono = _first_family(self.root, c['mono_stack'])
        self._font_log = (mono, size + 1)
        self._font_banner = (mono, 22, 'bold')
        _BG, _WIN, _FG, _OK, _ERR = (c['bg'], c['window'], c['black'],
                                     c['ok'], c['err'])

        w = self.win = tk.Toplevel(self.root, bg=_BG)
        w.title('MitMagick')
        w.resizable(False, False)
        w.protocol('WM_DELETE_WINDOW', self._on_close)

        # ── banner: hat + MITMAGICK (the toolbar logo, larger) ──
        self._icon = self._load_icon(icon_path, 48)
        if self._icon is not None:
            try:
                self.root.iconphoto(True, self._icon)
            except Exception:
                pass
        tk.Label(w, image=self._icon, text='  MITMAGICK', compound='left',
                 bg=_BG, fg=_FG, font=self._font_banner,
                 bd=0, highlightthickness=0).pack(padx=16, pady=(14, 8))

        # ── log box (read-only) ──
        box = tk.Frame(w, bg=_BG, relief='sunken', bd=2)
        box.pack(fill='both', expand=True, padx=12)
        self.text = tk.Text(box, width=72, height=14, bg=_WIN, fg=_FG,
                            font=self._font_log, relief='flat', bd=0,
                            highlightthickness=0, wrap='none', state='disabled')
        # No wrapping (one log entry = one line, like Settings ▸ Logs): long
        # lines scroll sideways instead.
        sb = tk.Scrollbar(box, command=self.text.yview)
        hsb = tk.Scrollbar(box, orient='horizontal')
        self.text.config(yscrollcommand=sb.set)
        # Same sideways scrolling as every app text box (hscroll.py).
        try:
            _load_pure('hscroll').stable_hscroll(self.text, hsb)
        except Exception:
            pass                         # vertical scrolling still works
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        self.text.grid(row=0, column=0, sticky='nsew')
        sb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        # Same per-kind log colours as Settings ▸ Logs / the status line.
        self._logstyle.log_tag_setup(self.text, c)

        # ── loading bar + status box ──
        row = tk.Frame(w, bg=_BG)
        row.pack(fill='x', padx=12, pady=(8, 12))
        self.bar = tk.Canvas(row, height=16, bg=_WIN, relief='sunken', bd=2,
                             highlightthickness=0)
        self.bar.pack(side='left', fill='x', expand=True)
        self.status = tk.Canvas(row, width=18, height=18, bg=_WIN,
                                relief='sunken', bd=2, highlightthickness=0)
        self.status.pack(side='left', padx=(8, 0))
        self._bar_pad = 0                # right padding trimmed off the bar
        self.bar.bind('<Configure>', lambda _e: self._fit_bar())

        self._center()
        _active = self
        self.log('Starting MitMagick…', advance=0)

    # ── helpers ─────────────────────────────────────────────────────────
    def _load_icon(self, path, px):
        if not path or not os.path.isfile(path):
            return None
        try:
            from PIL import Image, ImageTk
            im = Image.open(path).convert('RGBA').resize((px, px), Image.LANCZOS)
            return ImageTk.PhotoImage(im, master=self.root)
        except Exception:
            pass
        try:
            img = tk.PhotoImage(file=path, master=self.root)
            f = max(1, round(img.width() / px))
            return img.subsample(f, f)
        except Exception:
            return None

    def _center(self):
        """Centre on the monitor under the pointer — where the user just clicked
        the launcher — not across the whole multi-monitor desktop."""
        w = self.win
        w.update_idletasks()
        ww, wh = w.winfo_reqwidth(), w.winfo_reqheight()
        mx, my, mw, mh = _pointer_monitor(w)
        w.geometry(f'+{mx + max(0, (mw - ww) // 2)}+{my + max(0, (mh - wh) // 3)}')

    def _pump(self):
        """Repaint now — the loader runs on the main thread between steps."""
        if self._closed:
            return
        try:
            self.root.update()
        except tk.TclError:
            pass

    # Bar geometry: blocks of _BLOCK px with _GAP px between them, and the SAME
    # _MARGIN between the blocks and every inner border (left, right, top,
    # bottom). The bar is trimmed to a whole number of blocks so a full bar ends
    # exactly _MARGIN before the right border.
    _BLOCK, _GAP, _MARGIN, _BD = 8, 3, 2, 2

    def _bar_blocks(self, inner):
        """Blocks that fit in `inner` px, and the px left over after them."""
        room = inner - 2 * self._MARGIN
        n = max(0, (room + self._GAP) // (self._BLOCK + self._GAP))
        used = n * (self._BLOCK + self._GAP) - self._GAP if n else 0
        return n, room - used

    def _fit_bar(self):
        """Trim the bar's width (via right padding, so the status box stays
        put) so the blocks fit exactly, then redraw. Computed from the width
        the bar WOULD have without the trim, so it settles in one pass."""
        cv = self.bar
        total = cv.winfo_width() + self._bar_pad
        _n, extra = self._bar_blocks(total - 2 * self._BD)
        if extra != self._bar_pad and total > 2 * self._BD:
            self._bar_pad = extra
            cv.pack_configure(padx=(0, extra))
        self._draw_bar()

    def _draw_bar(self, frac=None):
        if frac is None:
            frac = min(self._steps / self._expected, 0.97)
        cv = self.bar
        cv.delete('all')
        inner_w = cv.winfo_width() - 2 * self._BD
        inner_h = cv.winfo_height() - 2 * self._BD
        if inner_w <= 2 * self._MARGIN + self._BLOCK:
            return
        n_full, _extra = self._bar_blocks(inner_w)
        n = n_full if frac >= 1 else min(n_full, int(n_full * frac))
        m, bd = self._MARGIN, self._BD
        y0, y1 = bd + m, bd + inner_h - m - 1
        for i in range(n):
            x0 = bd + m + i * (self._BLOCK + self._GAP)
            cv.create_rectangle(x0, y0, x0 + self._BLOCK - 1, y1,
                                fill=self.c['ok'], outline=self.c['ok'])

    # ── public API ──────────────────────────────────────────────────────
    def log(self, msg, advance=1, tag=None):
        """Append a timestamped line (same format as the status-bar log)."""
        ts = datetime.now().strftime('%H:%M:%S')
        # `tag` ('err' / 'ok') forces the kind; otherwise it's classified like
        # every other log line (continuation lines inherit it).
        kind = tag or self._logstyle.log_kind(str(msg))
        for i, part in enumerate(str(msg).splitlines() or ['']):
            if i == 0:
                self._append(f'[{ts}]  ', kind, part)
            else:
                self._append('            ', kind, part)
        self._steps += advance
        if not self._closed:
            self._draw_bar()
        self._save()
        self._pump()

    def _append(self, prefix, kind, message):
        self.lines.append(prefix + message)
        if not self._closed:
            self.text.config(state='normal')
            ts_tag = ('log_ts',) if prefix.strip() else ()
            self.text.insert('end', prefix, ts_tag)
            self.text.insert('end', message + '\n', ('log_' + kind,))
            self.text.see('end')
            self.text.config(state='disabled')

    def success(self, on_done=None):
        """Green check; close after AUTO_CLOSE_MS and call `on_done`."""
        global _active
        self.log('MitMagick is ready.', advance=0, tag='ok')
        self.state = 'ok'
        _active = None
        self._draw_bar(1.0)
        s = 18
        self.status.delete('all')
        self.status.create_line(s * .22, s * .52, s * .42, s * .74, s * .80, s * .24,
                                fill=self.c['ok'], width=3, capstyle='round',
                                joinstyle='round')

        def _finish():
            self.close()
            if on_done is not None:
                on_done()
        self.root.after(AUTO_CLOSE_MS, _finish)

    def fail(self, exc=None):
        """Log the error, draw a red X and stay open until the user closes it."""
        global _active
        if exc is not None:
            tb = ''.join(traceback.format_exception(type(exc), exc,
                                                    exc.__traceback__))
            self.log(f'ERROR: {exc}', advance=0, tag='err')
            self.log(tb.rstrip(), advance=0, tag='err')
        self.log(f'Startup failed — log saved to {LOG_FILE}. '
                 'Close this window to exit.', advance=0, tag='err')
        self.state = 'fail'
        _active = None
        s = 18
        self.status.delete('all')
        for a, b, c, d in ((.26, .26, .74, .74), (.74, .26, .26, .74)):
            self.status.create_line(s * a, s * b, s * c, s * d, fill=self.c['err'],
                                    width=3, capstyle='round')

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except tk.TclError:
            pass

    def _on_close(self):
        """Window-manager close. While loading or after a failure this exits the
        program; after success it just skips the rest of the 1.5 s wait."""
        if self.state != 'ok':
            self._save()
            os._exit(1)
        self.close()

    def _save(self):
        try:
            LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
            LOG_FILE.write_text('\n'.join(self.lines) + '\n', encoding='utf-8')
        except Exception:
            pass
