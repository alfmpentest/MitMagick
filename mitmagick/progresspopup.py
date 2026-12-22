# ── mitmagick/progresspopup.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace). Names from earlier files (tk, C, Text95, Btn, dual_scrollbars,
# attach_tooltip, log_kind, log_tag_setup, …) are already defined when this runs;
# this file is NOT meant to import standalone.
#
# A reusable progress popup for long import/export operations, modelled on the
# startup splash (splash.py): a banner, a read-only per-kind-coloured log box, a
# block-style loading bar and an ok/fail indicator. It has NO buttons and NO
# checkbox — it is a pure progress indicator that AUTO-CLOSES itself when the
# operation finishes (both on success and on failure). The title-bar window close
# still works as a safety dismiss for a stuck popup. Failures are surfaced to the
# user by the calling operation (a separate warning popup), not shown here.
#
# It is deliberately GENERIC — the caller passes the title, the expected step
# count and the log lines; nothing here knows about HAR, the graph, or any
# particular operation. The popup is NON-BLOCKING: the operation runs on a
# background thread, which marshals every call below onto the Tk main thread via
# the app's ui_call. All ProgressPopup methods are therefore Tk-thread only.

import time
import os

# How long the full 100% bar + ok/fail indicator linger before the popup closes
# itself (a non-blocking after() delay, so the end state is briefly visible).
_CLOSE_DELAY_MS = 300


class ProgressPopup:
    """A non-blocking progress popup over the main window for a long operation.

    Usage (the operation runs on a worker thread; every call is marshalled back to
    the Tk thread by the caller):

        pp = ProgressPopup(root, title='Import HAR', expected_steps=120)
        # worker: ui_call(lambda: pp.log('Parsed 40/120 entries', advance=40))
        # worker, on success: ui_call(lambda: pp.finish(ok=True, msg='Done.'))
        # worker, on error:   ui_call(lambda: pp.fail(exc))

    There are no buttons or checkbox: finish() and fail() both close the popup
    themselves (after a brief moment showing the full bar + ok/fail indicator).
    The title-bar window close is a safety dismiss for a stuck popup."""

    # Loading-bar geometry — identical to splash.py so the two bars match: blocks
    # of _BLOCK px with _GAP px between them and _MARGIN px inside every border.
    _BLOCK, _GAP, _MARGIN, _BD = 8, 3, 2, 2

    def __init__(self, parent, title='Working…', icon_path=None,
                 expected_steps=50, auto_close_default=True, banner=True,
                 close_ms=_CLOSE_DELAY_MS, keep_on_fail=False, on_abort=None):
        """Build the popup over `parent`. `expected_steps` scales the loading bar
        (each log(advance=n) fills n/expected_steps of it); `auto_close_default`
        is the initial checkbox state. `banner=False` leaves out the banner line
        (the title then shows only in the window's title bar). `close_ms` is how
        long the finished popup lingers before closing; `keep_on_fail=True`
        keeps a failed one open (red X, the error in the log) until the user
        closes it — like the startup popup. `on_abort` adds an Abort button
        (and makes the window's close button abort too) while the operation
        runs: it is called once, then the button reads 'Aborting…' until the
        operation reports its end through finish()."""
        self.parent = parent
        self._title = title or 'Working…'
        self._steps = 0
        self._expected = max(1, int(expected_steps or 1))
        self._closed = False
        self._done = False
        self.state = 'working'           # 'working' / 'ok' / 'fail'
        self.lines = []                  # every log line (for copy / later reading)
        self._bar_pad = 0
        self._close_ms = close_ms
        self._aborting = False
        self._keep_on_fail = keep_on_fail
        self._on_abort = on_abort
        self.abort_btn = None

        w = self.win = tk.Toplevel(parent, bg=C['bg'])
        w.title(self._title)
        try:
            w.transient(parent)          # stack over the main window
        except tk.TclError:
            pass
        w.resizable(False, False)
        w.protocol('WM_DELETE_WINDOW', self._on_close)

        # ── banner: optional icon + the operation title ──
        self._icon = self._load_icon(icon_path, 32) if banner else None
        if banner:
            tk.Label(w, image=self._icon,
                     text=('  ' + self._title) if self._icon is not None
                     else self._title,
                     compound='left', bg=C['bg'], fg=C['black'], font=C['font_b'],
                     bd=0, highlightthickness=0).pack(padx=16, pady=(12, 6),
                                                      anchor='w')
        else:
            tk.Frame(w, bg=C['bg'], height=12).pack()   # top margin only

        # ── read-only, per-kind-coloured log box ──
        box = tk.Frame(w, bg=C['bg'])
        box.pack(fill='both', expand=True, padx=12)
        # Box size drives the popup size; kept at ~80% of the original 70×12 so
        # the popup is ~20% smaller (owner's ask).
        self.text = dual_scrollbars(
            Text95(box, width=56, height=10, wrap='none'))
        log_tag_setup(self.text, C)      # same per-kind colours as Settings ▸ Logs

        # ── short status line (set_status) ──
        self.status_lbl = tk.Label(w, text='', bg=C['bg'], fg=C['black'],
                                   font=C['font'], anchor='w')
        self.status_lbl.pack(fill='x', padx=12, pady=(6, 0))

        # ── loading bar + ok/fail indicator ──
        row = tk.Frame(w, bg=C['bg'])
        row.pack(fill='x', padx=12, pady=(4, 6))
        self.bar = tk.Canvas(row, height=16, bg=C['window'], relief='sunken',
                             bd=2, highlightthickness=0)
        self.bar.pack(side='left', fill='x', expand=True)
        self.status = tk.Canvas(row, width=18, height=18, bg=C['window'],
                                relief='sunken', bd=2, highlightthickness=0)
        self.status.pack(side='left', padx=(8, 0))
        self.bar.bind('<Configure>', lambda _e: self._fit_bar())
        if on_abort is not None:
            brow = tk.Frame(w, bg=C['bg'])
            brow.pack(fill='x', padx=12, pady=(2, 0))
            self.abort_btn = Btn(brow, text='Abort', width=8, command=self.abort)
            self.abort_btn.pack(side='right')
        # A little breathing room at the bottom (no buttons — the popup closes
        # itself when the operation finishes). `auto_close_default` is accepted for
        # API compatibility but no longer has any effect (there is no checkbox).
        tk.Frame(w, bg=C['bg'], height=8).pack()

        self._center()

    # ── public API (Tk-thread only) ──────────────────────────────────────
    def log(self, msg, advance=1, tag=None):
        """Append a timestamped line and advance the bar by `advance`/expected.
        `tag` ('err'/'warn'/'ok'/'info') forces the colour; otherwise the line is
        classified like every other app log line."""
        if self._closed:
            self.lines.append(str(msg))
            return
        ts = time.strftime('%H:%M:%S')
        kind = tag or log_kind(str(msg))
        parts = str(msg).splitlines() or ['']
        for i, part in enumerate(parts):
            prefix = f'[{ts}]  ' if i == 0 else '           '
            self._append(prefix, kind, part)
        self._steps += advance
        self._draw_bar()

    def abort(self):
        """The Abort button (or the close button while running): ask the
        operation to stop, once. The popup stays until finish() reports it."""
        if self._done or self._on_abort is None or self._aborting:
            if self._done:
                self.close()
            return
        self._aborting = True
        self.log('Aborting…', advance=0, tag='warn')
        try:
            self.abort_btn.config(text='Aborting…', state='disabled')
        except (tk.TclError, AttributeError):
            pass
        self._on_abort()

    def set_progress(self, frac):
        """Set the bar to `frac` (0..1) of the way — for byte-based progress,
        instead of counting log steps. Never shows a full bar before finish()."""
        if self._closed or frac is None:
            return
        self._steps = max(0.0, min(1.0, float(frac))) * self._expected
        self._draw_bar()

    def set_status(self, text):
        """Set the short one-line status under the log (blank to clear)."""
        if self._closed:
            return
        try:
            self.status_lbl.config(text=str(text or ''))
        except tk.TclError:
            pass

    def finish(self, ok=True, msg=None):
        """Mark the operation done and auto-close: log `msg` (ok/err tag), fill the
        bar to 100%, draw the ok/fail indicator, then close itself. BOTH success
        and failure close now — there is no stay-open state. Failures are surfaced
        to the user by the calling operation, not by this popup."""
        if self._closed or self._done:
            return
        self._done = True
        self.state = 'ok' if ok else 'fail'
        if self.abort_btn is not None:       # nothing left to abort: it closes
            try:
                self.abort_btn.config(text='Close', state='normal')
            except tk.TclError:
                pass
        if msg is not None:
            self.log(msg, advance=0, tag=('ok' if ok else 'err'))
        self._draw_bar(1.0)
        self._draw_indicator(ok)
        if not ok and self._keep_on_fail:
            return                       # stays open: the user reads the error
        # Briefly leave the full bar + indicator on screen, then close. A short
        # after() delay (not a blocking wait); if it can't be scheduled, close now.
        try:
            self.win.after(self._close_ms, self.close)
        except tk.TclError:
            self.close()

    def fail(self, exc=None, msg=None):
        """Mark the operation failed — log the error (err tag) then close, exactly
        like finish(ok=False). It does NOT stay open; the calling operation shows
        the failure in its own warning popup."""
        if self._closed:
            return
        if exc is not None:
            import traceback
            self.log(f'ERROR: {exc}', advance=0, tag='err')
            tb = ''.join(traceback.format_exception(
                type(exc), exc, exc.__traceback__)).rstrip()
            if tb:
                self.log(tb, advance=0, tag='err')
        self.finish(ok=False, msg=msg)   # closes like any finish

    def close(self):
        """Destroy the popup (idempotent)."""
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except tk.TclError:
            pass

    @property
    def auto_close(self):
        """Deprecated: the popup always auto-closes on finish now (there is no
        checkbox). Kept returning True so any legacy caller still works."""
        return True

    # ── internals ────────────────────────────────────────────────────────
    def _append(self, prefix, kind, message):
        self.lines.append(prefix + message)
        if self._closed:
            return
        try:
            if not self.text.winfo_exists():
                return
            ts_tag = ('log_ts',) if prefix.strip() else ()
            self.text.insert('end', prefix, ts_tag)
            self.text.insert('end', message + '\n', ('log_' + kind,))
            self.text.see('end')
        except tk.TclError:
            pass

    def _on_close(self):
        """Window-manager close: with an Abort option and the operation still
        running, abort it; otherwise just dismiss the popup (the worker keeps
        running; its later marshalled calls become no-ops once closed)."""
        if self._on_abort is not None and not self._done:
            self.abort()
            return
        self.close()

    def _center(self):
        """Centre over the parent window."""
        w = self.win
        try:
            w.update_idletasks()
            ww, wh = w.winfo_reqwidth(), w.winfo_reqheight()
            px = self.parent.winfo_rootx() + max(0, (self.parent.winfo_width() - ww) // 2)
            py = self.parent.winfo_rooty() + max(0, (self.parent.winfo_height() - wh) // 3)
            w.geometry(f'+{max(0, px)}+{max(0, py)}')
        except tk.TclError:
            pass

    def _load_icon(self, path, px):
        """A `px`-square PhotoImage for the banner, or None (PIL preferred for a
        clean resize, else a tk.PhotoImage subsample)."""
        if not path or not os.path.isfile(path):
            return None
        try:
            from PIL import Image, ImageTk
            im = Image.open(path).convert('RGBA').resize((px, px), Image.LANCZOS)
            return ImageTk.PhotoImage(im, master=self.win)
        except Exception:
            pass
        try:
            img = tk.PhotoImage(file=path, master=self.win)
            f = max(1, round(img.width() / px))
            return img.subsample(f, f)
        except Exception:
            return None

    # ── loading bar (block style, same as splash.py) ──
    def _bar_blocks(self, inner):
        """Blocks that fit in `inner` px, and the px left over after them."""
        room = inner - 2 * self._MARGIN
        n = max(0, (room + self._GAP) // (self._BLOCK + self._GAP))
        used = n * (self._BLOCK + self._GAP) - self._GAP if n else 0
        return n, room - used

    def _fit_bar(self):
        """Trim the bar's width (right padding, so the indicator stays put) so the
        blocks fit exactly, then redraw."""
        cv = self.bar
        total = cv.winfo_width() + self._bar_pad
        _n, extra = self._bar_blocks(total - 2 * self._BD)
        if extra != self._bar_pad and total > 2 * self._BD:
            self._bar_pad = extra
            cv.pack_configure(padx=(0, extra))
        self._draw_bar()

    def _draw_bar(self, frac=None):
        if self._closed:
            return
        cv = self.bar
        if not cv.winfo_exists():
            return
        if frac is None:
            frac = min(self._steps / self._expected, 0.97)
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
                                fill=C['ok'], outline=C['ok'])

    def _draw_indicator(self, ok):
        """Draw the ok (green check) / fail (red X) indicator — same glyphs as the
        splash status box."""
        if self._closed or not self.status.winfo_exists():
            return
        s = 18
        self.status.delete('all')
        if ok:
            self.status.create_line(
                s * .22, s * .52, s * .42, s * .74, s * .80, s * .24,
                fill=C['ok'], width=3, capstyle='round', joinstyle='round')
        else:
            for a, b, c2, d in ((.26, .26, .74, .74), (.74, .26, .26, .74)):
                self.status.create_line(s * a, s * b, s * c2, s * d,
                                        fill=C['err'], width=3, capstyle='round')
