# ── mitmagick/hscroll.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order).
#
# PURE (stdlib + tkinter only, no names from other files): the startup splash
# (mitmagick/splash.py) also loads this file by path, before the package
# exists, so its log scrolls sideways exactly like every other text box.
"""Stable horizontal scrolling for text boxes (see _StableHScroll)."""
import heapq
import tkinter as tk


class _StableHScroll:
    """A text box's horizontal scrolling, sized to its LONGEST line and kept
    where the user put it.

    Tk's Text can only pan as far right as the longest line ON SCREEN, so with
    native panning, scrolling down into shorter lines yanked the view back to
    their ends. So the sideways pan is done here instead, with a negative left
    margin (`lmargin1/2` of the `_PAN` tag over the whole text): pure layout —
    the text, what is copied and what is sent are untouched (no padding
    characters) — and not limited by the lines on screen. Scrolled to column
    100, a 50-char line simply shows as blank, exactly like a spreadsheet.

    Tk's own xview stays at 0: anything that pans it natively (caret keys,
    Shift+wheel, selection drag, `see`) is folded into the margin at once. The
    thumb is drawn from the measured width of the whole text."""
    _MEASURE_DELAY = 40    # ms: coalesces bursts of edits (log streams, pastes)
    _CANDIDATES = 5        # lines measured exactly: the longest by character count
    _EXACT_MAX = 2000      # chars: longer lines are estimated, Tk lays them out slowly
    _PAN = 'mm_hpan'

    def __init__(self, txt, hsb):
        self.txt, self.hsb = txt, hsb
        self._doc = 0              # width of the longest line in the whole text
        self._left = 0             # the pan (pixels), applied as a negative margin
        self._margin = None        # the margin currently configured on _PAN
        self._pending = None
        hsb.config(command=self.scroll)
        txt.config(xscrollcommand=self.on_view)
        txt.bind('<<Modified>>', self._on_modified, add='+')
        txt.bind('<Configure>', lambda _e=None: self._refresh(), add='+')
        txt.bind('<Destroy>', self._on_destroy, add='+')
        # The caret moved left of the panned edge (Home, ←, a click near the
        # edge): Tk can't pan left of xview 0 itself, so bring it into view.
        for seq in ('<KeyRelease>', '<ButtonRelease-1>'):
            txt.bind(seq, lambda _e=None: self._caret_into_view(), add='+')
        # `see()` must also reveal sideways through the margin.
        native_see = txt.see

        def see(index):
            native_see(index)
            self.reveal(index)
        txt.see = see
        self._apply()
        self._schedule_measure()

    # ── geometry ──
    def _view_width(self):
        """Pixels of text area, the same figure Tk's xview fractions are based on."""
        t = self.txt
        inset = sum(int(t.cget(o)) for o in ('bd', 'highlightthickness', 'padx'))
        return max(1, t.winfo_width() - 2 * inset)

    def _char_width(self):
        t = self.txt
        return max(1, int(t.tk.call('font', 'measure', t.cget('font'), '0')))

    def _pannable(self):
        """Only unwrapped text scrolls sideways (wrapped text never needs to)."""
        try:
            return str(self.txt.cget('wrap')) == 'none'
        except tk.TclError:
            return False

    def _apply(self):
        """Put the pan into the `_PAN` margin and make sure all text carries it
        (newly inserted text may not)."""
        t = self.txt
        m = -int(round(self._left))
        try:
            if m != self._margin:
                t.tag_configure(self._PAN, lmargin1=m, lmargin2=m)
                self._margin = m
            t.tag_add(self._PAN, '1.0', 'end')
        except tk.TclError:
            pass

    def _line_x(self, linestart, index):
        """Unpanned x of `index` from `linestart` (pixels). Tk's count -xpixels
        measures the line AS PANNED: its start counts as 0 but every later
        position is shifted left by the `_PAN` margin, so it returns
        `true - pan` (negative / None when the line is shorter than the pan).
        Taken raw, a box panned to the end of a long line measured as one
        screen wide and every edit clamped the pan back to column 1."""
        t = self.txt
        if t.compare(index, '<=', linestart):
            return 0               # count of an empty span is 0, never `-pan`
        got = t.count(linestart, index, 'xpixels')
        return (got[0] if got else 0) - (self._margin or 0)

    # ── measuring the whole text ──
    def _on_modified(self, _ev=None):
        try:
            if not self.txt.edit_modified():
                return             # our own flag reset below fires this event too
            self.txt.edit_modified(False)
        except tk.TclError:
            return
        self._apply()              # new text joins the pan right away
        self._schedule_measure()

    def _schedule_measure(self):
        if self._pending is None:
            self._pending = self.txt.after(self._MEASURE_DELAY, self._measure)

    def _on_destroy(self, ev):
        if str(ev.widget) != str(self.txt):
            return
        if self._pending is not None:
            try:
                self.txt.after_cancel(self._pending)
            except tk.TclError:
                pass
            self._pending = None
        # Break the box <-> helper cycles (this helper, and the `see` wrapper
        # that closes over it), so nothing is left for a later GC pass to clean
        # up (a pass may run on a worker thread: see tests/_tk.py).
        self.txt.__dict__.pop('_stable_hscroll', None)
        self.txt.__dict__.pop('see', None)

    def _measure(self):
        self._pending = None
        t = self.txt
        try:
            self._apply()          # every line carries the margin _line_x undoes
            text = t.get('1.0', 'end-1c')
            lines = text.split('\n')
            if '\t' in text:
                cols = [len(l.expandtabs(8)) if '\t' in l else len(l) for l in lines]
            else:
                cols = [len(l) for l in lines]
            longest = heapq.nlargest(self._CANDIDATES, range(len(lines)),
                                     key=cols.__getitem__)
            cw = self._char_width()
            width = 0
            for i in longest:
                estimate = cols[i] * cw
                if cols[i] > self._EXACT_MAX:
                    w = estimate
                else:
                    w = self._line_x('%d.0' % (i + 1), '%d.end' % (i + 1))
                width = max(width, w)
            self._doc = width
            self._apply()
            self._refresh()
            # The pan was just recomputed; if this edit left the caret off the
            # panned edge, bring it back (the <KeyRelease> that fired before this
            # delayed measure couldn't — the snap happens here, after it).
            self._caret_into_view_if_editing()
        except tk.TclError:
            pass                   # the box went away mid-measure

    # ── Tk -> scrollbar ──
    def on_view(self, first, last):
        """xscrollcommand: Tk's own view changed. A native pan (caret, see,
        Shift+wheel, selection drag) is folded into the margin, so Tk's xview
        stays 0 and nothing depends on what lines are on screen."""
        try:
            view = self._view_width()
            first, last = float(first), float(last)
            if first > 0 and last > first:
                native = view / (last - first)          # Tk's laid-out width
                pos = first * native
                if native + self._left > self._doc + 2:
                    self._doc = native + self._left     # wider than estimated
                self._left += pos
                self.txt.xview_moveto(0)
                self._apply()
            self._paint(view)
        except tk.TclError:
            pass

    def _paint(self, view):
        if not self._pannable():
            self._left = 0
            self._apply()
            self.hsb.set(0.0, 1.0)
            return
        doc = max(self._doc, view)
        left = max(0, min(self._left, doc - view))
        if left != self._left:
            self._left = left
            self._apply()
        self.hsb.set(left / doc, (left + view) / doc)

    def _refresh(self):
        """Recompute everything from Tk's current view (after a measure/resize)."""
        try:
            self.on_view(*self.txt.xview())
        except tk.TclError:
            pass

    # ── programmatic ──
    def wheel(self, direction):
        """One mouse-wheel notch sideways — the horizontal analogue of a wheel
        step, a few columns at a time. `direction` is -1 (left) or +1 (right).
        Goes through the margin like the scrollbar, so Tk never pans natively."""
        self.scroll('scroll', 3 * direction, 'units')

    def home(self):
        """Back to the first column."""
        self._left = 0
        try:
            self.txt.xview_moveto(0)
        except tk.TclError:
            pass
        self._apply()
        self._refresh()

    def reveal(self, index):
        """Pan sideways (only if needed) so `index` is on screen."""
        if not self._pannable():
            return
        t = self.txt
        try:
            t.xview_moveto(0)                       # fold any native pan away
            self._apply()                           # all text carries the margin
            line = t.index('%s linestart' % index)
            x = self._line_x(line, index)
            cw = self._char_width()
            view = self._view_width()
            if x < self._left:
                self._left = max(0, x - 2 * cw)
            elif x + cw > self._left + view:
                self._left = x + cw - view + 2 * cw
            else:
                return self._paint(view)
            self._apply()
            self._paint(view)
        except tk.TclError:
            pass

    def _caret_into_view(self):
        t = self.txt
        try:
            if t.dlineinfo('insert') is not None and t.bbox('insert') is None:
                self.reveal('insert')
        except tk.TclError:
            pass

    def _caret_into_view_if_editing(self):
        """Keep the caret visible after a delayed measure, but ONLY when this box
        has keyboard focus — so a background box receiving a stream/paste isn't
        yanked to its insert mark."""
        t = self.txt
        try:
            if t.focus_get() is t:
                self._caret_into_view()
        except (tk.TclError, KeyError):
            pass

    # ── scrollbar -> Tk ──
    def scroll(self, *args):
        """Scrollbar command: moveto FRACTION | scroll N units|pages."""
        try:
            view = self._view_width()
            doc = max(self._doc, view)
            if args[0] == 'moveto':
                left = float(args[1]) * doc
            else:
                cw = self._char_width()
                step = cw if args[2].startswith('unit') else max(1, view - 2 * cw)
                left = self._left + int(args[1]) * step
            self._left = int(round(max(0, min(left, doc - view))))
            self.txt.xview_moveto(0)
            self._apply()
            self._paint(view)
        except tk.TclError:
            pass


def stable_hscroll(txt, hsb):
    """Connect horizontal scrollbar `hsb` to text box `txt`, with the thumb always
    sized to the longest line of the whole text. Every text box's horizontal
    scrollbar goes through this, never a bare xscrollcommand=hsb.set."""
    txt._stable_hscroll = _StableHScroll(txt, hsb)
    return hsb


def hscroll_link(widget, hsb):
    """Connect horizontal scrollbar `hsb` to a NON-text widget — a Canvas or a
    Listbox — that pans fine natively and so doesn't need _StableHScroll's
    caret/selection handling (those APIs don't even exist on a Listbox): `hsb`
    drives the widget's own xview, exactly as a Treeview's scrollbar does. All
    such wiring is funnelled through this one helper (the caller still sets
    `xscrollcommand=hsb.set` on the widget)."""
    hsb['command'] = widget.xview
    return hsb


# ── Unified mouse-wheel scrolling for every text box ─────────────────────────
# These are the ONE place a Text widget's wheel is handled, bound once as a
# 'Text' class binding (see apply_theme in helpers.py). Every text box — however
# its scrollbars are wired — therefore scrolls identically: wheel = vertical,
# Shift+wheel / a horizontal wheel = sideways. The handlers return 'break' so
# Tk's own class bindings never ALSO fire; Tk's default Shift+wheel pans the
# view natively (only the longest on-screen line moves, the rest stay put — the
# "some lines move, others don't" tearing), so routing sideways scrolling
# through the stable pan instead is what removes it.
def _wheel_dir(e):
    """-1 (up / left) or +1 (down / right) from any wheel event: X11 buttons
    4/5 (vertical) and 6/7 (horizontal), or a Windows/macOS MouseWheel delta."""
    num = getattr(e, 'num', 0)
    if num in (4, 6):
        return -1
    if num in (5, 7):
        return 1
    return -1 if getattr(e, 'delta', 0) > 0 else 1


def _wheel_pixels(e):
    """Vertical step in pixels, matching Tk's own feel: ±50 px per X11 notch,
    or delta/3 on Windows/macOS."""
    num = getattr(e, 'num', 0)
    if num in (4, 6):
        return -50
    if num in (5, 7):
        return 50
    d = getattr(e, 'delta', 0)
    return (-int(d / 3) or (-1 if d > 0 else 1)) if d else 0


def on_text_wheel_vertical(e=None):
    w = getattr(e, 'widget', None)
    if w is not None:
        try:
            w.yview_scroll(_wheel_pixels(e), 'pixels')
        except tk.TclError:
            pass
    return 'break'


def on_text_wheel_horizontal(e=None):
    w = getattr(e, 'widget', None)
    if w is not None:
        hs = getattr(w, '_stable_hscroll', None)
        try:
            if hs is not None:
                hs.wheel(_wheel_dir(e))          # through the margin — no native pan
            else:
                w.xview_scroll(_wheel_pixels(e), 'pixels')
        except tk.TclError:
            pass
    return 'break'
