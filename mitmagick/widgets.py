# ── mitmagick/widgets.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Chicago 95 widgets
# ─────────────────────────────────────────────
def _titlebar(parent, text):
    """Build a Windows-9x blue title bar holding `text` and return the frame."""
    f = tk.Frame(parent, bg=C['title_bg'])
    tk.Label(f, text=' ' + text, bg=C['title_bg'], fg=C['title_fg'],
             font=C['font_b'], pady=3, padx=2).pack(side='left')
    return f


def _panel(parent, title='', **kw):
    """Build a ridged panel frame, optionally topped with a `title` title bar."""
    f = tk.Frame(parent, bg=C['bg'], relief='ridge', bd=2, **kw)
    if title:
        _titlebar(f, title).pack(fill='x')
    return f


# Fixed character width of the Tech Scan 'Subdomain' dropdown, which shows the
# selected subdomain as its label (truncated). 33% wider than the old 30.
SUBDOMAIN_BTN_W = 40


class Btn(tk.Button):
    """A push button styled like a Windows-9x raised button, sinking on press."""
    def __init__(self, parent, **kw):
        """Apply the Chicago-95 button defaults (overridable via **kw) and bind
        the press/release relief change."""
        kw.setdefault('bg', C['btn'])
        kw.setdefault('fg', C['black'])
        kw.setdefault('relief', 'raised')
        kw.setdefault('bd', 2)
        kw.setdefault('font', C['font'])
        kw.setdefault('cursor', 'hand2')
        kw.setdefault('padx', 6)
        kw.setdefault('pady', 2)
        kw.setdefault('highlightthickness', 0)
        # No keyboard-focus dotted ring (the app is mouse-driven Chicago-95).
        kw.setdefault('takefocus', 0)
        super().__init__(parent, **kw)
        # Sink on press / rise on release — but never animate while disabled (a
        # blocked button shouldn't react to clicks at all).
        self.bind('<ButtonPress-1>',
                  lambda e=None: None if str(self['state']) == 'disabled'
                  else self.config(relief='sunken'))
        self.bind('<ButtonRelease-1>',
                  lambda e=None: None if str(self['state']) == 'disabled'
                  else self.config(relief='raised'))


class ToggleSwitch(tk.Canvas):
    """A horizontal slide switch: a gray-framed track that reads RED when OFF
    and GREEN when ON, with a raised knob that slides left↔right as it toggles.
    Backed by a BooleanVar and an optional `command` fired on each toggle."""
    def __init__(self, parent, variable=None, command=None,
                 width=46, height=22, **kw):
        """Build the switch sized `width`×`height`, reflecting `variable`."""
        super().__init__(parent, width=width, height=height, bg=C['bg'],
                         highlightthickness=0, bd=0, cursor='hand2', **kw)
        self.var = variable if variable is not None else tk.BooleanVar(value=False)
        self.command = command
        # NB: not self._w / self._h — tkinter uses self._w for the widget path.
        self._sw, self._sh = width, height
        self._pos = 1.0 if self.var.get() else 0.0   # knob position 0..1
        self._anim = None
        self.bind('<Button-1>', self._toggle)
        self.var.trace_add('write', lambda *_: self._animate_to(
            1.0 if self.var.get() else 0.0))
        self._draw()

    def _on_style(self):
        """Style changed (see restyle_app): repaint the knob and track."""
        self._draw()

    def _toggle(self, _e=None):
        """Flip the bound variable (the trace drives the slide) and notify."""
        self.var.set(not self.var.get())
        if self.command:
            self.command()

    def _animate_to(self, target):
        """Slide the knob toward `target` (0=off, 1=on) over a few frames."""
        if self._anim is not None:
            try:
                self.after_cancel(self._anim)
            except Exception:
                pass
            self._anim = None

        def step():
            """One animation frame: ease the knob toward the target position."""
            if not self.winfo_exists():
                return
            self._pos += (target - self._pos) * 0.4
            if abs(target - self._pos) < 0.02:
                self._pos = target
                self._draw()
                self._anim = None
                return
            self._draw()
            self._anim = self.after(15, step)

        step()

    def _draw(self):
        """Redraw the track (red/green by state) and the knob at its position."""
        self.delete('all')
        on = self.var.get()
        pad, w, h = 2, self._sw, self._sh
        # Track: a sunken gray frame filled red (off) / green (on).
        self.create_rectangle(pad, pad, w - pad, h - pad,
                              fill=(C['go_bg'] if on else C['stop_bg']),
                              outline=C['dark_shadow'], width=1)
        self.create_line(pad, pad, w - pad, pad, fill=C['toggle_edge'])
        self.create_line(pad, pad, pad, h - pad, fill=C['toggle_edge'])
        # Knob: a raised silver handle sliding between the two ends.
        kw = h - 2 * pad - 2
        lo, hi = pad + 1, w - pad - 1 - kw
        kx = lo + (hi - lo) * self._pos
        self.create_rectangle(kx, pad + 1, kx + kw, h - pad - 1,
                              fill=C['btn'], outline=C['toggle_edge'], width=1)
        self.create_line(kx, pad + 1, kx + kw, pad + 1, fill=C['highlight'])
        self.create_line(kx, pad + 1, kx, h - pad - 1, fill=C['highlight'])


class Entry95(tk.Entry):
    """A single-line text entry styled with the sunken Chicago-95 look. While
    'readonly' it behaves like every other uneditable text in the app: the text
    can be highlighted and copied, there is no caret (Tk draws none outside
    'normal') and the pointer is a plain arrow instead of the text I-beam."""
    def __init__(self, parent, **kw):
        """Apply the Chicago-95 entry defaults, overridable via **kw."""
        kw.setdefault('bg', C['window'])
        kw.setdefault('fg', C['black'])
        kw.setdefault('insertbackground', C['black'])
        kw.setdefault('relief', 'sunken')
        kw.setdefault('bd', 2)
        kw.setdefault('font', C['font'])
        kw.setdefault('highlightthickness', 0)
        if kw.get('state') == 'readonly':
            kw.setdefault('cursor', 'arrow')
        super().__init__(parent, **kw)

    def configure(self, cnf=None, **kw):
        """Follow a state change with the matching pointer: an arrow while
        'readonly', the text I-beam otherwise (unless a cursor is given)."""
        st = kw.get('state', (cnf or {}).get('state') if isinstance(cnf, dict)
                    else None)
        if st is not None and 'cursor' not in kw:
            kw['cursor'] = 'arrow' if str(st) == 'readonly' else 'xterm'
        return super().configure(cnf, **kw)

    config = configure


class Text95(tk.Text):
    """A read-only-but-selectable multi-line text box in the Chicago-95 style;
    edits, paste and cut are blocked while copy/select/navigation are allowed."""
    def __init__(self, parent, **kw):
        """Apply the styling defaults and install the read-only key/paste/cut
        bindings."""
        kw.setdefault('bg', C['window'])
        kw.setdefault('fg', C['black'])
        kw.setdefault('insertbackground', C['black'])
        kw.setdefault('relief', 'sunken')
        kw.setdefault('bd', 2)
        kw.setdefault('font', C['mono'])
        kw.setdefault('wrap', 'none')
        kw.setdefault('highlightthickness', 0)
        # Uneditable: the text can be highlighted and copied, but there is no
        # caret (zero width, never blinks on) and the pointer is a plain arrow.
        kw.setdefault('insertwidth', 0)
        kw.setdefault('insertontime', 0)
        kw.setdefault('cursor', 'arrow')
        super().__init__(parent, **kw)
        self._readonly = True          # Paste stays blocked / greyed out
        self.bind('<Key>', self._block_edit)
        self.bind('<<Paste>>', lambda e=None: 'break')
        self.bind('<<Cut>>',   lambda e=None: 'break')
        self.bind('<Button-2>', lambda e=None: 'break')

    @staticmethod
    def _block_edit(ev):
        """Swallow editing keystrokes while letting copy (Ctrl-C/A/Insert) and
        cursor-navigation keys through, keeping the widget read-only."""
        ctrl = (ev.state & 0x4) != 0
        if ctrl and ev.keysym.lower() in ('c', 'a', 'insert'):
            return
        if ev.keysym in (
            'Left', 'Right', 'Up', 'Down', 'Home', 'End', 'Prior', 'Next',
            'Shift_L', 'Shift_R', 'Control_L', 'Control_R', 'Alt_L', 'Alt_R',
            'Escape'):              # Esc deselects the box
            return
        return 'break'

    def set_content(self, text, *_):
        """Replace the entire contents with `text`, shown from the first line
        and first column."""
        self.delete('1.0', 'end')
        self.insert('1.0', text)
        text_home(self)


def dual_scrollbars(txt, horizontal=True):
    """Lay an already-created text box `txt` out inside its OWN parent frame with
    a vertical scrollbar and, when `horizontal`, a horizontal one too (grid-based
    so both fit in the corner). The parent must be a frame dedicated to this one
    box. Returns `txt`."""
    p = txt.master
    p.rowconfigure(0, weight=1)
    p.columnconfigure(0, weight=1)
    vsb = tk.Scrollbar(p, orient='vertical', command=txt.yview)
    txt.configure(yscrollcommand=vsb.set)
    txt.grid(row=0, column=0, sticky='nsew')
    vsb.grid(row=0, column=1, sticky='ns')
    if horizontal:
        hsb = tk.Scrollbar(p, orient='horizontal')
        stable_hscroll(txt, hsb)
        hsb.grid(row=1, column=0, sticky='ew')
    return txt


# _StableHScroll / stable_hscroll live in hscroll.py (the splash shares them).


def reset_view_on_resize(cont, delay=300):
    """Run `cont._reset_view()` (the Options ▾ ▸ Reset view of a sash layout)
    once the user has FINISHED resizing the window `cont` lives in. Tk never
    sees the window manager's mouse release, so "finished" is: the window's
    size has stopped changing for `delay` ms. A move without a resize does
    nothing. Without this, the panes re-laid out on a resize but the centre
    connector (placed from the sash coordinates) was left in the wrong spot."""
    try:
        top = cont.winfo_toplevel()
    except tk.TclError:
        return
    st = {'size': None, 'job': None}

    def fire():
        st['job'] = None
        fn = getattr(cont, '_reset_view', None)
        try:
            if fn is not None and cont.winfo_exists():
                fn()
        except tk.TclError:
            pass

    def on_configure(ev):
        if ev.widget is not top:
            return                          # a child's <Configure> (bindtags)
        size = (ev.width, ev.height)
        if size == st['size']:
            return                          # moved, not resized
        first = st['size'] is None
        st['size'] = size
        if first:
            return                          # the window's first layout
        try:
            if st['job'] is not None:
                top.after_cancel(st['job'])
            st['job'] = top.after(delay, fire)
        except tk.TclError:
            st['job'] = None

    def on_destroy(ev):
        if ev.widget is cont and st['job'] is not None:
            try:
                top.after_cancel(st['job'])
            except tk.TclError:
                pass
            st['job'] = None
    top.bind('<Configure>', on_configure, add='+')
    cont.bind('<Destroy>', on_destroy, add='+')


def text_home(txt):
    """Show `txt` from its first line and first column, caret at the start —
    how every text box opens (logs use text_log_end)."""
    try:
        txt.mark_set('insert', '1.0')
        txt.yview_moveto(0)
    except tk.TclError:
        return
    hs = getattr(txt, '_stable_hscroll', None)
    if hs is not None:
        hs.home()
    else:
        try:
            txt.xview_moveto(0)
        except tk.TclError:
            pass


def text_view_home(txt):
    """Scroll `txt` to its first line and first column WITHOUT moving the caret
    — for terminal/chat boxes (Console, Web Shell, Wizard chat), whose caret must
    stay in the input line. Their new output still follows the end as it
    arrives; only the opening view starts at the top."""
    try:
        txt.yview_moveto(0)
    except tk.TclError:
        return
    hs = getattr(txt, '_stable_hscroll', None)
    if hs is not None:
        hs.home()
    else:
        try:
            txt.xview_moveto(0)
        except tk.TclError:
            pass


def text_log_end(txt):
    """Show `txt` (a log) at its LAST line, first column."""
    try:
        txt.yview_moveto(1.0)
        txt.mark_set('insert', 'end-1c linestart')
    except tk.TclError:
        return
    hs = getattr(txt, '_stable_hscroll', None)
    if hs is not None:
        hs.home()
    else:
        try:
            txt.xview_moveto(0)
        except tk.TclError:
            pass


class EditText95(tk.Text):
    """Editable counterpart to Text95 (same styling, no read-only binding)."""
    def __init__(self, parent, **kw):
        """Apply the Chicago-95 text styling defaults (with undo enabled)."""
        kw.setdefault('bg', C['window'])
        kw.setdefault('fg', C['black'])
        kw.setdefault('insertbackground', C['black'])
        kw.setdefault('relief', 'sunken')
        kw.setdefault('bd', 2)
        kw.setdefault('font', C['mono'])
        kw.setdefault('wrap', 'none')
        kw.setdefault('undo', True)
        kw.setdefault('highlightthickness', 0)
        super().__init__(parent, **kw)

    def set_content(self, text, *_):
        """Replace the entire contents with `text`, shown from the first line
        and first column."""
        self.delete('1.0', 'end')
        self.insert('1.0', text)
        text_home(self)


# ─────────────────────────────────────────────
# Search — the entry + ◀ ▶ steppers (SearchBar) shown in the Search / Search all
# popup that every window's Options ▾ ▸ Search opens (SearchHub, at the end of
# this file). The bar is pure UI; a small *controller* does the actual finding
# and cycling over its target, so one bar works over text boxes (keyword
# highlight), a listbox or a results table (instance/row selection). A
# controller exposes:
#     search(query) -> int   # (re)find; highlight/select; go to the first match
#     step(delta)            # move the current match by ±1 (wraps)
#     clear()                # drop any highlight/selection state
# Tables / lists are searched row by row (RowsSearchController). The search is
# confined to the window the popup belongs to.
# ─────────────────────────────────────────────
import bisect
_ASTRAL_RE = re.compile('[\U00010000-\U0010FFFF]')   # chars Tk 8.6 counts twice


class TextSearchController:
    """Keyword search across one or more tk.Text boxes: highlights every match
    (pale yellow) with the current one emphasised (orange) and cycles through them
    top-to-bottom across all the boxes. `get_boxes` is the ordered box list, or a
    callable returning it (so the set can vary, e.g. per notebook tab). Matches are
    recomputed on every call, so content changing between steps is handled.
    `reveal(box)`, if given, is called with the box holding the current match
    (e.g. to raise its notebook tab)."""
    _HIT = 'mm_search_hit'
    _CUR = 'mm_search_cur'

    def __init__(self, get_boxes, reveal=None):
        self._get = get_boxes
        self._reveal = reveal
        self._q = ''
        self._i = -1
        self._tagged = []            # boxes whose tags we've configured

    def _boxes(self):
        got = self._get() if callable(self._get) else self._get
        return [b for b in (got or []) if b is not None]

    def _ensure_tags(self, w):
        # Re-applied on every search (cheap) so a live style switch takes effect.
        # The current match also gets a raised border, so it stands out from the
        # other matches even where a palette's two highlight colours are close.
        try:
            w.tag_config(self._HIT, background=C['hit_bg'])
            w.tag_config(self._CUR, background=C['cur_bg'], relief='raised',
                         borderwidth=1)
        except tk.TclError:
            return
        if w not in self._tagged:
            self._tagged.append(w)

    _astral_units = None             # Tcl's length of one non-BMP char (cached)

    @classmethod
    def _astral_extra(cls, w):
        """Extra Tk index columns a character beyond U+FFFF takes (1 on Tk 8.6,
        which counts it as two; 0 on Tk 9)."""
        if cls._astral_units is None:
            try:
                cls._astral_units = int(w.tk.call('string', 'length',
                                                  '\U0001F600'))
            except Exception:
                cls._astral_units = 1
        return max(0, cls._astral_units - 1)

    # Tk's tag_add takes many ranges per call; batching keeps a query with
    # thousands of matches (a one-letter query on a big response) to a handful
    # of Tcl calls instead of two per match.
    _TAG_BATCH = 2000

    def _rebuild(self):
        """Re-find every match, (re)painting the HIT tag; returns the ordered list
        of (box, start, end).

        Matching runs in Python over the box's text (case-insensitive) and the
        offsets are mapped to Tk 'line.col' indices through a line-start table —
        one `get` + a few batched `tag_add`s per box, instead of a Tk `search`
        and a `tag_add` per match (which stalled typing the first letter)."""
        hits = []
        q = self._q.lower()
        for w in self._boxes():
            self._ensure_tags(w)
            try:
                w.tag_remove(self._HIT, '1.0', 'end')
                w.tag_remove(self._CUR, '1.0', 'end')
            except tk.TclError:
                continue
            if not q:
                continue
            try:
                text = w.get('1.0', 'end')     # incl. Tk's final newline
            except tk.TclError:
                continue
            low = text.lower()
            if len(low) != len(text):    # a char whose lower() changes length
                low = ''.join(c if len(c.lower()) != 1 else c.lower()
                              for c in text)
            starts = [0]
            find = low.find
            pos = find('\n')
            while pos != -1:
                starts.append(pos + 1)
                pos = find('\n', pos + 1)
            # Tk 8.6 indexes a character beyond U+FFFF (emoji, …) as TWO columns
            # (UTF-16); Python counts one. Shift columns by the extra width of
            # each such char earlier on the same line.
            astral = self._astral_extra(w)
            wide = ([i for i, ch in enumerate(text) if ord(ch) > 0xFFFF]
                    if astral and _ASTRAL_RE.search(text) else [])

            def col(o, ln):
                c = o - starts[ln]
                if wide:
                    c += astral * (bisect.bisect_left(wide, o)
                                   - bisect.bisect_left(wide, starts[ln]))
                return c
            ranges = []
            n, line = len(q), 0
            off = find(q)
            while off != -1:
                while line + 1 < len(starts) and starts[line + 1] <= off:
                    line += 1
                a = '%d.%d' % (line + 1, col(off, line))
                e_off, e_line = off + n, line
                while e_line + 1 < len(starts) and starts[e_line + 1] <= e_off:
                    e_line += 1
                b = '%d.%d' % (e_line + 1, col(e_off, e_line))
                hits.append((w, a, b))
                ranges.extend((a, b))
                off = find(q, off + n)
            try:
                for i in range(0, len(ranges), self._TAG_BATCH * 2):
                    w.tag_add(self._HIT, *ranges[i:i + self._TAG_BATCH * 2])
            except tk.TclError:
                pass
        return hits

    def _show(self, hits, i):
        for w in self._tagged:
            try:
                w.tag_remove(self._CUR, '1.0', 'end')
            except tk.TclError:
                pass
        w, s, e = hits[i]
        try:
            w.tag_add(self._CUR, s, e)
            w.tag_raise(self._CUR)
            w.see(s)
        except tk.TclError:
            pass
        if self._reveal is not None:
            try:
                self._reveal(w)
            except Exception:
                pass

    def search(self, query):
        self._q = query or ''
        hits = self._rebuild()
        self._i = 0 if hits else -1
        if hits:
            self._show(hits, 0)
        return len(hits)

    def step(self, delta):
        hits = self._rebuild()
        if not hits:
            self._i = -1
            return
        self._i = (self._i + delta) % len(hits) if self._i >= 0 else 0
        self._show(hits, self._i)

    def clear(self):
        self._q = ''
        self._i = -1
        for w in self._tagged:
            try:
                w.tag_remove(self._HIT, '1.0', 'end')
                w.tag_remove(self._CUR, '1.0', 'end')
            except tk.TclError:
                pass



class SearchBar(tk.Frame):
    """A 'Search:' entry with ◀ ▶ steppers (type to search live; ▶ / Enter = next,
    ◀ / Shift-Enter = previous), styled like the app's other search rows. It hands
    the finding + cycling to `controller` (search/step/clear). The entry tints red
    when a non-empty query has no match. Call `refresh()` after the searched content
    changes so the highlight/selection re-resolves."""
    def __init__(self, parent, controller, label='Search:', entry_width=None,
                 **kw):
        super().__init__(parent, bg=C['bg'], **kw)
        self.controller = controller
        self._query = None
        if label:
            tk.Label(self, text=label, bg=C['bg'],
                     font=C['font']).pack(side='left', padx=(0, 2))
        # Steppers first (anchored right at equal natural size) so the entry fills
        # whatever is left and neither arrow is ever squeezed.
        Btn(self, text='▶', padx=4,
            command=self._next).pack(side='right', padx=(1, 2))
        Btn(self, text='◀', padx=4,
            command=self._prev).pack(side='right', padx=(6, 1))
        self._var = tk.StringVar(value='')
        e = tk.Entry(self, textvariable=self._var, font=C['font'], relief='sunken',
                     bd=2, bg=C['window'], fg=C['black'],
                     insertbackground=C['black'], highlightthickness=0,
                     **({'width': entry_width} if entry_width else {}))
        e.bind('<KeyRelease>', self._on_change)
        e.bind('<Return>', lambda _e: self._next())
        e.bind('<Shift-Return>', lambda _e: self._prev())
        e.pack(side='left', fill='x', expand=True, padx=(2, 0))
        self._ent = e

    def _tint(self, ok):
        try:
            self._ent.config(bg=(C['window'] if ok else C['bad_bg']))
        except tk.TclError:
            pass

    def _apply(self):
        q = self._var.get()
        self._query = q
        n = self.controller.search(q)
        self._tint(bool(n) or not q.strip())
        return n

    def _on_change(self, ev=None):
        # The steppers / Enter have their own bindings; ignore pure navigation keys.
        if ev is not None and ev.keysym in ('Return', 'Up', 'Down'):
            return
        if self._var.get() == self._query:
            return
        self._apply()

    def _next(self):
        if self._var.get() != self._query:   # first run on a fresh query → match 0
            self._apply()
        else:
            self.controller.step(1)

    def _prev(self):
        if self._var.get() != self._query:
            self._apply()
        else:
            self.controller.step(-1)

    def refresh(self):
        """Re-resolve the current query against (possibly changed) content."""
        if self._query:
            self._apply()


def notebook_revealer(nb):
    """A `reveal(widget)` callback that raises the tab of ttk.Notebook `nb`
    holding `widget` — so a search match in a hidden tab comes into view."""
    def reveal(w):
        try:
            tabs = {str(t) for t in nb.tabs()}
            cur = w
            while cur is not None:
                if str(cur) in tabs:
                    nb.select(cur)
                    return
                cur = cur.master
        except tk.TclError:
            pass
    return reveal


class Chicago95Progress(tk.Frame):
    """Classic Win9x-style marquee: a cluster of green blocks sliding across a
    sunken white box. Animation only — start()/stop()/reset().

    Fitted like the startup splash's bar: the box is trimmed to a whole number
    of block slots, and the blocks keep the SAME margin to every inner border
    (left, right, top, bottom), so no block is ever clipped and the last slot
    sits exactly as far from the right edge as the first from the left."""

    BLOCK, GAP, MARGIN, BD = 8, 3, 2, 2
    CLUSTER = 5

    @classmethod
    def fit(cls, width):
        """(slots, fitted_width) for a requested inner `width` (px): the most
        whole blocks that fit with MARGIN each side, and the inner width that
        holds exactly those."""
        step = cls.BLOCK + cls.GAP
        slots = max(1, (width - 2 * cls.MARGIN + cls.GAP) // step)
        return slots, 2 * cls.MARGIN + slots * step - cls.GAP

    def __init__(self, parent, width=150, height=16, **kw):
        """Build the sunken canvas (trimmed to whole blocks) and the geometry."""
        super().__init__(parent, bg=C['bg'], **kw)
        self.slots, self.width = self.fit(width)
        self.height = height
        self.cv = tk.Canvas(self, width=self.width, height=height, bg=C['window'],
                            relief='sunken', bd=self.BD, highlightthickness=0)
        self.cv.pack()
        # kept for callers that read them
        self.block_w, self.gap = self.BLOCK, self.GAP
        self.block_h = max(1, height - 2 * self.MARGIN)
        self._anim = None
        self._offset = 0

    def _tick(self):
        """Redraw one animation frame (the cluster one slot further) and
        schedule the next."""
        self.cv.delete('all')
        step = self.BLOCK + self.GAP
        span = self.slots + self.CLUSTER
        head = self._offset % span
        bd, m = self.BD, self.MARGIN
        y0, y1 = bd + m, bd + self.height - m - 1
        for i in range(self.CLUSTER):
            slot = head - i
            if 0 <= slot < self.slots:
                x0 = bd + m + slot * step
                self.cv.create_rectangle(x0, y0, x0 + self.BLOCK - 1, y1,
                                         fill=C['ok'], outline=C['ok'])
        self._offset += 1
        self._anim = self.after(70, self._tick)

    def start(self):
        """Begin (or restart) the marquee animation from the left."""
        self.stop()
        self._offset = 0
        self._tick()

    def stop(self):
        """Halt the animation, cancelling the pending redraw."""
        if self._anim is not None:
            self.after_cancel(self._anim)
            self._anim = None

    def reset(self):
        """Stop the animation and clear the canvas."""
        self.stop()
        self.cv.delete('all')


class StatusBox(tk.Frame):
    """Small square box that shows a green check (success), red X (failure) or a
    yellow pause symbol (scan paused on an intercepted request)."""

    def __init__(self, parent, size=18, **kw):
        """Build the small sunken canvas the check/X is drawn on."""
        super().__init__(parent, bg=C['bg'], **kw)
        self.size = size
        self.state = ''                 # '' / 'pause' / 'success' / 'fail'
        self.cv = tk.Canvas(self, width=size, height=size, bg=C['window'],
                            relief='sunken', bd=2, highlightthickness=0)
        self.cv.pack()

    def clear(self):
        """Erase the indicator."""
        self.state = ''
        self.cv.delete('all')

    def success(self):
        """Draw a green check mark (scan concluded)."""
        self.state = 'success'
        self.cv.delete('all')
        s = self.size
        self.cv.create_line(s * 0.22, s * 0.52, s * 0.42, s * 0.74, s * 0.80, s * 0.24,
                            fill=C['ok'], width=3, capstyle='round', joinstyle='round')

    def fail(self):
        """Draw a red X."""
        self.state = 'fail'
        self.cv.delete('all')
        s = self.size
        self.cv.create_line(s * 0.26, s * 0.26, s * 0.74, s * 0.74,
                            fill=C['err'], width=3, capstyle='round')
        self.cv.create_line(s * 0.74, s * 0.26, s * 0.26, s * 0.74,
                            fill=C['err'], width=3, capstyle='round')

    def question(self):
        """Draw an orange '?' — an ambiguous result (e.g. several codings match)."""
        self.state = 'question'
        self.cv.delete('all')
        s = self.size
        self.cv.create_text(s * 0.5, s * 0.5, text='?', fill=C['ask'],
                            font=('Helvetica', int(s * 0.7), 'bold'))

    def pause(self):
        """Draw a yellow pause symbol (two vertical bars) — scan paused on an
        intercepted request, awaiting forward/drop."""
        self.state = 'pause'
        self.cv.delete('all')
        s = self.size
        for x in (s * 0.37, s * 0.63):
            self.cv.create_line(x, s * 0.24, x, s * 0.76,
                                fill=C['warn'], width=3, capstyle='round')

    def off(self):
        """Draw an orange power/standby symbol — idle (switched off, no error).

        A ring with a gap centred at the top (12 o'clock) and a vertical bar
        rising through that gap: the universal IEC 5009 standby glyph."""
        self.state = 'off'
        self.cv.delete('all')
        s = self.size
        w = max(2, int(round(s / 9.0)))
        # Ring: start the arc just past the top on one side and sweep almost all
        # the way round, leaving a ~44° gap centred exactly on 90° (the top) so
        # the vertical bar below passes cleanly through it.
        self.cv.create_arc(s * 0.26, s * 0.26, s * 0.74, s * 0.74, start=112,
                           extent=316, style='arc', outline=C['ask'], width=w)
        # Vertical bar, centred on the ring and reaching down to its middle.
        self.cv.create_line(s * 0.5, s * 0.16, s * 0.5, s * 0.5,
                            fill=C['ask'], width=w, capstyle='round')


class ClipLabel(tk.Label):
    """A single-line label that clips its text to its own current width with a
    trailing '…' so a long status/error message never resizes the popup or shoves
    the widgets around it. The full text should be sent to the session log
    (log_event) by the caller; this widget only handles the on-screen display.

    width=1 keeps the label's *requested* width tiny, so with fill='x'+expand it
    stretches to the free space but never forces the window wider. set_text()
    stores the full string and re-clips; it also re-clips on <Configure> so a
    resize recomputes the fit."""

    def __init__(self, parent, pad=0, log_click=True, **kw):
        kw.setdefault('bg', C['bg'])
        kw.setdefault('font', C['font'])
        kw.setdefault('anchor', 'w')
        kw.setdefault('justify', 'left')
        kw.setdefault('width', 1)
        super().__init__(parent, **kw)
        self._full = ''
        self._pad = pad                 # px to subtract (internal padding/margins)
        self.bind('<Configure>', lambda _e: self._render())
        # It shows (clipped) log/status text → click jumps to the full log.
        if log_click:
            bind_log_click(self)

    def set_text(self, text):
        self._full = text or ''
        self._render()

    def _render(self):
        try:
            import tkinter.font as _tkfont
            f = _tkfont.Font(font=self.cget('font'))
            avail = self.winfo_width() - self._pad
            if avail <= 1 or f.measure(self._full) <= avail:
                self.config(text=self._full)
                return
            ell = '…'
            s = self._full
            while s and f.measure(s + ell) > avail:
                s = s[:-1]
            self.config(text=(s + ell) if s else ell)
        except Exception:
            self.config(text=self._full)


class ModalToplevel(tk.Toplevel):
    """Toplevel that locks input to itself and visibly nags the user back
    into the popup whenever focus tries to escape.

    - `grab_set()` prevents interaction with any other window in the same
      application until the popup is destroyed. Combined with `transient`,
      most WMs will also keep the popup on top of its parent.
    - When focus leaves the popup entirely (e.g. the user clicks another
      OS-level window), the popup flashes: rings the bell, lifts itself
      back above siblings, and re-grabs the keyboard focus.
    - Focus moving *between widgets inside the popup* is ignored so typing
      in entries / text widgets doesn't trigger a flash."""

    def __init__(self, parent, modal=True, resizable=True, **kw):
        """Make the window transient to `parent` and arm the modal grab and the
        focus-flash binding. The grab is deferred on a short timer so the
        subclass __init__ can finish laying out and sizing itself first
        (wait_visibility() here can wedge the dialog before it ever maps).

        `modal=False` makes a NON-blocking popup — no input grab and no focus
        flash — so other windows (in this app or other OS apps) stay usable while
        it's open. (`run_child_dialog` still works, as a plain pass-through.)

        `resizable=False` makes a FIXED-size popup pinned to its natural size (no
        saved geometry, no resize handles); only a few popups (History, Fuzzer,
        Repeater) stay resizable."""
        remember = kw.pop('remember', True)
        self._fixed_size = not resizable
        super().__init__(parent, **kw)
        self._modal = modal
        self._modal_suspended = False
        # Deliberately NOT transient: xfwm4 (and most WMs) exclude transient/dialog
        # windows from edge-tiling (snap to half / quarter screen). Keeping popups
        # as normal top-level windows lets the user tile them like any other window
        # (matching the History / browser windows). Modal popups still block the
        # parent via grab_set; lift so the popup opens on top of it.
        try:
            self.lift()
        except tk.TclError:
            pass
        if modal:
            self.after(120, self._enable_modal)
            self.bind('<FocusOut>', self._flash_if_outside, add='+')
        # Resizable popups remember their last size + position; fixed-size popups
        # lock to their natural (minimum, non-clipping) size instead.
        if self._fixed_size:
            lock_popup_size(self)
        elif remember:
            remember_popup_geometry(self, type(self).__name__)

    def run_child_dialog(self, fn, *args, **kw):
        """Run a native sub-dialog (file picker / messagebox) without the modal
        grab and focus-flash stealing it back. While the dialog is open the
        grab is released and the flash is suppressed; both are restored after.
        `parent=self` is injected so the sub-dialog stacks over this window."""
        self._modal_suspended = True
        try:
            self.grab_release()
        except tk.TclError:
            pass
        kw.setdefault('parent', self)
        try:
            return fn(*args, **kw)
        finally:
            self._modal_suspended = False
            self._enable_modal()

    def _enable_modal(self):
        """Grab input to this window and force keyboard focus onto it (best
        effort — silently tolerates a window that has already gone away)."""
        if (not getattr(self, '_modal', True) or not self.winfo_exists()
                or self._modal_suspended):
            return
        try:
            self.grab_set()
        except tk.TclError:
            pass
        try:
            self.focus_force()
        except tk.TclError:
            pass

    def _flash_if_outside(self, event=None):
        """On the dialog losing focus to another OS window, ring the bell, lift,
        and re-grab focus. Focus moving between the dialog's own child widgets is
        ignored so normal typing doesn't trigger a flash."""
        if self._modal_suspended:
            return
        if event is not None and getattr(event, 'widget', None) is not self:
            return
        # A dropdown's popup just took focus: it's part of this dialog, and lifting
        # the dialog here would bury the popup under it.
        if globals().get('_pick_pop') is not None:
            return
        try:
            cur = self.focus_displayof()
        except (KeyError, tk.TclError):
            cur = None
        if cur is not None:
            cur_path = str(cur)
            self_path = str(self)
            if cur_path == self_path or cur_path.startswith(self_path + '.'):
                return
        try:
            self.bell()
        except tk.TclError:
            pass
        try:
            self.lift()
        except tk.TclError:
            pass
        self.after(50, self._enable_modal)


# ─────────────────────────────────────────────
# Chicago-95 message dialogs — a drop-in replacement for tkinter.messagebox so
# alerts match the app's look and, crucially, carry NO dotted keyboard-focus ring
# (the native dialog's buttons draw one; the app's `Btn` sets takefocus=0).
# ─────────────────────────────────────────────
class _MsgDialog(ModalToplevel):
    """A modal Chicago-95 alert: an icon, a message (+ optional detail) and one
    row of `Btn`s. Stores the clicked button's canonical name in `self.result`."""

    # kind → (button names, icon symbol, palette key of the icon circle's colour)
    _SPECS = {
        'info':        (('OK',), 'i', 'dlg_info'),
        'warning':     (('OK',), '!', 'dlg_warn'),
        'error':       (('OK',), '×', 'dlg_err'),
        'question':    (('Yes', 'No'), '?', 'dlg_info'),
        'yesno':       (('Yes', 'No'), '?', 'dlg_info'),
        'okcancel':    (('OK', 'Cancel'), '?', 'dlg_info'),
        'yesnocancel': (('Yes', 'No', 'Cancel'), '?', 'dlg_info'),
        'retrycancel': (('Retry', 'Cancel'), '!', 'dlg_warn'),
    }

    def __init__(self, parent, kind, title, message, detail=None, default=None):
        super().__init__(parent, remember=False, bg=C['bg'])
        names, sym, colour_key = self._SPECS.get(kind, self._SPECS['info'])
        self.result = None
        self.title(title or '')
        self.resizable(False, False)

        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=16, pady=(16, 8))
        cv = tk.Canvas(body, width=44, height=44, bg=C['bg'],
                       highlightthickness=0)
        cv.pack(side='left', padx=(0, 14), anchor='n')
        cv.create_oval(4, 4, 40, 40, fill=C[colour_key], outline=C['dlg_edge'])
        cv.create_text(22, 23, text=sym, fill=C['dlg_sym'],
                       font=('Helvetica', 20, 'bold'))
        msg = tk.Frame(body, bg=C['bg'])
        msg.pack(side='left', fill='both', expand=True)
        tk.Label(msg, text=message or '', bg=C['bg'], fg=C['black'],
                 font=C['font_b'], justify='left', wraplength=360,
                 anchor='w').pack(fill='x', anchor='w')
        if detail:
            tk.Label(msg, text=detail, bg=C['bg'], fg=C['black'], font=C['font'],
                     justify='left', wraplength=360, anchor='w').pack(
                fill='x', anchor='w', pady=(6, 0))

        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=16, pady=(0, 14))
        inner = tk.Frame(bar, bg=C['bg'])
        inner.pack()                                   # centred button cluster
        for name in names:
            Btn(inner, text='  %s  ' % name,
                command=lambda n=name: self._choose(n)).pack(side='left', padx=4)

        # Enter picks the default button; Escape / window-close picks the last
        # one (Cancel / No) — or the only one for a single-button alert.
        self._default = default if default in names else names[0]
        self._escape = names[-1]
        self.bind('<Return>', lambda _e: self._choose(self._default))
        self.bind('<Escape>', lambda _e: self._choose(self._escape))
        self.protocol('WM_DELETE_WINDOW', lambda: self._choose(self._escape))

        self.update_idletasks()
        try:                                           # centre over the parent
            px = parent.winfo_rootx() + (parent.winfo_width() -
                                         self.winfo_width()) // 2
            py = parent.winfo_rooty() + (parent.winfo_height() -
                                         self.winfo_height()) // 2
            self.geometry('+%d+%d' % (max(px, 0), max(py, 0)))
        except (tk.TclError, AttributeError):
            pass

    def _choose(self, name):
        self.result = name
        try:
            self.destroy()
        except tk.TclError:
            pass


def _styled_message(kind, title=None, message=None, parent=None, **opts):
    """Open a modal `_MsgDialog`, block until it's answered, and return the
    clicked button's canonical name ('OK' / 'Yes' / 'No' / 'Cancel' / 'Retry')."""
    root = parent
    if root is None:
        root = getattr(tk, '_default_root', None)
    dlg = _MsgDialog(root, kind, title, message,
                     detail=opts.get('detail'), default=opts.get('default'))
    try:
        dlg.grab_set()
        dlg.focus_force()
    except tk.TclError:
        pass
    dlg.wait_window()
    return dlg.result


class _TextPrompt(ModalToplevel):
    """A one-field modal prompt in the app's popup style (like the settings
    popups): a bold 'Label:' beside an Entry95, an optional plain note under
    it, and same-width Cancel · OK buttons at the bottom right. Enter = OK,
    Escape / window-close = Cancel. `result` is the text, or None on Cancel."""

    _BTN_W = 8                  # same width as the settings popups' buttons

    def __init__(self, parent, title, label, initial='', note=''):
        super().__init__(parent, remember=False, bg=C['bg'])
        self.result = None
        self.title(title or '')
        self.resizable(False, False)
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(side='bottom', fill='x', padx=8, pady=6)
        Btn(bar, text='OK', width=self._BTN_W,
            command=self._ok).pack(side='right', padx=4)
        Btn(bar, text='Cancel', width=self._BTN_W,
            command=self._cancel).pack(side='right', padx=4)
        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=8, pady=(10, 2))
        row = tk.Frame(body, bg=C['bg'])
        row.pack(fill='x')
        tk.Label(row, text=label, bg=C['bg'], fg=C['black'],
                 font=C['font_b'], anchor='w').pack(side='left', padx=(0, 6))
        self.var = tk.StringVar(value=initial or '')
        self.entry = Entry95(row, textvariable=self.var, width=34)
        self.entry.pack(side='left', fill='x', expand=True)
        if note:
            tk.Label(body, text=note, bg=C['bg'], fg=C['black'],
                     font=C['font'], justify='left', anchor='w',
                     wraplength=380).pack(fill='x', pady=(6, 0))
        self.bind('<Return>', lambda _e: self._ok())
        self.bind('<Escape>', lambda _e: self._cancel())
        self._esc_passthrough = True      # one-field prompt: Esc = Cancel
        self.protocol('WM_DELETE_WINDOW', self._cancel)
        self.update_idletasks()
        try:                                           # centre over the parent
            px = parent.winfo_rootx() + (parent.winfo_width() -
                                         self.winfo_width()) // 2
            py = parent.winfo_rooty() + (parent.winfo_height() -
                                         self.winfo_height()) // 2
            self.geometry('+%d+%d' % (max(px, 0), max(py, 0)))
        except (tk.TclError, AttributeError):
            pass

    def _ok(self):
        self.result = self.var.get()
        self._close()

    def _cancel(self):
        self.result = None
        self._close()

    def _close(self):
        try:
            self.destroy()
        except tk.TclError:
            pass


def ask_text(title, label, initial='', note='', parent=None):
    """Ask for one line of text in the app's popup style; returns the text or
    None (Cancel / Escape / closed). The caret starts at the end of `initial`
    (no text is pre-selected, like every other field in the app)."""
    root = parent if parent is not None else getattr(tk, '_default_root', None)
    dlg = _TextPrompt(root, title, label, initial=initial, note=note)
    try:
        dlg.grab_set()
        dlg.entry.focus_force()
        dlg.entry.icursor('end')
    except tk.TclError:
        pass
    dlg.wait_window()
    return dlg.result


class _FieldsPrompt(ModalToplevel):
    """A multi-field modal prompt in the app's popup style: one bold 'Label:'
    beside an Entry95 per field (labels grid-aligned in a column), an optional
    plain note under them, and same-width Cancel · OK buttons at the bottom
    right. Enter = OK, Escape / window-close = Cancel. `result` is the list of
    field values, or None on Cancel."""

    _BTN_W = 8                  # same width as the settings popups' buttons

    def __init__(self, parent, title, fields, note=''):
        super().__init__(parent, remember=False, bg=C['bg'])
        self.result = None
        self.title(title or '')
        self.resizable(False, False)
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(side='bottom', fill='x', padx=8, pady=6)
        Btn(bar, text='OK', width=self._BTN_W,
            command=self._ok).pack(side='right', padx=4)
        Btn(bar, text='Cancel', width=self._BTN_W,
            command=self._cancel).pack(side='right', padx=4)
        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=8, pady=(10, 2))
        grid = tk.Frame(body, bg=C['bg'])
        grid.pack(fill='x')
        grid.columnconfigure(1, weight=1)
        self.vars = []
        self.entries = []
        for r, (label, initial) in enumerate(fields):
            tk.Label(grid, text=label, bg=C['bg'], fg=C['black'],
                     font=C['font_b'], anchor='w').grid(
                row=r, column=0, sticky='w', padx=(0, 6),
                pady=(0 if r == 0 else 6, 0))
            var = tk.StringVar(value=initial or '')
            ent = Entry95(grid, textvariable=var, width=34)
            ent.grid(row=r, column=1, sticky='ew',
                     pady=(0 if r == 0 else 6, 0))
            self.vars.append(var)
            self.entries.append(ent)
        if note:
            tk.Label(body, text=note, bg=C['bg'], fg=C['black'],
                     font=C['font'], justify='left', anchor='w',
                     wraplength=380).pack(fill='x', pady=(6, 0))
        self.bind('<Return>', lambda _e: self._ok())
        self.bind('<Escape>', lambda _e: self._cancel())
        self._esc_passthrough = True
        self.protocol('WM_DELETE_WINDOW', self._cancel)
        self.update_idletasks()
        try:                                           # centre over the parent
            px = parent.winfo_rootx() + (parent.winfo_width() -
                                         self.winfo_width()) // 2
            py = parent.winfo_rooty() + (parent.winfo_height() -
                                         self.winfo_height()) // 2
            self.geometry('+%d+%d' % (max(px, 0), max(py, 0)))
        except (tk.TclError, AttributeError):
            pass

    def _ok(self):
        self.result = [v.get() for v in self.vars]
        self._close()

    def _cancel(self):
        self.result = None
        self._close()

    def _close(self):
        try:
            self.destroy()
        except tk.TclError:
            pass


def ask_fields(title, fields, note='', parent=None):
    """Ask for several lines of text in one popup in the app's style; `fields`
    is a list of (label, initial) pairs. Returns the list of entered strings
    (in field order) or None (Cancel / Escape / closed). The caret starts in
    the first field, at the end of its text (nothing pre-selected)."""
    root = parent if parent is not None else getattr(tk, '_default_root', None)
    dlg = _FieldsPrompt(root, title, fields, note=note)
    try:
        dlg.grab_set()
        if dlg.entries:
            dlg.entries[0].focus_force()
            dlg.entries[0].icursor('end')
    except tk.TclError:
        pass
    dlg.wait_window()
    return dlg.result


_MSGBOX_PATCHED = False

# ── session-log hub ─────────────────────────────────────────────────────────
# Popups don't hold a reference to the App, so they route log lines through this
# module-level sink. The App registers its appender via `set_log_sink` once the
# UI is up; `log_event` is a safe no-op before then (and never raises).
_LOG_SINK = None


def set_log_sink(fn):
    """Register the app's session-log appender (popups log through `log_event`)."""
    global _LOG_SINK
    _LOG_SINK = fn


def log_event(msg):
    """Append `msg` to the session log, if a sink is registered. Safe from any
    popup and swallows every error (logging must never break a dialog)."""
    fn = _LOG_SINK
    if not fn:
        return
    try:
        fn(str(msg))
    except Exception:
        pass


# Opener for the full session-log view (Settings ▸ Logs). The App registers it
# via set_log_viewer; any on-screen log/status text can call open_log_viewer()
# on click to jump to the full log. Safe no-op before the App wires it.
_LOG_VIEWER = None


def set_log_viewer(fn):
    """Register the callback that opens Settings on the Logs tab."""
    global _LOG_VIEWER
    _LOG_VIEWER = fn


def open_log_viewer():
    """Open the full session log (Settings ▸ Logs). Returns the opened dialog (or
    None). Safe no-op / never raises."""
    fn = _LOG_VIEWER
    if not fn:
        return None
    try:
        return fn()
    except Exception:
        return None


def _modal_ancestor(widget):
    """Nearest ModalToplevel in `widget`'s parent chain, or None."""
    w = widget
    while w is not None:
        if isinstance(w, ModalToplevel):
            return w
        w = getattr(w, 'master', None)
    return None


def _open_log_from(widget):
    """Open the log viewer; if `widget` lives inside a modal popup, suspend that
    popup's grab/flash while the viewer is up and restore it when the viewer
    closes — otherwise the two windows fight over the input grab."""
    anc = _modal_ancestor(widget)
    if anc is None:
        open_log_viewer()
        return
    anc._modal_suspended = True
    try:
        anc.grab_release()
    except tk.TclError:
        pass

    def _restore():
        anc._modal_suspended = False
        anc._enable_modal()

    win = open_log_viewer()
    if win is not None and win.winfo_exists():
        win.bind('<Destroy>',
                 lambda e, w=win: _restore() if e.widget is w else None, add='+')
    else:
        _restore()


def bind_log_click(widget):
    """Make `widget` a clickable jump to the full session log: hand cursor +
    Button-1 opens Settings ▸ Logs. Used on status/log lines shown in the main
    window and popups (modal grab is handled)."""
    try:
        widget.config(cursor='hand2')
    except tk.TclError:
        pass
    widget.bind('<Button-1>', lambda _e: _open_log_from(widget))


def install_styled_messageboxes():
    """Replace tkinter.messagebox's show*/ask* with the Chicago-95 `_MsgDialog`
    so every alert matches the app and shows no dotted focus ring. Idempotent."""
    global _MSGBOX_PATCHED
    if _MSGBOX_PATCHED:
        return
    def info(title=None, message=None, **o):
        _styled_message('info', title, message, **o);    return 'ok'
    def warning(title=None, message=None, **o):
        log_event('⚠ %s: %s' % (title or 'Warning',
                                 (message or '').replace('\n', ' ')))
        _styled_message('warning', title, message, **o); return 'ok'
    def error(title=None, message=None, **o):
        log_event('✖ %s: %s' % (title or 'Error',
                                 (message or '').replace('\n', ' ')))
        _styled_message('error', title, message, **o);   return 'ok'
    def askyesno(title=None, message=None, **o):
        return _styled_message('yesno', title, message, **o) == 'Yes'
    def askquestion(title=None, message=None, **o):
        return 'yes' if _styled_message('question', title, message, **o) == 'Yes' \
            else 'no'
    def askokcancel(title=None, message=None, **o):
        return _styled_message('okcancel', title, message, **o) == 'OK'
    def askretrycancel(title=None, message=None, **o):
        return _styled_message('retrycancel', title, message, **o) == 'Retry'
    def askyesnocancel(title=None, message=None, **o):
        r = _styled_message('yesnocancel', title, message, **o)
        return None if r in (None, 'Cancel') else (r == 'Yes')
    messagebox.showinfo = info
    messagebox.showwarning = warning
    messagebox.showerror = error
    messagebox.askyesno = askyesno
    messagebox.askquestion = askquestion
    messagebox.askokcancel = askokcancel
    messagebox.askretrycancel = askretrycancel
    messagebox.askyesnocancel = askyesnocancel
    _MSGBOX_PATCHED = True


# ─────────────────────────────────────────────
# Popup geometry persistence — every popup remembers its last size + position and
# is fully resizable. Keyed by a stable name, stored in ~/.mitmagick/popups.json.
# ─────────────────────────────────────────────
_POPUP_GEOM_FILE = SETTINGS_DIR / 'popups.json'
_popup_geom_cache = None


def _popup_geom_store():
    """The in-memory geometry dict (loaded once from disk)."""
    global _popup_geom_cache
    if _popup_geom_cache is None:
        try:
            _popup_geom_cache = json.loads(_POPUP_GEOM_FILE.read_text())
        except Exception:
            _popup_geom_cache = {}
    return _popup_geom_cache


def _popup_geom_flush():
    """Write the geometry dict back to disk (best effort)."""
    try:
        SETTINGS_DIR.mkdir(parents=True, exist_ok=True)
        _POPUP_GEOM_FILE.write_text(json.dumps(_popup_geom_store(), indent=2))
    except Exception:
        pass


def warn_unavailable(widget, title, message):
    """The popup for a menu row clicked in a state where it can't work. Menu rows
    are never greyed out: they stay clickable and explain what is missing."""
    messagebox.showwarning(title, message, parent=widget.winfo_toplevel())


# ── Monitors ────────────────────────────────────────────────────────────────
# On X11 winfo_screenwidth/height describe the whole desktop, every monitor added
# together, so a size derived from them doubles with a second monitor. Tk has no
# per-monitor query, so the rectangles come from `xrandr` (x11-xserver-utils).
_MONITOR_CACHE_SECS = 10.0        # picks up a monitor plugged in while running
_monitor_cache = {'at': None, 'rects': []}


def _parse_xrandr_monitors(text):
    """[(x, y, w, h), …] from `xrandr --listmonitors` output, whose rows look like
    ` 0: +*eDP-1 1920/344x1080/194+0+0  eDP-1`."""
    rects = []
    for m in re.finditer(r'^\s*\d+:\s+\S+\s+(\d+)(?:/\d+)?x(\d+)(?:/\d+)?'
                         r'\+(-?\d+)\+(-?\d+)', text or '', re.M):
        w, h, x, y = (int(g) for g in m.groups())
        if w > 0 and h > 0:
            rects.append((x, y, w, h))
    return rects


def _query_monitors(widget):
    """The monitor rectangles of `widget`'s display, or [] when they can't be read
    (no xrandr, or not an X11 display)."""
    try:
        if widget.tk.call('tk', 'windowingsystem') != 'x11':
            return []
        out = subprocess.run(
            ['xrandr', '--display', widget.winfo_screen(), '--listmonitors'],
            capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError, tk.TclError):
        return []
    return _parse_xrandr_monitors(out)


def _monitor_rects(widget):
    """The monitor rectangles, cached briefly: this runs on every popup move and
    every menu open. Falls back to the whole screen as a single monitor."""
    now = time.monotonic()
    at = _monitor_cache['at']
    if at is None or now - at > _MONITOR_CACHE_SECS:
        _monitor_cache['rects'] = _query_monitors(widget)
        _monitor_cache['at'] = now
    return (_monitor_cache['rects']
            or [(0, 0, widget.winfo_screenwidth(), widget.winfo_screenheight())])


def monitor_at(widget, x, y, w=1, h=1):
    """The monitor (x, y, w, h) a screen area is on: the one holding the area's
    centre, or the nearest when the centre falls in a gap between monitors. Among
    overlapping monitors the smallest wins, so a whole-desktop entry never does."""
    cx, cy = x + w // 2, y + h // 2

    def distance(rect):
        rx, ry, rw, rh = rect
        dx = max(rx - cx, 0, cx - (rx + rw - 1))
        dy = max(ry - cy, 0, cy - (ry + rh - 1))
        return dx * dx + dy * dy
    return min(_monitor_rects(widget), key=lambda r: (distance(r), r[2] * r[3]))


def window_monitor(win):
    """The monitor toplevel `win` is on. Before it is mapped its position means
    nothing, so that is the monitor of the window that opened it."""
    ref = win
    if not win.winfo_ismapped() and win.master is not None:
        ref = win.master.winfo_toplevel()
    return monitor_at(ref, ref.winfo_rootx(), ref.winfo_rooty(),
                      ref.winfo_width(), ref.winfo_height())


# Tk's minsize counts content only; the title bar, borders and desktop panel
# come on top (measured on Kali Xfce, 1920×1080). Kept out of the minimum so the
# window manager can still fit the window on the monitor. Only a fallback now:
# half_width_full_height measures the real ones when it is given the window.
WINDOW_OVERHEAD = (16, 64)

_workarea_cache = {'at': None, 'rect': None}


def _parse_workarea(out):
    """The first (x, y, w, h) of an `xprop -root _NET_WORKAREA` reply, or None."""
    _, sep, rest = (out or '').partition('=')
    nums = [int(n) for n in re.findall(r'\d+', rest)] if sep else []
    if len(nums) < 4 or nums[2] <= 0 or nums[3] <= 0:
        return None
    return tuple(nums[:4])


def _desktop_workarea(widget):
    """The desktop's usable area (x, y, w, h): the screen less the panels, as the
    window manager publishes it (_NET_WORKAREA), cached briefly. None when it
    can't be read (no xprop, no window manager, not X11)."""
    now = time.monotonic()
    at = _workarea_cache['at']
    if at is None or now - at > _MONITOR_CACHE_SECS:
        rect = None
        try:
            if widget.tk.call('tk', 'windowingsystem') == 'x11':
                out = subprocess.run(
                    ['xprop', '-display', widget.winfo_screen(), '-root',
                     '-notype', '_NET_WORKAREA'],
                    capture_output=True, text=True, timeout=2).stdout
                rect = _parse_workarea(out)
        except (OSError, subprocess.SubprocessError, tk.TclError, ValueError):
            rect = None
        _workarea_cache.update(at=now, rect=rect)
    return _workarea_cache['rect']


def monitor_workarea(widget, monitor):
    """The usable part of `monitor` (x, y, w, h): the monitor clipped to the
    desktop work area, so a panel on it is left out. The whole monitor when the
    work area is unknown or doesn't overlap it."""
    wa = _desktop_workarea(widget)
    if not wa:
        return monitor
    mx, my, mw, mh = monitor
    wx, wy, ww, wh = wa
    x0, y0 = max(mx, wx), max(my, wy)
    x1, y1 = min(mx + mw, wx + ww), min(my + mh, wy + wh)
    if x1 <= x0 or y1 <= y0:
        return monitor
    return (x0, y0, x1 - x0, y1 - y0)


def _parse_frame_geometry(out):
    """(x, y, w, h) of an `xwininfo -id` reply (absolute position and size), or
    None."""
    vals = {}
    for key, tag in (('x', 'Absolute upper-left X'), ('y', 'Absolute upper-left Y'),
                     ('w', 'Width'), ('h', 'Height')):
        m = re.search(r'^\s*' + tag + r':\s*(-?\d+)', out or '', re.M)
        if not m:
            return None
        vals[key] = int(m.group(1))
    if vals['w'] <= 0 or vals['h'] <= 0:
        return None
    return (vals['x'], vals['y'], vals['w'], vals['h'])


def window_frame_extents(win):
    """The window manager's decorations around toplevel `win` as (left, right,
    top, bottom): the outer frame the window manager put it in (read from X with
    xwininfo) less the content Tk sees — all four sides measured, as the window
    manager counts them when it tiles / maximizes. None while it isn't mapped or
    decorated yet, or when the frame can't be read (no xwininfo, not X11)."""
    try:
        if not win.winfo_ismapped():
            return None
        if win.tk.call('tk', 'windowingsystem') != 'x11':
            return None
        frame_id = win.wm_frame()
        if int(frame_id, 0) == win.winfo_id():
            return None                       # not reparented: no decorations
        out = subprocess.run(
            ['xwininfo', '-display', win.winfo_screen(), '-id', frame_id],
            capture_output=True, text=True, timeout=2).stdout
        rect = _parse_frame_geometry(out)
        if rect is None:
            return None
        fx, fy, fw, fh = rect
        cx, cy = win.winfo_rootx(), win.winfo_rooty()
        cw, ch = win.winfo_width(), win.winfo_height()
    except (OSError, subprocess.SubprocessError, tk.TclError, ValueError):
        return None
    left, top = cx - fx, cy - fy
    right, bottom = fx + fw - (cx + cw), fy + fh - (cy + ch)
    if top <= 0 or min(left, right, bottom) < 0:
        return None
    return (left, right, top, bottom)


# Pixels the big-window minimum stays under what a half-screen tile / maximized
# window gets. xfwm4 refuses to tile or maximize a window whose minimum is even
# one pixel larger than the target (clientNewTileSize / clientNewMaxSize), so
# the minimum must never round up past it.
MINSIZE_SLACK = 8


def half_width_full_height(monitor, win=None):
    """Minimum content size (w, h) for the big windows (Fuzzer): half the usable
    width by the full usable height of `monitor`, less the window decorations
    and a small MINSIZE_SLACK.

    The usable area is the monitor less the desktop panels. Given the window, the
    decorations are its own, measured — so the minimum sits just under what a
    maximized or half-screen-tiled window gets, and the window manager can still
    maximize / tile it. Unmeasurable, it falls back to the WINDOW_OVERHEAD
    estimate."""
    frame = window_frame_extents(win) if win is not None else None
    if frame is None:
        _x, _y, mw, mh = monitor_workarea(win, monitor) if win is not None \
            else monitor
        return (max(1, mw // 2 - WINDOW_OVERHEAD[0] - MINSIZE_SLACK),
                max(1, mh - WINDOW_OVERHEAD[1] - MINSIZE_SLACK))
    left, right, top, bottom = frame
    _x, _y, ww, wh = monitor_workarea(win, monitor)
    return (max(1, ww // 2 - left - right - MINSIZE_SLACK),
            max(1, wh - top - bottom - MINSIZE_SLACK))


def track_monitor_minsize(win, min_size):
    """Keep toplevel `win`'s minimum size at `min_size(monitor)` -> (w, h) for the
    monitor it is on, re-evaluating once a move settles (not mid-drag, where a new
    minimum would fight the window manager). Tk grows a window that is now below
    its minimum; a larger window is left alone, and can be shrunk by the user.
    The minimum is recomputed on every settle (not only on a monitor change), so
    one that depends on the window's measured decorations is corrected once the
    window is mapped; it is only set again when it actually changes."""
    state = {'size': None, 'job': None}

    def apply():
        state['job'] = None
        try:
            size = tuple(min_size(window_monitor(win)))
            if size != state['size']:
                state['size'] = size
                win.minsize(*size)
        except tk.TclError:
            pass

    def cancel():
        if state['job'] is not None:
            win.after_cancel(state['job'])
            state['job'] = None

    def on_configure(e):
        if e.widget is win:
            cancel()
            state['job'] = win.after(150, apply)

    def on_destroy(e):
        if e.widget is win:
            cancel()

    win.bind('<Configure>', on_configure, add='+')
    win.bind('<Destroy>', on_destroy, add='+')
    apply()


# ── Popups open on the active monitor ──────────────────────────────────────
# Every new window (dialogs, popups, the main window at start) opens on the
# monitor the user is working on: the one under the pointer, which is where they
# last clicked (a menu row, a button, the app launcher). install_active_monitor_
# placement() wraps tk.Toplevel so each new one is held back (withdrawn) until
# its content is built, then placed there and shown — no jump between monitors.
#   • A position the window asked for (centred over its parent, or remembered
#     from last time) is kept when it already lies on that monitor; otherwise
#     the window is centred on it. Sizes are kept, shrunk only to fit.
#   • Borderless windows (tooltips, dropdown lists) place themselves next to
#     what they belong to, and are left alone.
_GEOM_RE = re.compile(r'^(?:(\d+)x(\d+))?(?:([+-]-?\d+)([+-]-?\d+))?$')


def active_monitor(widget):
    """The monitor (x, y, w, h) the user is working on: the one under the pointer."""
    try:
        px, py = widget.winfo_pointerxy()
    except tk.TclError:
        px = py = 0
    if px < 0 or py < 0:                      # pointer on another X screen
        px = py = 0
    return monitor_at(widget, px, py)


def fit_on_monitor(monitor, w, h, x=None, y=None):
    """(w, h, x, y) for a w×h window on `monitor`: the size shrunk to fit it, the
    position kept when the window's centre already lies on it (then nudged fully
    inside), else centred on it."""
    mx, my, mw, mh = monitor
    w, h = max(1, min(w, mw)), max(1, min(h, mh))
    inside = (x is not None and y is not None
              and mx <= x + w // 2 < mx + mw and my <= y + h // 2 < my + mh)
    if not inside:
        x, y = mx + (mw - w) // 2, my + (mh - h) // 2
    x = max(mx, min(x, mx + mw - w))
    y = max(my, min(y, my + mh - h))
    return w, h, x, y


def _parse_geometry(geom):
    """(w, h, x, y) from a 'WxH+X+Y' string; missing parts are None."""
    m = _GEOM_RE.match((geom or '').strip())
    if not m:
        return None, None, None, None
    return tuple(None if g is None else int(g[1:] if g[0] == '+' else g)
                 for g in m.groups())


def place_on_active_monitor(win, geom=None):
    """Put toplevel `win` on the active monitor. `geom` is the geometry it wants
    ('WxH+X+Y', any part optional; default: what it asked for itself while held
    back, else its current one). A size it asked for is applied; without one,
    only the position is set, so a window sized by its content can still grow."""
    try:
        win.update_idletasks()
        if geom is None:
            req = getattr(win, '_amp_req', None)
            geom = req if req is not None else (
                win.wm_geometry() if win.winfo_ismapped() else '')
        w, h, x, y = _parse_geometry(geom)
        sized = w is not None
        w, h, x, y = fit_on_monitor(active_monitor(win),
                                    w or win.winfo_reqwidth(),
                                    h or win.winfo_reqheight(), x, y)
        win.wm_geometry(('%dx%d' % (w, h) if sized else '') + '+%d+%d' % (x, y))
    except tk.TclError:
        pass


_TOPLEVEL_INIT = tk.Toplevel.__init__
_TOPLEVEL_WITHDRAW = tk.Wm.wm_withdraw
_TOPLEVEL_DEICONIFY = tk.Wm.wm_deiconify
_TOPLEVEL_GEOMETRY = tk.Wm.wm_geometry


def _amp_geometry(self, newGeometry=None):
    """While a window is held back, remember the size / position it asks for (an
    unmapped window reports 1x1+X+Y, losing the size) and merge them."""
    if newGeometry and getattr(self, '_amp_pending', False):
        w, h, x, y = _parse_geometry(newGeometry)
        ow, oh, ox, oy = _parse_geometry(getattr(self, '_amp_req', '') or '')
        w, h = (w, h) if w is not None else (ow, oh)
        x, y = (x, y) if x is not None else (ox, oy)
        self._amp_req = (('%dx%d' % (w, h) if w is not None else '')
                         + ('+%d+%d' % (x, y) if x is not None else ''))
    return _TOPLEVEL_GEOMETRY(self, newGeometry)


def _amp_show(win):
    """Place a held-back window on the active monitor and show it, unless its own
    code hid it on purpose (then its own deiconify shows it, placed then)."""
    if not getattr(win, '_amp_pending', False):
        return
    win._amp_pending = False
    try:
        if not win.winfo_exists():
            return
        if not win.wm_overrideredirect():
            place_on_active_monitor(win, getattr(win, '_amp_geom', None))
        if not getattr(win, '_amp_hidden', False):
            _TOPLEVEL_DEICONIFY(win)
    except tk.TclError:
        pass


def _amp_init(self, *args, **kw):
    _TOPLEVEL_INIT(self, *args, **kw)
    self._amp_pending = True
    self._amp_hidden = False
    try:
        _TOPLEVEL_WITHDRAW(self)              # built while hidden, shown placed
        # A timer, not after_idle: dialogs call update_idletasks() while building
        # themselves, which would run an idle callback before they set their size.
        self.after(0, _amp_show, self)
    except tk.TclError:
        self._amp_pending = False


def _amp_withdraw(self):
    if getattr(self, '_amp_pending', False):
        self._amp_hidden = True
    return _TOPLEVEL_WITHDRAW(self)


def _amp_deiconify(self):
    if getattr(self, '_amp_pending', False):
        self._amp_hidden = False
        _amp_show(self)                       # placed now, before it maps
        return ''
    return _TOPLEVEL_DEICONIFY(self)


def install_active_monitor_placement(install=True):
    """Make every tk.Toplevel created from now on open on the active monitor (see
    above). `install=False` undoes it."""
    if install:
        tk.Toplevel.__init__ = _amp_init
        tk.Toplevel.wm_withdraw = tk.Toplevel.withdraw = _amp_withdraw
        tk.Toplevel.wm_deiconify = tk.Toplevel.deiconify = _amp_deiconify
        tk.Toplevel.wm_geometry = tk.Toplevel.geometry = _amp_geometry
    else:
        tk.Toplevel.__init__ = _TOPLEVEL_INIT
        for name in ('wm_withdraw', 'withdraw', 'wm_deiconify', 'deiconify',
                     'wm_geometry', 'geometry'):
            tk.Toplevel.__dict__.get(name) and delattr(tk.Toplevel, name)


def lock_popup_size(win):
    """Make `win` a NON-resizable popup sized to fit its content. Deferred to
    after_idle so it runs once the subclass has laid out its widgets: user resizing
    is disabled and a minimum size equal to the natural requested size (the minimum
    that neither clips nor deforms any widget) is set. The window is not pinned with
    an explicit geometry, so it still auto-grows if its content later changes (e.g.
    a field appearing) — it just can't be dragged to a different size."""
    def _lock():
        if not win.winfo_exists():
            return
        try:
            win.update_idletasks()
            win.minsize(win.winfo_reqwidth(), win.winfo_reqheight())
            win.resizable(False, False)
        except tk.TclError:
            pass
    win.after_idle(_lock)


def remember_popup_geometry(win, key, default_size=None):
    """Make `win` fully resizable, restore its saved size + position (keyed by
    `key`) and persist them as they change. On first open (nothing saved) the
    window keeps whatever geometry it set itself, unless `default_size` (w, h) is
    given. The saved value is captured up-front so the dialog's own __init__
    geometry calls (which fire <Configure>) can't clobber it before we restore."""
    try:
        win.resizable(True, True)
    except tk.TclError:
        pass
    store = _popup_geom_store()
    saved = store.get(key)
    want = saved or ('%dx%d' % tuple(default_size) if default_size else None)
    # A window still held back by install_active_monitor_placement is placed
    # with this geometry, moved onto the active monitor when it was elsewhere.
    if want and getattr(win, '_amp_pending', False):
        win._amp_geom = want

    def restore():
        if not win.winfo_exists() or not want:
            return
        if getattr(win, '_amp_geom', None) == want:
            return                            # already placed with it
        place_on_active_monitor(win, want)

    # Defer so this wins over geometry the dialog sets in its own __init__.
    win.after_idle(restore)

    def save(_e=None):
        if _e is not None and getattr(_e, 'widget', None) is not win:
            return
        if not win.winfo_exists():
            return
        try:
            store[key] = win.geometry()
        except tk.TclError:
            pass

    def on_destroy(e):
        if getattr(e, 'widget', None) is win:
            save()
            _popup_geom_flush()

    win.bind('<Configure>', save, add='+')
    win.bind('<Destroy>', on_destroy, add='+')


def arm_menu_autoclose(menu, owner, delay=170):
    """Make a posted menu tree behave like a proper hover-driven menu:
      • hovering a suboption opens its submenu (native Tk — left untouched);
      • moving the pointer back onto a parent menu closes the submenu(s) below it;
      • the whole tree closes only once the pointer is outside EVERY menu box.
    `menu` is the top menu; `owner` is any live widget (for `.after` / pointer
    queries). The close-all decision is geometry-based (it checks where the pointer
    actually is), so crossing the gap between two adjacent menu boxes never
    dismisses the tree by mistake — the flaw of a pure <Enter>/<Leave> race."""
    # Map the whole tree: each menu -> its direct cascade-child menus.
    children = {}

    def collect(m):
        if m in children:
            return
        kids = []
        children[m] = kids
        try:
            end = m.index('end')
        except tk.TclError:
            end = None
        for i in range(0, (end + 1) if end is not None else 0):
            try:
                if m.type(i) == 'cascade':
                    sub = m.nametowidget(m.entrycget(i, 'menu'))
                    kids.append(sub)
                    collect(sub)
            except (tk.TclError, KeyError):
                continue

    collect(menu)
    all_menus = list(children)
    state = {'after': None}

    def cancel():
        if state['after'] is not None:
            try:
                owner.after_cancel(state['after'])
            except Exception:
                pass
            state['after'] = None

    def unpost(m):
        try:
            m.unpost()
        except tk.TclError:
            pass

    def descendants(m):
        out, stack = [], list(children.get(m, ()))
        while stack:
            d = stack.pop()
            out.append(d)
            stack.extend(children.get(d, ()))
        return out

    def pointer_outside_all():
        try:
            px, py = owner.winfo_pointerx(), owner.winfo_pointery()
        except tk.TclError:
            return False
        for m in all_menus:
            try:
                if not m.winfo_ismapped():
                    continue
                x, y = m.winfo_rootx(), m.winfo_rooty()
                if (x <= px < x + m.winfo_width()
                        and y <= py < y + m.winfo_height()):
                    return False
            except tk.TclError:
                continue
        return True

    def check_close_all():
        state['after'] = None
        if not pointer_outside_all():
            return
        # tk::MenuUnpost dismisses (and clears Priv(postedMb) for) a menubutton
        # menu so it reopens cleanly; the explicit unposts cover tk_popup menus.
        try:
            owner.tk.call('tk::MenuUnpost', '')
        except tk.TclError:
            pass
        for m in all_menus:
            unpost(m)

    def on_leave(_e=None):
        cancel()
        try:
            state['after'] = owner.after(delay, check_close_all)
        except Exception:
            pass

    def on_enter(m):
        # Back on a parent menu → close whatever was opened below it. Tk reposts a
        # child if the pointer then rests on its cascade entry, so this only prunes
        # the levels you've actually stepped back out of.
        cancel()
        for d in descendants(m):
            if d.winfo_ismapped():
                unpost(d)

    def on_motion(m):
        # Open a suboption's submenu the instant the pointer rests on it (no wait),
        # so hovering an entry-with-suboptions automatically reveals them.
        # postcascade has no tkinter method — call the Tcl command directly.
        try:
            if m.type('active') == 'cascade':
                m.tk.call(str(m), 'postcascade', 'active')
        except tk.TclError:
            pass

    for m in all_menus:
        # Bind each menu once even if it is reachable from several trees (e.g. the
        # graph's _options_menu is reused inside its right-click menu) so handlers
        # don't pile up across re-opens.
        if getattr(m, '_autoclose_bound', False):
            continue
        m._autoclose_bound = True
        m.bind('<Enter>', lambda _e, mm=m: on_enter(mm), add='+')
        m.bind('<Leave>', on_leave, add='+')
        m.bind('<Motion>', lambda _e, mm=m: on_motion(mm), add='+')


# ── hover help tooltips ───────────────────────────────────────────────
# A short, menu-styled help text (same raised-gray look as the right-click
# menus — NOT the old white note box) that appears when the pointer rests on a
# widget. One is shown app-wide at a time. Honours the Interface ▸ 'Show help
# tooltips' setting. attach_tooltip(widget, text) wires one up; `text` is a
# string or a callable returning one (for dynamic notes, e.g. a body box's).
_tooltip_win = None


def _tooltips_enabled():
    fn = globals().get('get_show_tooltips')
    try:
        return bool(fn()) if fn else True
    except Exception:
        return True


class _Tooltip:
    """Rest-to-show help tooltip on one widget (see attach_tooltip)."""

    DELAY_MS = 600

    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.job = None
        self.win = None
        widget.bind('<Enter>', self._arm, add='+')
        widget.bind('<Motion>', self._arm, add='+')
        for seq in ('<Leave>', '<ButtonPress>', '<KeyPress>'):
            widget.bind(seq, self._hide, add='+')
        widget.bind('<Destroy>', lambda e=None: (e is None or e.widget is
                    self.widget) and self._hide(), add='+')

    def _resolve(self):
        t = self.text
        try:
            t = t() if callable(t) else t
        except Exception:
            t = ''
        return (t or '').strip()

    def _arm(self, _e=None):
        # Cancel any pending show and reschedule, so the tip appears only once the
        # pointer has RESTED for DELAY_MS; while one is already shown, keep it.
        self._cancel_job()
        if self.win is not None:
            return
        if not _tooltips_enabled() or not self._resolve():
            return
        try:
            self.job = self.widget.after(self.DELAY_MS, self._show)
        except tk.TclError:
            self.job = None

    def _cancel_job(self):
        if self.job is not None:
            try:
                self.widget.after_cancel(self.job)
            except Exception:
                pass
            self.job = None

    def _show(self):
        global _tooltip_win
        self.job = None
        msg = self._resolve()
        if not msg or not _tooltips_enabled():
            return
        if _tooltip_win is not None:                 # only one tip at a time
            try:
                _tooltip_win.destroy()
            except Exception:
                pass
            _tooltip_win = None
        try:
            w = self.win = tk.Toplevel(self.widget, bg=C['btn'])
            _tooltip_win = w
            w.withdraw()
            w.wm_overrideredirect(True)
            frame = tk.Frame(w, bg=C['btn'], relief='raised', bd=2)
            frame.pack()
            tk.Label(frame, text=msg, bg=C['btn'], fg=C['black'], font=C['font'],
                     justify='left', padx=5, pady=2).pack()
            w.update_idletasks()
            # Just below-right of the pointer, nudged back on-screen if needed.
            x = self.widget.winfo_pointerx() + 12
            y = self.widget.winfo_pointery() + 18
            sw = w.winfo_screenwidth()
            x = min(x, sw - w.winfo_reqwidth() - 2)
            w.wm_geometry('+%d+%d' % (max(x, 0), max(y, 0)))
            w.deiconify()
        except tk.TclError:
            self.win = None

    def _hide(self, _e=None):
        global _tooltip_win
        self._cancel_job()
        if self.win is not None:
            try:
                self.win.destroy()
            except tk.TclError:
                pass
            if _tooltip_win is self.win:
                _tooltip_win = None
            self.win = None


# Widget classes the user types into.
_FIELD_CLASSES = ('Text', 'Entry', 'Spinbox', 'TEntry', 'TSpinbox', 'TCombobox')


def deselect_field(widget):
    """Deselect a text box / line: no highlight, no blinking caret and no typing
    until the user selects it again. Focus is parked on its window."""
    try:
        if widget.winfo_class() == 'Text':
            widget.tag_remove('sel', '1.0', 'end')
        else:
            widget.selection_clear()
    except (tk.TclError, AttributeError):
        pass
    try:
        widget.winfo_toplevel().focus_set()
    except tk.TclError:
        pass


def install_escape_deselect(widget):
    """Esc in ANY text box / line deselects it (class-level, so it covers every
    box however it was built). The key stops there, so in a popup that closes on
    Esc the first press leaves the field and the next one closes it. Windows with
    `_esc_passthrough` set keep their own Esc action too: tables that clear on
    Esc, and one-field prompts where Esc = Cancel. Safe to call repeatedly."""
    def on_escape(ev):
        w = ev.widget
        try:
            passthrough = getattr(w.winfo_toplevel(), '_esc_passthrough', False)
        except (tk.TclError, AttributeError):
            return None
        deselect_field(w)
        return None if passthrough else 'break'
    for cls in _FIELD_CLASSES:
        widget.bind_class(cls, '<Escape>', on_escape)


def bind_escape_deselect(tree, window=None, on_clear=None):
    """Esc anywhere in `tree`'s window (default its toplevel) clears the
    table's selection — every selected row, and the keyboard focus row — so
    the next action starts from nothing selected. `on_clear`, if given, runs
    right after (like the Node Inspector's on_deselect) so detail panes bound
    to the selection — the request/response boxes — are blanked too; we call it
    explicitly rather than trusting the <<TreeviewSelect>> that selection_remove
    emits, which some ttk builds coalesce or skip. Returns the handler."""
    window = window or tree.winfo_toplevel()

    def clear(_e=None):
        try:
            sel = tree.selection()
            if sel:
                tree.selection_remove(*sel)
            tree.focus('')
        except tk.TclError:
            pass
        if on_clear is not None:
            try:
                on_clear()
            except tk.TclError:
                pass

    def bind_boxes(w):
        # Read-only text boxes swallow keys (a <Key> binding that breaks), so
        # Esc pressed in one would never reach the window's binding: give each
        # text box / field its own <Escape> (more specific, so it runs instead).
        try:
            for child in w.winfo_children():
                if child.winfo_class() in _FIELD_CLASSES and \
                        child.winfo_toplevel() is window:
                    child.bind('<Escape>', clear, add='+')
                bind_boxes(child)
        except tk.TclError:
            pass
    window.bind('<Escape>', clear, add='+')
    window._esc_passthrough = True    # Esc in a field clears the table as well
    # after the window has built the rest of its boxes — a timer, not
    # after_idle: dialogs call update_idletasks() while still building
    window.after(50, lambda: bind_boxes(window))
    return clear


def bind_listbox_escape_deselect(lb):
    """Esc clears a tk.Listbox's selection (every selected row) when the list
    has keyboard focus. The Treeview bind_escape_deselect above owns its whole
    dialog's <Escape>; a list table that shares a window with other panels
    (e.g. the Node Inspector's attack-surface list) can't, so this binds the
    widget itself. Fires <<ListboxSelect>> after clearing — the Listbox analog
    of the <<TreeviewSelect>> that selection_remove emits — so any dependent UI
    refreshes. Returns the handler."""
    def clear(_e=None):
        try:
            if lb.curselection():
                lb.selection_clear(0, 'end')
                lb.event_generate('<<ListboxSelect>>')
        except tk.TclError:
            pass
    lb.bind('<Escape>', clear, add='+')
    return clear


def attach_tooltip(widget, text):
    """Show a short, menu-styled help tooltip when the pointer rests on `widget`.
    `text` is a string or a callable returning one (an empty result shows
    nothing). Returns the _Tooltip (or None for a missing widget). Honours the
    Interface ▸ 'Show help tooltips' setting."""
    if widget is None:
        return None
    return _Tooltip(widget, text)


# ── universal Copy / Paste for every text box & entry ─────────────────
def _clip_is_entry(w):
    """Whether `w` behaves like a single-line Entry (vs a multi-line Text)."""
    try:
        return w.winfo_class() == 'Entry' or isinstance(w, tk.Entry)
    except tk.TclError:
        return isinstance(w, tk.Entry)


def clip_copy(w):
    """Copy to the clipboard: the highlighted selection if there is one, else the
    box's ENTIRE contents. Works for both Entry and Text widgets."""
    try:
        if _clip_is_entry(w):
            if w.selection_present():
                text = w.get()[w.index('sel.first'):w.index('sel.last')]
            else:
                text = w.get()
        else:
            try:
                text = w.get('sel.first', 'sel.last')
            except tk.TclError:
                text = w.get('1.0', 'end-1c')
        w.clipboard_clear()
        w.clipboard_append(text)
    except tk.TclError:
        pass
    return 'break'


def clip_paste(w):
    """Paste the clipboard at the cursor, OVERWRITING the highlighted selection
    when one exists. No-op on read-only boxes (Text95 marks itself `_readonly`)."""
    if getattr(w, '_readonly', False):
        return 'break'
    try:
        data = w.clipboard_get()
    except tk.TclError:
        return 'break'
    try:
        # Replace the highlighted selection (if any): remember where it started,
        # delete it, and insert the clipboard there — otherwise insert at the
        # cursor. Both widget kinds accept the 'sel.first'/'sel.last' indices.
        if _clip_is_entry(w):
            if w.selection_present():
                idx = w.index('sel.first')
                w.delete('sel.first', 'sel.last')
            else:
                idx = w.index('insert')
            w.insert(idx, data)
            w.icursor(idx + len(data))
        else:
            try:
                idx = w.index('sel.first')
                w.delete('sel.first', 'sel.last')
            except tk.TclError:
                idx = w.index('insert')
            w.insert(idx, data)
            w.mark_set('insert', f'{idx} + {len(data)} chars')
    except tk.TclError:
        pass
    return 'break'


def _is_text_widget(w):
    """Whether `w` is a text box / entry that should carry Copy / Paste."""
    try:
        return w.winfo_class() in ('Text', 'Entry')
    except tk.TclError:
        return False


# The text box of the current right-click, handed to the styled menu that is
# about to open so it can add Copy / Paste rows for exactly that box. Consumed
# (cleared) the moment a menu reads it, so it never leaks onto an unrelated menu.
_clip_rc_widget = None


def set_rc_clip_widget(w):
    """Record the text box a right-click landed on (or None for a non-text target),
    for the styled menu that is about to open."""
    global _clip_rc_widget
    _clip_rc_widget = w if (w is not None and _is_text_widget(w)) else None


def take_rc_clip_widget():
    """Return the pending right-click text box and clear it (consume-once)."""
    global _clip_rc_widget
    w = _clip_rc_widget
    _clip_rc_widget = None
    try:
        if w is not None and w.winfo_exists():
            return w
    except tk.TclError:
        pass
    return None


def _clip_standalone_popup(ev):
    """Right-click on a bare text box / entry that carries no panel Options menu:
    open the same styled (scroll_pick) popup as everywhere else, holding just the
    Copy / Paste rows."""
    w = ev.widget
    try:
        w.focus_set()
    except tk.TclError:
        pass
    rows = clipboard_items(w)
    texts = [t for t, _c in rows]
    div_idxs = {i for i, (_t, c) in enumerate(rows) if c is None}

    def pick(v):
        i = texts.index(v)
        c = rows[i][1]
        if c:
            c()
    scroll_pick(w, texts, pick, height=len(texts),
                at=(ev.x_root, ev.y_root), divider_idxs=div_idxs)
    return 'break'


_CLIP_BINDINGS_DONE = False


def install_clipboard_bindings(widget):
    """Install Copy/Paste on EVERY Text and Entry in the app, once, via class-level
    bindings so it reaches every box regardless of how it was built:
      • Ctrl-C / <<Copy>>  → copy selection, or the whole box when nothing is
        highlighted (replaces Tk's selection-only default).
      • Ctrl-V / <<Paste>> → paste at the cursor, overwriting any selection.
      • Right-click        → the styled Copy / Paste popup, but only for boxes
        that don't already carry a panel's Options menu on <Button-3> (those get
        Copy / Paste folded into that menu instead — see scroll_menu).
    Read-only Text95 keeps its own <<Paste>> 'break', so paste stays blocked there.
    `widget` is any live widget (used only to reach the shared interpreter)."""
    global _CLIP_BINDINGS_DONE
    if _CLIP_BINDINGS_DONE:
        return
    for cls in ('Text', 'Entry'):
        # Replace (not add) the clipboard virtual events so Tk's defaults don't
        # also fire — a second default paste would double-insert.
        widget.bind_class(cls, '<<Copy>>', lambda e: clip_copy(e.widget))
        widget.bind_class(cls, '<<Paste>>', lambda e: clip_paste(e.widget))
        # Standalone fallback: only fires where no instance-level <Button-3> took
        # it first (panels bind their Options menu there, which keeps priority and
        # gets Copy / Paste folded in by scroll_menu).
        widget.bind_class(cls, '<Button-3>', _clip_standalone_popup, add='+')
    _CLIP_BINDINGS_DONE = True


# ── Right-click selects like a left-click ────────────────────────────────────
# Every table (ttk.Treeview) and list (tk.Listbox) gets a bind tag placed BEFORE
# its own, so a right-click on a row that isn't selected selects it first (the
# same selection + <<…Select>> event a left-click gives) and only then does the
# widget's own right-click menu open — its rows then act on the clicked item.
# A right-click on a row that is already selected keeps the whole selection
# (a multi-selection stays intact). Dropdown menus (borderless popups) are
# left alone.
_RC_SELECT_TAG = 'MMRightClickSelect'
_rc_select_bound = set()


def _rc_select(ev):
    w = ev.widget
    try:
        if w.winfo_toplevel().wm_overrideredirect():
            return None                       # a dropdown's own list
        if w.winfo_class() == 'Treeview':
            if str(w.cget('selectmode')) == 'none':
                return None
            iid = w.identify_row(ev.y)
            if iid and iid not in w.selection():
                w.selection_set(iid)          # fires <<TreeviewSelect>> itself
                w.focus(iid)
        else:
            if str(w.cget('state')) == 'disabled' or not w.size():
                return None
            i = w.nearest(ev.y)
            box = w.bbox(i)
            if not box or not (box[1] <= ev.y < box[1] + box[3]):
                return None                   # below the last row
            if i not in w.curselection():
                w.selection_clear(0, 'end')
                w.selection_set(i)
                w.activate(i)
                w.see(i)
                w.event_generate('<<ListboxSelect>>')
    except tk.TclError:
        pass
    return None


def install_rightclick_select(w):
    """Give widget `w` the right-click-selects bind tag (idempotent)."""
    try:
        key = id(w.tk)
        if key not in _rc_select_bound:
            w.bind_class(_RC_SELECT_TAG, '<ButtonPress-3>', _rc_select)
            _rc_select_bound.add(key)
        tags = w.bindtags()
        if _RC_SELECT_TAG not in tags:
            w.bindtags((_RC_SELECT_TAG,) + tuple(tags))
    except tk.TclError:
        pass


def _rc_wrap_init(cls):
    orig = cls.__init__
    if getattr(orig, '_mm_rc_select', False):
        return

    def __init__(self, *a, **kw):
        orig(self, *a, **kw)
        install_rightclick_select(self)
    __init__._mm_rc_select = True
    cls.__init__ = __init__


_rc_wrap_init(ttk.Treeview)
_rc_wrap_init(tk.Listbox)


def bind_rightclick_menu(root, opener):
    """Right-click ANYWHERE inside `root` (and its current descendants) opens the
    Options dropdown at the cursor. `opener` is either an `opener(x_root, y_root)`
    callable (e.g. a scroll_menu button's `.open_menu`) or a `tk.Menu` to tk_popup.
    Widgets that already have their own <Button-3> handler (e.g. a tree's context
    menu) are left alone so this doesn't clobber them. When the click lands on a
    text box / entry, that box is handed to the menu (via set_rc_clip_widget) so
    scroll_menu folds Copy / Paste rows for it into the SAME styled menu."""
    def post(ev):
        set_rc_clip_widget(ev.widget)
        if callable(opener):
            opener(ev.x_root, ev.y_root)
            return 'break'
        if opener is None:
            return None
        try:
            opener.tk_popup(ev.x_root, ev.y_root)
        finally:
            try:
                opener.grab_release()
            except tk.TclError:
                pass
        return 'break'

    def walk(w):
        try:
            if not w.bind('<Button-3>'):
                w.bind('<Button-3>', post, add='+')
        except tk.TclError:
            pass
        for c in w.winfo_children():
            walk(c)

    walk(root)




# ─────────────────────────────────────────────
# WebSocket frame editor (feature #1 — live-frame interception). The controller
# per-frame gate and the ProxyPanel WS display mode live in proxy.py (backend)
# and COMPOSE this widget; it carries no buttons. The payload<->display
# conversions are standalone PURE functions so QA can round-trip the hex / UTF-8
# encoding without a live GUI.
# ─────────────────────────────────────────────

# opcode -> palette key of the banner accent: text green, binary purple; control
# frames grey.
_WS_OPCODE_COLOR = {0x1: 'node_shell', 0x2: 'node_api'}


def ws_payload_to_display(payload, is_binary):
    """bytes -> editor text. Binary frame: space-separated lowercase hex bytes.
    Text frame: UTF-8 (lossy on invalid bytes, which text frames never contain).
    Pure."""
    data = payload or b''
    if is_binary:
        return ' '.join('%02x' % b for b in data)
    return data.decode('utf-8', 'replace')


def ws_display_to_payload(text, is_binary):
    """Editor text -> bytes. Binary frame: parse hex, tolerant of whitespace,
    newlines and 0x prefixes (an odd trailing nibble is dropped). Text frame:
    UTF-8 encode. Pure; the inverse of ws_payload_to_display for valid input."""
    if is_binary:
        compact = re.sub(r'(?i)0x|[^0-9a-f]', '', text or '')
        if len(compact) % 2:
            compact = compact[:-1]
        return bytes.fromhex(compact)
    return (text or '').encode('utf-8')


def ws_frame_banner(frame):
    """Pure one-line banner for a WS frame dict: direction, opcode (name + hex),
    byte length and FIN/continuation."""
    frame = frame or {}
    arrow = frame.get('direction') or ''
    dl = frame.get('dir_label') or ''
    oc = frame.get('opcode', 0)
    op = frame.get('opcode_name') or ('0x%x' % oc)
    ln = frame.get('length', 0)
    fin = frame.get('fin', True)
    return '%s  %s   ·   %s (0x%x)   ·   %d bytes   ·   %s' % (
        arrow, dl, op, oc, ln, 'FIN' if fin else 'cont')


class WSFrameEditor(tk.Frame):
    """Inline editor for ONE intercepted WebSocket frame: a direction/opcode/
    size/FIN banner over an editable payload box (text frame shown as UTF-8,
    binary frame as space-separated hex). No buttons — the ProxyPanel WS mode
    owns Forward/Drop and calls get_payload_bytes() to re-encode via
    ws_encode_frame.

    Expected `set_frame(frame)` dict (from proxy.py):
      direction, dir_label, opcode, opcode_name, is_binary, fin, length, url,
      and `payload` (bytes — the current frame body to prefill/edit)."""

    def __init__(self, parent, **kw):
        super().__init__(parent, bg=C['bg'], **kw)
        self._frame = None
        self._is_binary = False
        self.banner = tk.Label(self, text='', bg=C['bg'],
                               fg=C['black'], font=C['font_b'], anchor='w')
        self.banner.pack(fill='x', padx=2, pady=(2, 0))
        self.hint = tk.Label(self, text='', bg=C['bg'], fg=C['shadow'],
                             font=C['font'], anchor='w')
        self.hint.pack(fill='x', padx=2)
        box = tk.Frame(self, bg=C['bg'])
        box.pack(fill='both', expand=True, padx=2, pady=(2, 2))
        self.payload_txt = dual_scrollbars(EditText95(box, height=6))

    def set_frame(self, frame):
        """Load a frame dict and prefill the payload box for its kind."""
        self._frame = dict(frame or {})
        self._is_binary = bool(self._frame.get('is_binary'))
        self.banner.config(
            text=ws_frame_banner(self._frame),
            fg=C[_WS_OPCODE_COLOR.get(self._frame.get('opcode'), 'dark_shadow')])
        self.hint.config(text=('payload — hex (space-separated bytes)'
                               if self._is_binary else 'payload — UTF-8 text'))
        self.set_editable(True)
        self.payload_txt.set_content(
            ws_payload_to_display(self._frame.get('payload', b''),
                                  self._is_binary))

    def clear(self):
        """Reset to the empty state (no frame trapped)."""
        self._frame = None
        self._is_binary = False
        self.banner.config(text='', fg=C['black'])
        self.hint.config(text='')
        self.set_editable(True)
        self.payload_txt.set_content('')

    def set_editable(self, on):
        """Enable/disable editing (control frames are shown read-only)."""
        try:
            self.payload_txt.config(state=('normal' if on else 'disabled'))
        except tk.TclError:
            pass

    def is_binary(self):
        """True when the current frame is a binary (opcode 0x2) frame."""
        return self._is_binary

    def get_payload_bytes(self):
        """The (possibly edited) payload as bytes — hex-parsed for a binary
        frame, UTF-8-encoded for a text frame. 'end-1c' drops Tk's trailing
        newline so a text payload round-trips exactly."""
        return ws_display_to_payload(
            self.payload_txt.get('1.0', 'end-1c'), self._is_binary)


# ─────────────────────────────────────────────
# Options ▾ ▸ Search — the Search / Search all popup (replaces the inline bars)
# ─────────────────────────────────────────────
class EntrySearchController:
    """Search inside one text line (Entry): each match is selected in turn."""

    def __init__(self, entry):
        self._e = entry
        self._q = ''
        self._i = -1

    def _matches(self):
        q = self._q.lower()
        if not q:
            return []
        try:
            text = self._e.get().lower()
        except tk.TclError:
            return []
        out, pos = [], text.find(q)
        while pos != -1:
            out.append(pos)
            pos = text.find(q, pos + len(q))
        return out

    def _show(self, pos):
        try:
            self._e.selection_range(pos, pos + len(self._q))
            self._e.icursor(pos + len(self._q))
            self._e.xview(pos)
        except tk.TclError:
            pass

    def search(self, query):
        self._q = query or ''
        m = self._matches()
        self._i = 0 if m else -1
        if m:
            self._show(m[0])
        return len(m)

    def step(self, delta):
        m = self._matches()
        if not m:
            self._i = -1
            return
        self._i = (self._i + delta) % len(m) if self._i >= 0 else 0
        self._show(m[self._i])

    def clear(self):
        self._q, self._i = '', -1
        try:
            self._e.selection_clear()
        except tk.TclError:
            pass


class RowsSearchController:
    """Search over the rows of a table / list (or the Site Structure tree):
    `rows()` gives the row ids searched (the selected ones for Search, all of
    them for Search all), `text(row)` a row's searchable text and `select(row)`
    selects + shows it (loading the detail boxes). With `text_ctl` (a
    TextSearchController over those boxes), ◀ ▶ walk every hit inside a row's
    boxes before moving to the next matching row; without it, one stop per row.
    The owner calls `rehighlight()` after it (re)loads the boxes."""

    def __init__(self, rows, text, select, text_ctl=None):
        self._rows, self._text, self._select = rows, text, select
        self._tc = text_ctl
        self._q = ''
        self._m = []            # matching rows
        self._ri = -1           # current row (index into _m)
        self._k = 0             # current hit inside the row's boxes (-1 = last)
        self._n = 0             # hits inside the current row's boxes

    def _find(self):
        q = self._q.lower()
        if not q:
            return []
        out = []
        for r in self._rows() or []:
            try:
                t = self._text(r)
            except Exception:
                continue
            if t and q in str(t).lower():
                out.append(r)
        return out

    def rehighlight(self):
        """Repaint the hits in the freshly loaded boxes, keeping the position."""
        if self._tc is None or self._ri < 0:
            return
        if not self._q:
            self._tc.clear()
            return
        self._n = self._tc.search(self._q)
        if self._k < 0:
            self._k = max(self._n - 1, 0)
        self._k = min(self._k, max(self._n - 1, 0))
        if self._k:
            self._tc.step(self._k)

    def _land(self, k):
        self._k = k
        try:
            self._select(self._m[self._ri])
        except Exception:
            pass
        self.rehighlight()

    def search(self, query):
        self._q = query or ''
        self._m = self._find()
        if not self._m:
            self._ri = -1
            if self._tc is not None:
                self._tc.clear()
            return 0
        self._ri = 0
        self._land(0)
        return len(self._m)

    def step(self, delta):
        if self._ri < 0 or not self._m:
            self.search(self._q)
            return
        if self._tc is not None and delta > 0 and self._k < self._n - 1:
            self._k += 1
            self._tc.step(1)
            return
        if self._tc is not None and delta < 0 and self._k > 0:
            self._k -= 1
            self._tc.step(-1)
            return
        self._m = self._find() or self._m
        self._ri = (self._ri + (1 if delta > 0 else -1)) % len(self._m)
        self._land(0 if delta > 0 else -1)

    def clear(self):
        self._q, self._m, self._ri, self._k, self._n = '', [], -1, 0, 0
        if self._tc is not None:
            self._tc.clear()


def tree_rows_spec(tree, text=None, select=None, load=None, text_ctl=None,
                   nested=False):
    """A table description for SearchHub: how to list, read and show `tree`'s
    rows. Defaults: rows' cell values, plain selection; `load(iid)` is called
    after selecting (to fill the detail boxes right away)."""
    def all_rows():
        if not nested:
            return list(tree.get_children(''))
        out = []

        def walk(p):
            for i in tree.get_children(p):
                out.append(i)
                walk(i)
        walk('')
        return out

    def cells(iid):
        vals = [tree.item(iid, 'text')] + list(tree.item(iid, 'values'))
        return '\n'.join(str(v) for v in vals)

    def default_select(iid):
        p = tree.parent(iid)
        while p:
            tree.item(p, open=True)
            p = tree.parent(p)
        tree.selection_set(iid)
        tree.focus(iid)
        tree.see(iid)

    def sel(iid):
        (select or default_select)(iid)
        if load is not None:
            load(iid)
    return {'all': all_rows, 'selected': lambda: list(tree.selection()),
            'text': (lambda i: cells(i) + '\n' + str(text(i) or '')) if text
            else cells,
            'select': sel, 'text_ctl': text_ctl}


def listbox_rows_spec(lb, reveal=None):
    """A table description for SearchHub over a tk.Listbox."""
    def sel(i):
        lb.selection_clear(0, 'end')
        lb.selection_set(i)
        lb.activate(i)
        lb.see(i)
        if reveal is not None:
            reveal(lb)
    return {'all': lambda: list(range(lb.size())),
            'selected': lambda: list(lb.curselection()),
            'text': lambda i: lb.get(i), 'select': sel, 'text_ctl': None}


_SEARCH_TEXT_CLASSES = ('Text',)
_SEARCH_LINE_CLASSES = ('Entry', 'TEntry')
_SEARCH_TABLE_CLASSES = ('Treeview', 'Listbox')


class SearchPopup(ModalToplevel):
    """The small non-blocking Search / Search all window: only a text line
    with ◀ ▶ steppers. Closing it (×, Esc) clears the highlights."""

    def __init__(self, owner, title, controller, on_close=None):
        top = owner.winfo_toplevel()
        super().__init__(top, modal=False, resizable=False, bg=C['bg'])
        self.title(title)
        try:
            self.transient(top)               # a tool window: stays above it
        except tk.TclError:
            pass
        self._on_close = on_close
        self.bar = SearchBar(self, controller, label=None, entry_width=32)
        self.bar.pack(fill='x', expand=True, padx=8, pady=8)
        self.entry = self.bar._ent
        self.protocol('WM_DELETE_WINDOW', self.close)
        self.bind('<Escape>', lambda _e: self.close())
        self._esc_passthrough = True
        self.update_idletasks()
        try:                                   # top-right corner of the owner
            x = top.winfo_rootx() + top.winfo_width() - self.winfo_reqwidth() - 24
            y = top.winfo_rooty() + 48
            self.geometry('+%d+%d' % (max(x, 0), max(y, 0)))
        except tk.TclError:
            pass
        self.after(30, self._focus)

    def _focus(self):
        try:
            self.lift()
            self.entry.focus_force()
        except tk.TclError:
            pass

    def close(self):
        try:
            self.bar.controller.clear()
        except Exception:
            pass
        if self._on_close is not None:
            self._on_close(self)
        try:
            self.destroy()
        except tk.TclError:
            pass


class SearchHub:
    """The Search section of one window's Options ▾ menu and the popup behind
    it. Both act on the window's ACTIVE widget — the one last clicked / focused:

      text box   Search: that box. Search all: its group (`groups`, e.g. a
                 request/response's headers + bodies), else the box alone.
      text line  that line, for both.
      table/list Search: the selected row(s). Search all: every row. A table
                 described in `tables` (widget → spec from tree_rows_spec /
                 listbox_rows_spec) searches its rows' full content and shows
                 the hits in its detail boxes; others search the cells.

    Nothing usable active → a warning to select something. `default` (a
    widget) is used when nothing in the window was active yet. One popup at a
    time per window. `reveal(widget)` raises a hidden tab holding a match."""

    def __init__(self, owner, groups=(), tables=None, default=None,
                 reveal=None):
        self.owner = owner
        self._reveal = reveal            # raises a box's tab on a match
        self._groups = groups
        self._table_specs = tables or {}
        self._default = default
        self._active = None
        self.popup = None
        try:
            top = owner.winfo_toplevel()
            for ev in ('<FocusIn>', '<ButtonPress-1>', '<ButtonPress-3>'):
                top.bind(ev, self._track, add='+')
        except (tk.TclError, AttributeError):
            pass

    # ── which widget is active ──
    def _inside(self, w):
        try:
            o = str(self.owner)
            p = str(w)
            return (p == o or p.startswith(o + '.')) and bool(w.winfo_exists())
        except (tk.TclError, AttributeError, KeyError):
            return False

    @staticmethod
    def _kind_of(w):
        try:
            cls = w.winfo_class()
        except tk.TclError:
            return None
        if cls in _SEARCH_TEXT_CLASSES:
            return 'text'
        if cls in _SEARCH_LINE_CLASSES:
            return 'line'
        if cls in _SEARCH_TABLE_CLASSES:
            return 'table'
        return None

    def _track(self, ev):
        w = getattr(ev, 'widget', None)
        if isinstance(w, str):
            return
        if w is not None and self._kind_of(w) and self._inside(w):
            self._active = w

    def active_widget(self):
        try:
            f = self.owner.focus_get()
        except (tk.TclError, KeyError):
            f = None
        for w in (f, self._active, self._default):
            if w is not None and self._kind_of(w) and self._inside(w):
                return w
        return None

    def _tables(self):
        t = self._table_specs
        t = t() if callable(t) else t
        return t or {}

    def _group_of(self, w):
        groups = self._groups() if callable(self._groups) else self._groups
        for g in groups or ():
            boxes = [b for b in (g() if callable(g) else g) if b is not None]
            if w in boxes:
                return boxes
        return [w]

    def controller_for(self, w, kind):
        """The controller Search ('one') / Search all ('all') uses for widget
        `w`, or a message saying what to select."""
        k = self._kind_of(w) if w is not None else None
        if k == 'text':
            boxes = [w] if kind == 'one' else self._group_of(w)
            return TextSearchController(lambda b=boxes: b,
                                        reveal=self._reveal), None
        if k == 'line':
            return EntrySearchController(w), None
        if k == 'table':
            spec = self._tables().get(w)
            if spec is None:
                spec = (tree_rows_spec(w, nested=True)
                        if w.winfo_class() == 'Treeview'
                        else listbox_rows_spec(w))
            if kind == 'one':
                picked = list(spec['selected']())
                if not picked:
                    return None, ('Select one or more rows first — Search looks '
                                  'only inside the selected rows (Search all '
                                  'covers the whole table).')
                rows = lambda: picked
            else:
                rows = spec['all']
            return RowsSearchController(rows, spec['text'], spec['select'],
                                        spec.get('text_ctl')), None
        return None, ('Click the table row(s), text box or text field to '
                      'search first, then choose Search again.')

    def rows(self):
        """The Options ▾ rows: a Search section with Search · Search all."""
        return [(divider('Search'), None),
                ('Search', lambda: self.open('one')),
                ('Search all', lambda: self.open('all'))]

    def open(self, kind='one'):
        ctl, why = self.controller_for(self.active_widget(), kind)
        if ctl is None:
            messagebox.showinfo('Search', why, parent=self.owner.winfo_toplevel())
            return None
        if self.popup is not None:
            try:
                self.popup.close()
            except tk.TclError:
                pass
        self.popup = SearchPopup(self.owner,
                                 'Search' if kind == 'one' else 'Search all',
                                 ctl, on_close=self._closed)
        return self.popup

    def _closed(self, p):
        if self.popup is p:
            self.popup = None

    def _ctl(self):
        p = self.popup
        try:
            if p is not None and p.winfo_exists():
                return p.bar.controller
        except tk.TclError:
            pass
        return None

    def refresh(self):
        """Re-resolve an open popup's query (after the content changed)."""
        p = self.popup
        if p is not None and self._ctl() is not None:
            p.bar.refresh()

    def rehighlight(self):
        """The owner (re)loaded its detail boxes: repaint the current hits."""
        ctl = self._ctl()
        fn = getattr(ctl, 'rehighlight', None)
        if fn is not None:
            try:
                fn()
            except Exception:
                pass

    def close(self):
        if self.popup is not None:
            self.popup.close()
