# ── mitmagick/filepicker.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, Btn, ModalToplevel, …)
# are already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# MitMagick file picker — replaces Tk's built-in file dialog everywhere.
#
# Every `filedialog.askopenfilename / askopenfilenames / asksaveasfilename /
# askdirectory` call in the app opens this window instead (patched once, below),
# with the same arguments and the same return values ('' / () on Cancel):
#
#   ◀ ▲  [ / ][ home ][ kali ][ Desktop ]       Filter: [      ] [Options ▾]
#   ┌ Places ──────┐┌ Name ─────────── Size ── Modified ┐┌ Preview ───────────┐
#   │ — Default —  ││ wordlists/                         ││ admin              │
#   │ Home         ││ common.txt        4.6 KB  2026-…   ││ login              │
#   │ …            ││                                    ││ root               │
#   │ — Wordlists —│└────────────────────────────────────┘└────────────────────┘
#   File name: [                                      ] [ Open ] [Cancel]
#
# Places are the user's own, in categories (Options ▾ ▸ Manage places ▸ Edit /
# Create / Delete); Options ▾ ▸ Search finds a file or folder by name anywhere
# on the filesystem.
#
# Only files matching the caller's `filetypes` are listed (any of them — a type
# list with 'All files' lists everything).
# Hidden (dot-prefixed) files and folders are never listed — the same rule the
# Tk dialog patch in deps.py enforced (a typed path still opens).
# ─────────────────────────────────────────────
import fnmatch as _fnmatch
from collections import deque
import gzip as _gzip
import json as _json

FILEPICK_PREVIEW_LINES = 60          # lines shown in the preview pane
FILEPICK_PREVIEW_BYTES = 64 * 1024   # never read more than this for the preview

# Kali / common wordlist folders, offered under "Wordlists" when they exist.
FILEPICK_WORDLIST_DIRS = (
    '/usr/share/wordlists', '/usr/share/seclists', '/usr/share/dirb/wordlists',
    '/usr/share/dirbuster/wordlists', '/usr/share/wfuzz/wordlist',
    '/usr/share/metasploit-framework/data/wordlists',
)

_filepick_last_dir = None            # the folder the last picker ended in


def filepick_parse_filetypes(filetypes):
    """Tk `filetypes` → [(label, [patterns])]. A pattern list may be a string of
    space-separated globs or a tuple. Empty → one 'All files' entry."""
    out = []
    for ft in filetypes or ():
        try:
            label, pats = ft[0], ft[1]
        except (IndexError, TypeError):
            dbg('skipping malformed filetype spec', cat='filepicker')
            continue
        if isinstance(pats, str):
            pats = pats.split()
        pats = [p for p in pats if p] or ['*']
        out.append((str(label), list(pats)))
    return out or [('All files', ['*'])]


def filepick_match(name, patterns):
    """Whether file `name` matches any glob in `patterns` (case-insensitive;
    '*' and '*.*' match every file, extension-less ones too)."""
    low = name.lower()
    for p in patterns:
        if p in ('*', '*.*'):
            return True
        if _fnmatch.fnmatchcase(low, p.lower()):
            return True
    return False


def filepick_list_dir(path, patterns=('*',), dirs_only=False, query=''):
    """The entries of folder `path` as dicts {name, path, is_dir, size, mtime},
    folders first, each group by name. Hidden (dot) entries are skipped; files
    must match `patterns`; `query` keeps names containing it (case-insensitive).
    Raises OSError when the folder can't be read."""
    q = (query or '').lower()
    rows = []
    with os.scandir(path) as it:
        for e in it:
            if e.name.startswith('.'):
                continue
            if q and q not in e.name.lower():
                continue
            try:
                is_dir = e.is_dir()          # follows symlinks
            except OSError:
                is_dir = False
            if dirs_only and not is_dir:
                continue
            if not is_dir and not filepick_match(e.name, patterns):
                continue
            try:
                st = e.stat()
                size, mtime = (None if is_dir else st.st_size), st.st_mtime
            except OSError:                  # broken symlink
                size, mtime = None, None
            rows.append({'name': e.name, 'path': os.path.join(path, e.name),
                         'is_dir': is_dir, 'size': size, 'mtime': mtime})
    rows.sort(key=lambda r: (not r['is_dir'], r['name'].lower()))
    return rows


def filepick_size(n):
    """Human size: '812 B', '4.6 KB', '13.4 MB', '1.2 GB'; '' for None."""
    if n is None:
        return ''
    for unit in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return ('%d %s' % (n, unit)) if unit == 'B' else ('%.1f %s' % (n, unit))
        n /= 1024.0


def filepick_mtime(t):
    """'2026-12-02 14:05' for a timestamp; '' for None."""
    if t is None:
        return ''
    try:
        return datetime.fromtimestamp(t).strftime('%Y-%m-%d %H:%M')
    except (OverflowError, OSError, ValueError):
        return ''


def filepick_preview(path, max_lines=FILEPICK_PREVIEW_LINES,
                     max_bytes=FILEPICK_PREVIEW_BYTES):
    """(text, kind) for the preview pane: the first `max_lines` lines of a text
    file (a .gz is read decompressed), kind 'text'; or a note with kind 'binary'
    / 'error'. Reads at most `max_bytes`."""
    try:
        opener = _gzip.open if path.lower().endswith('.gz') else open
        with opener(path, 'rb') as f:
            data = f.read(max_bytes)
    except OSError as e:
        dbg_warn('cannot read file for preview', cat='filepicker', err=e)
        return ('Cannot read this file: %s' % (e.strerror or e), 'error')
    if b'\x00' in data[:8192]:
        return ('(binary file — no preview)', 'binary')
    text = data.decode('utf-8', errors='replace')
    lines = text.splitlines()
    if len(data) >= max_bytes and lines and not text.endswith('\n'):
        lines = lines[:-1]                   # drop a line cut by the byte cap
    return ('\n'.join(lines[:max_lines]), 'text')


# ── Places (Options ▾ ▸ Manage places) ────────────────────────────────────
# Stored in settings.json under 'file_places' as a list of
# {'name', 'category', 'path'} ('~' kept unexpanded). Categories exist only
# through their places: naming a new one creates it, removing its last place
# removes it. 'Default' always lists first.
FILEPICK_PLACES_KEY = 'file_places'
FILEPICK_DEFAULT_CATEGORY = 'Default'

# MitMagick's own curated attack wordlists (built by build-attack-wordlists.py,
# bundled under mitmagick/wordlists/attacks/). They are offered as read-only
# Places sections in EVERY picker: one category per vulnerability class, one
# place per type, each pointing at a folder holding recon/enumeration/exploit
# lists. They are always injected at load time (so they survive the user adding
# their own places) and never persisted (so renaming/reorg never leaves stale
# entries, and the user cannot permanently delete them). See the folder's
# README.md for the taxonomy and sources.
FILEPICK_ATTACKS_PARTS = ('mitmagick', 'wordlists', 'attacks')


def filepick_attacks_root():
    """Absolute path to the bundled attack-wordlist tree (may not exist)."""
    try:
        return resource_path(*FILEPICK_ATTACKS_PARTS)
    except Exception:
        dbg_exc('resolving attack-wordlist root', cat='filepicker')
        return ''


def filepick_is_injected_place(place):
    """Whether `place` is one MitMagick injects (an attack wordlist): shown in
    every picker, but never written to the user's saved places."""
    return filepick_is_attack_place(place)


def filepick_attack_places():
    """The attack-wordlist Places, read from the tree's index.json: one place
    per type ({'name': type, 'category': class, 'path': type folder}), in the
    manifest's order. [] when the tree or its index is missing / unreadable."""
    root = filepick_attacks_root()
    if not root:
        return []
    out = []
    try:
        with open(os.path.join(root, 'index.json'), encoding='utf-8') as fh:
            data = _json.load(fh)
        for cls in (data.get('classes') or ()):
            cname = str(cls.get('name') or '').strip()
            if not cname:
                continue
            for typ in (cls.get('types') or ()):
                slug = str(typ.get('slug') or '').strip()
                name = str(typ.get('name') or '').strip()
                if not slug or not name:
                    continue
                path = os.path.join(root, *slug.split('/'))
                if os.path.isdir(path):
                    out.append({'name': name, 'category': cname, 'path': path})
    except Exception:
        dbg_exc('loading attack-wordlist places', cat='filepicker')
    dbg('attack places loaded', cat='filepicker', count=len(out))
    return out


def filepick_is_attack_place(place):
    """Whether `place` points inside the bundled attack tree (so it is injected,
    not user-owned, and must not be persisted)."""
    root = filepick_attacks_root()
    if not root or not isinstance(place, dict):
        return False
    try:
        path = os.path.abspath(os.path.expanduser(str(place.get('path') or '')))
        root = os.path.abspath(root)
        return path == root or path.startswith(root + os.sep)
    except Exception:
        dbg('attack-place path check failed', cat='filepicker')
        return False


def filepick_default_places():
    """The places a fresh install starts with: the Default category ('/', '~',
    ~/Documents, ~/Downloads, ~/Desktop) and, under 'Wordlists', every
    wordlist folder that exists on this machine."""
    out = [{'name': n, 'category': FILEPICK_DEFAULT_CATEGORY, 'path': p}
           for n, p in (('Filesystem', '/'), ('Home', '~/'),
                        ('Documents', '~/Documents'),
                        ('Downloads', '~/Downloads'),
                        ('Desktop', '~/Desktop'))]
    out += [{'name': os.path.basename(p.rstrip('/')) or p,
             'category': 'Wordlists', 'path': p}
            for p in FILEPICK_WORDLIST_DIRS if os.path.isdir(p)]
    return out


def filepick_clean_places(places):
    """Valid place dicts only (name + path set; blank category → Default)."""
    out = []
    for p in places or ():
        if not isinstance(p, dict):
            continue
        name = str(p.get('name') or '').strip()
        path = str(p.get('path') or '').strip()
        if not name or not path:
            continue
        cat = str(p.get('category') or '').strip() or FILEPICK_DEFAULT_CATEGORY
        out.append({'name': name, 'category': cat, 'path': path})
    return out


def filepick_load_places():
    """The places to show: the user's own (saved live settings first, else the
    settings file; the defaults when none were ever saved), with MitMagick's
    bundled attack-wordlist sections always appended so they appear in every
    picker. The attack sections are injected here, never stored (see
    filepick_save_places)."""
    live = _live_settings()
    try:
        src = live if live is not None else load_settings()
    except Exception:
        dbg_warn('reading file places from settings failed', cat='filepicker')
        src = {}
    got = src.get(FILEPICK_PLACES_KEY) if isinstance(src, dict) else None
    base = filepick_default_places() if got is None else filepick_clean_places(got)
    # Drop any stale injected places an older build may have persisted, then
    # inject the current attack wordlists fresh (after the user's own places).
    base = [p for p in base if not filepick_is_injected_place(p)]
    return base + filepick_attack_places()


def filepick_save_places(places):
    """Persist `places` (live app settings + the settings file). The injected
    attack-wordlist sections are stripped first, so they are never baked into
    the user's settings."""
    places = [p for p in filepick_clean_places(places)
              if not filepick_is_injected_place(p)]
    live = _live_settings()
    if live is not None:
        live[FILEPICK_PLACES_KEY] = places
    try:
        st = load_settings()
        st[FILEPICK_PLACES_KEY] = places
        save_settings(st)
    except Exception:
        dbg_exc('persisting file places to settings', cat='filepicker')
    dbg_info('file places saved', cat='filepicker', count=len(places))
    return places


def filepick_categories(places):
    """Category names in display order: Default first, then first-seen order."""
    cats = []
    for p in places:
        if p['category'] not in cats:
            cats.append(p['category'])
    if FILEPICK_DEFAULT_CATEGORY in cats:          # Default always leads
        cats.remove(FILEPICK_DEFAULT_CATEGORY)
        cats.insert(0, FILEPICK_DEFAULT_CATEGORY)
    return cats


def filepick_place_rows(places):
    """[(label, path, place index)] for the Places list: each category's
    heading row (path None) followed by its places (path '~'-expanded)."""
    rows = []
    for cat in filepick_categories(places):
        rows.append((cat, None, None))
        for i, p in enumerate(places):
            if p['category'] == cat:
                rows.append((p['name'], os.path.abspath(
                    os.path.expanduser(p['path'])), i))
    return rows


def filepick_place_label(p):
    """'Category ▸ Name' — how a place is named in the Edit / Delete picker."""
    return '%s ▸ %s' % (p['category'], p['name'])


# ── Options ▾ ▸ Search: find a file / folder anywhere on the filesystem ──────
FILEPICK_SEARCH_SKIP = ('/proc', '/sys', '/dev', '/run')
FILEPICK_SEARCH_LIMIT = 2000


def filepick_search_walk(query, roots, found, cancelled=lambda: False,
                         limit=FILEPICK_SEARCH_LIMIT):
    """Append to `found` every path under `roots` (walked breadth-first, in
    order, each folder once) whose name contains `query` (case-insensitive).
    Hidden (dot) entries and FILEPICK_SEARCH_SKIP are never entered; symlinked
    folders are not followed. Stops at `limit` hits or when `cancelled()`."""
    q = (query or '').lower()
    if not q:
        return found
    dbg_info('filesystem search', cat='filepicker', limit=limit)
    seen, queue = set(), deque()
    for r in roots:
        r = os.path.abspath(os.path.expanduser(r))
        if r not in seen:
            seen.add(r)
            queue.append(r)
    while queue:
        if cancelled() or len(found) >= limit:
            break
        d = queue.popleft()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError:
            continue
        for e in entries:
            if e.name.startswith('.'):
                continue
            if q in e.name.lower():
                found.append(e.path)
                if len(found) >= limit:
                    break
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if is_dir and e.path not in seen and \
                    e.path not in FILEPICK_SEARCH_SKIP:
                seen.add(e.path)
                queue.append(e.path)
    dbg('filesystem search done', cat='filepicker', found=len(found),
        capped=len(found) >= limit)
    return found


def filepick_path_parts(path):
    """[(label, path)] segments of absolute `path` for the clickable path bar:
    '/', then one per folder."""
    path = os.path.abspath(path)
    parts = [(os.sep, os.sep)]
    cur = os.sep
    for name in [p for p in path.split(os.sep) if p]:
        cur = os.path.join(cur, name)
        parts.append((name, cur))
    return parts


def filepick_save_target(folder, name, defaultextension=''):
    """Absolute path a Save picker returns for the typed `name` in `folder`:
    '~' expanded, relative names joined to `folder`, and `defaultextension`
    appended when the name has no extension (as Tk does)."""
    name = os.path.expanduser(name.strip())
    path = name if os.path.isabs(name) else os.path.join(folder, name)
    ext = defaultextension or ''
    if ext and not ext.startswith('.'):
        ext = '.' + ext
    if ext and not os.path.splitext(os.path.basename(path))[1]:
        path += ext
    return os.path.normpath(path)


class FilePickerDialog(ModalToplevel):
    """The MitMagick file picker (see the module comment). `mode` is 'open',
    'save' or 'dir'; `multiple` lets 'open' return several files. After the
    window closes, `result` holds the path (or a tuple with `multiple`), or None
    on Cancel."""

    _COLS = (('name', 'Name', 160), ('size', 'Size', 90),
             ('mtime', 'Modified', 140))
    _BTN_W = 8

    def __init__(self, parent, mode='open', title=None, initialdir=None,
                 initialfile='', filetypes=None, defaultextension='',
                 multiple=False, confirmoverwrite=True):
        super().__init__(parent, remember=False, bg=C['bg'])
        self.mode, self.multiple = mode, bool(multiple) and mode == 'open'
        self.defaultextension = defaultextension or ''
        self.confirmoverwrite = confirmoverwrite
        self.result = None
        self._history = []                    # folders for ◀ Back
        self._rows = {}                       # tree iid → row dict
        self._sort = ('name', False)          # (column, descending)
        self._hidden_cols = set()             # columns hidden via View ▸ Columns
        self.title(title or {'open': 'Open', 'save': 'Save as',
                             'dir': 'Choose folder'}[mode])
        self._types = filepick_parse_filetypes(filetypes)
        self._build()
        self.protocol('WM_DELETE_WINDOW', self._cancel)
        self.bind('<Escape>', lambda _e: self._cancel())
        self.bind('<Return>', lambda _e: self._accept())
        self.bind('<KP_Enter>', lambda _e: self._accept())
        self.bind('<Alt-Up>', lambda _e: self._go_up())
        self.bind('<Alt-Left>', lambda _e: self._go_back())
        self._esc_passthrough = True          # Esc in a field = Cancel too
        start = initialdir and os.path.expanduser(initialdir)
        if not (start and os.path.isdir(start)):
            start = _filepick_last_dir if (_filepick_last_dir and
                                           os.path.isdir(_filepick_last_dir)) \
                else os.path.expanduser('~')
        self._cwd = None
        self._load(os.path.abspath(start), remember=False)
        if initialfile:
            self.name_var.set(initialfile)
        remember_popup_geometry(self, 'FilePickerDialog',
                                default_size=(980, 560))

    # ── layout ──
    def _build(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        # Row 0: ◀ Back · ▲ Up · the clickable path bar · Filter
        nav = tk.Frame(self, bg=C['bg'])
        nav.grid(row=0, column=0, sticky='ew', padx=8, pady=(8, 4))
        self._back_btn = Btn(nav, text='◀', width=2, command=self._go_back)
        self._back_btn.pack(side='left')
        Btn(nav, text='▲', width=2, command=self._go_up).pack(
            side='left', padx=(4, 8))
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add('write', lambda *_a: self._refresh())
        # Options ▾ (rightmost): Manage places (Edit / Create / Delete) · Search.
        self._opt_btn = scroll_menu(nav, 'Options', self._opt_items, width=10)
        self._opt_btn.pack(side='right', padx=(6, 0))
        # Right-click anywhere in the picker opens this same Options menu (bound
        # on the window, so the path bar's rebuilt buttons are covered too).
        self.bind('<Button-3>', self._open_opt_at)
        fe = Entry95(nav, textvariable=self.filter_var, width=18)
        fe.pack(side='right')
        # Entry / Text carry a class-level <Button-3> clipboard popup (see
        # install_clipboard_bindings) that 'break's before this window-level
        # binding runs, so bind the Options menu on them instance-level — it
        # takes priority and keeps the right-click menu the same everywhere.
        fe.bind('<Button-3>', self._open_opt_at)
        tk.Label(nav, text='Filter:', bg=C['bg'], fg=C['black'],
                 font=C['font_b']).pack(side='right', padx=(8, 4))
        # Fixed height, no propagation: the bar takes the width left over and
        # never widens the window; deep paths drop leading folders behind '…'.
        self._pathbar = tk.Frame(nav, bg=C['bg'], height=1)
        self._pathbar.pack_propagate(False)
        self._pathbar.pack(side='left', fill='x', expand=True)
        self._pathbar.bind('<Configure>', self._fit_pathbar)

        # Row 1: Places | file list | Preview
        body = tk.Frame(self, bg=C['bg'])
        body.grid(row=1, column=0, sticky='nsew', padx=8)
        body.rowconfigure(0, weight=1)
        body.columnconfigure(1, weight=3)
        if self.mode != 'dir':
            body.columnconfigure(2, weight=2)

        pl = tk.Frame(body, bg=C['bg'])
        pl.grid(row=0, column=0, sticky='nsew', padx=(0, 6))
        pl.rowconfigure(1, weight=1)
        pl.columnconfigure(0, weight=1)
        tk.Label(pl, text='Places', bg=C['bg'], fg=C['black'],
                 font=C['font_b'], anchor='w').grid(row=0, column=0,
                                                    columnspan=2, sticky='w')
        self.places_lb = tk.Listbox(
            pl, width=22, activestyle='none', exportselection=False,
            selectmode='extended',            # Ctrl/Shift-click: several places
            bg=C['window'], fg=C['black'], font=C['font'], relief='sunken',
            bd=2, highlightthickness=0, selectbackground=C['sel_bg'],
            selectforeground=C['sel_fg'])
        self._fill_places()
        self.places_lb.grid(row=1, column=0, sticky='nsew')
        pl_vsb = tk.Scrollbar(pl, orient='vertical',
                              command=self.places_lb.yview)
        self.places_lb.config(yscrollcommand=pl_vsb.set)
        pl_vsb.grid(row=1, column=1, sticky='ns')
        pl_hsb = tk.Scrollbar(pl, orient='horizontal')
        self.places_lb.config(xscrollcommand=pl_hsb.set)
        hscroll_link(self.places_lb, pl_hsb)
        pl_hsb.grid(row=2, column=0, sticky='ew')
        self.places_lb.bind('<<ListboxSelect>>', self._on_place)

        lw = tk.Frame(body, bg=C['bg'])
        lw.grid(row=0, column=1, sticky='nsew')
        lw.rowconfigure(1, weight=1)
        lw.columnconfigure(0, weight=1)
        self._count_lbl = tk.Label(lw, text='', bg=C['bg'], fg=C['black'],
                                   font=C['font_b'], anchor='w')
        self._count_lbl.grid(row=0, column=0, sticky='w')
        box = tk.Frame(lw, relief='sunken', bd=2, bg=C['window'])
        box.grid(row=1, column=0, sticky='nsew')
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        self.tree = ttk.Treeview(
            box, columns=[c for c, *_ in self._COLS], show='headings',
            selectmode='extended' if self.multiple else 'browse')
        from tkinter import font as _tkfont
        try:                                  # Modified / Size fit their values
            rf = _tkfont.Font(root=self, font=ttk.Style(self).lookup(
                'Treeview', 'font') or 'TkDefaultFont')
            fit = {'mtime': rf.measure('2026-12-02 23:59') + 16,
                   'size': rf.measure('1023.9 MB') + 16}
        except tk.TclError:
            fit = {}
        # Every column is stretch=False so a manual resize sticks: ttk snaps a
        # *stretch* column's width back when the resize drag is released, which
        # is the bug that used to reset the drag. Name still fills the free space
        # on the right (no empty gap), but via `_fit_name_col` on a window resize
        # — not via stretch — so dragging a separator never snaps back, and an
        # overflow pans under the horizontal scrollbar below.
        self._col_defaults = {}
        for cid, text, w in self._COLS:
            self.tree.heading(cid, text=text,
                              command=lambda c=cid: self._sort_by(c))
            w = max(w, fit.get(cid, 0))
            dw = sort_heading_width(self.tree, text, w)
            self._col_defaults[cid] = dw
            self.tree.column(cid, width=dw,
                             anchor='e' if cid == 'size' else 'w',
                             stretch=False)
        self.tree.tag_configure('dir', foreground=C['accent'])
        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb = tk.Scrollbar(lw, orient='vertical', command=self.tree.yview)
        self.tree.config(yscrollcommand=vsb.set)
        vsb.grid(row=1, column=1, sticky='ns')
        tsb = tk.Scrollbar(lw, orient='horizontal')
        self.tree.config(xscrollcommand=tsb.set)
        hscroll_link(self.tree, tsb)
        tsb.grid(row=2, column=0, sticky='ew')
        self.tree.bind('<<TreeviewSelect>>', self._on_select)
        self.tree.bind('<Double-Button-1>', self._on_double)
        self.tree.bind('<BackSpace>', lambda _e: self._go_up())
        # Fill any trailing gap by growing Name — only when the tree itself is
        # resized (a column-separator drag doesn't fire <Configure>, so a manual
        # resize is left untouched).
        self.tree.bind('<Configure>', self._fit_name_col, add='+')

        if self.mode != 'dir':
            pv = tk.Frame(body, bg=C['bg'])
            pv.grid(row=0, column=2, sticky='nsew', padx=(6, 0))
            pv.rowconfigure(1, weight=1)
            pv.columnconfigure(0, weight=1)
            tk.Label(pv, text='Preview', bg=C['bg'], fg=C['black'],
                     font=C['font_b'], anchor='w').grid(row=0, column=0,
                                                       sticky='w')
            # Dedicated frame so dual_scrollbars (vertical + stable horizontal)
            # owns the whole box; wrap='none' lets long lines pan sideways.
            pvbox = tk.Frame(pv, bg=C['bg'])
            pvbox.grid(row=1, column=0, sticky='nsew')
            self.preview = dual_scrollbars(
                Text95(pvbox, width=26, height=10, wrap='none'))
            self.preview.bind('<Button-3>', self._open_opt_at)
        else:
            self.preview = None

        # Row 2: File name, then the action button and Cancel (rightmost)
        bot = tk.Frame(self, bg=C['bg'])
        bot.grid(row=2, column=0, sticky='ew', padx=8, pady=(6, 8))
        bot.columnconfigure(1, weight=1)
        tk.Label(bot, text='Folder:' if self.mode == 'dir' else 'File name:',
                 bg=C['bg'], fg=C['black'], font=C['font_b'],
                 anchor='e').grid(row=0, column=0, sticky='e', padx=(0, 6))
        self.name_var = tk.StringVar()
        self.name_entry = Entry95(bot, textvariable=self.name_var)
        self.name_entry.bind('<Button-3>', self._open_opt_at)
        self.name_entry.grid(row=0, column=1, sticky='ew')
        action = {'open': 'Open', 'save': 'Save', 'dir': 'Select'}[self.mode]
        Btn(bot, text=action, width=self._BTN_W,
            command=self._accept).grid(row=0, column=2, padx=(8, 0))
        Btn(bot, text='Cancel', width=self._BTN_W,
            command=self._cancel).grid(row=0, column=3, padx=(6, 0))

    # ── navigation ──
    def _patterns(self):
        """Every pattern of every file type the caller passed."""
        return [p for _label, pats in self._types for p in pats] or ['*']

    def _load(self, path, remember=True):
        """Show folder `path`; on a read error keep the current folder."""
        path = os.path.abspath(path)
        try:
            os.listdir(path)
        except OSError as e:
            dbg_warn('cannot open folder', cat='filepicker', err=e)
            if self._cwd is None:             # first open: fall back to home
                path = os.path.expanduser('~')
            else:
                messagebox.showerror('Cannot open folder',
                                     '%s\n\n%s' % (path, e.strerror or e),
                                     parent=self)
                return
        if remember and self._cwd and path != self._cwd:
            self._history.append(self._cwd)
        self._cwd = path
        dbg('folder opened', cat='filepicker', path=path)
        self.filter_var.set('')               # → _refresh via the trace
        self._build_pathbar()
        self._back_btn.config(state='normal' if self._history else 'disabled')
        self._mark_place()

    def _refresh(self):
        if getattr(self, '_cwd', None) is None:
            return
        try:
            rows = filepick_list_dir(self._cwd, self._patterns(),
                                     dirs_only=(self.mode == 'dir'),
                                     query=self.filter_var.get())
        except OSError as e:
            dbg_warn('listing folder failed', cat='filepicker', err=e)
            rows = []
        col, desc = self._sort
        if col != 'name':
            key = (lambda r: r['size'] or 0) if col == 'size' else \
                (lambda r: r['mtime'] or 0)
            rows.sort(key=key, reverse=desc)
            rows.sort(key=lambda r: not r['is_dir'])   # stable: folders first
        elif desc:
            rows.sort(key=lambda r: r['name'].lower(), reverse=True)
            rows.sort(key=lambda r: not r['is_dir'])
        self.tree.delete(*self.tree.get_children())
        self._rows = {}
        for i, r in enumerate(rows):
            iid = 'r%d' % i
            self._rows[iid] = r
            self.tree.insert('', 'end', iid=iid, tags=('dir',) if r['is_dir']
                             else (), values=(r['name'] + ('/' if r['is_dir']
                                                           else ''),
                                              filepick_size(r['size']),
                                              filepick_mtime(r['mtime'])))
        n_dirs = sum(1 for r in rows if r['is_dir'])
        self._count_lbl.config(text='%d folders · %d files' %
                               (n_dirs, len(rows) - n_dirs))
        for cid, text, _w in self._COLS:
            mark = (' ▼' if desc else ' ▲') if cid == col else ''
            self.tree.heading(cid, text=text + mark)
        self._show_preview(None)

    def _sort_by(self, col):
        cur, desc = self._sort
        self._sort = (col, (not desc) if cur == col else False)
        self._refresh()

    def _build_pathbar(self):
        """One button per folder of the current path; `_fit_pathbar` then shows
        as many trailing ones as fit, behind a '…' that opens the folder above
        the first shown."""
        for w in self._pathbar.winfo_children():
            w.destroy()
        self._path_parts = filepick_path_parts(self._cwd)
        self._path_ell = Btn(self._pathbar, text='…', padx=4)
        self._path_btns = []
        for label, path in self._path_parts:
            b = Btn(self._pathbar, text=label, padx=4,
                    command=lambda p=path: self._load(p))
            if path == self._cwd:
                b.config(relief='sunken', font=C['font_b'])
            self._path_btns.append(b)
        self._pathbar.config(height=self._path_ell.winfo_reqheight())
        self._fit_pathbar()

    def _fit_pathbar(self, _e=None):
        btns = getattr(self, '_path_btns', None)
        if not btns:
            return
        avail = self._pathbar.winfo_width()
        if avail <= 1:                        # not laid out yet: show it all
            avail = 10 ** 6
        gap = 2
        widths = [b.winfo_reqwidth() + gap for b in btns]
        ell_w = self._path_ell.winfo_reqwidth() + gap
        start, total = 0, sum(widths)
        while start < len(btns) - 1 and total > avail:
            total -= widths[start]
            if start == 0:
                total += ell_w
            start += 1
        for w in [self._path_ell] + btns:
            w.pack_forget()
        if start:
            up_to = self._path_parts[start - 1][1]
            self._path_ell.config(command=lambda p=up_to: self._load(p))
            self._path_ell.pack(side='left', padx=(0, gap))
        for b in btns[start:]:
            b.pack(side='left', padx=(0, gap))

    def _go_up(self):
        parent = os.path.dirname(self._cwd.rstrip(os.sep)) or os.sep
        if parent != self._cwd:
            self._load(parent)

    def _go_back(self):
        if self._history:
            path = self._history.pop()
            self._load(path, remember=False)
            self._back_btn.config(
                state='normal' if self._history else 'disabled')

    def _on_place(self, _e=None):
        lb = self.places_lb
        for i in lb.curselection():           # category headings never stay
            if self._place_rows[i][1] is None:
                lb.selection_clear(i)
        sel = lb.curselection()
        if len(sel) != 1:                     # several places: just selected
            return
        path = self._place_rows[sel[0]][1]
        if path != self._cwd:
            self._load(path)

    # ── Places list + Options ▾ ──
    def _fill_places(self):
        """(Re)build the Places list from the saved places."""
        self._places = filepick_load_places()
        self._place_rows = filepick_place_rows(self._places)
        lb = self.places_lb
        lb.delete(0, 'end')
        for i, (label, path, _pi) in enumerate(self._place_rows):
            if path is None:
                lb.insert('end', '— %s —' % label)
                lb.itemconfig(i, fg=C['shadow'], selectbackground=C['window'],
                              selectforeground=C['shadow'])
            else:
                lb.insert('end', label)
        if getattr(self, '_cwd', None):
            self._mark_place()

    def _mark_place(self):
        """Highlight the place whose folder is open, if any."""
        self.places_lb.selection_clear(0, 'end')
        for i, (_l, p, _pi) in enumerate(self._place_rows):
            if p is not None and p == self._cwd:
                self.places_lb.selection_set(i)
                break

    def _selected_places(self):
        """Indexes (into self._places) of every place selected in the list."""
        return [self._place_rows[i][2] for i in self.places_lb.curselection()
                if self._place_rows[i][2] is not None]

    def _selected_place(self):
        """Index (into self._places) of the place selected in the list."""
        sel = self._selected_places()
        return sel[0] if sel else None

    def _open_opt_at(self, ev):
        """Right-click: the Options ▾ menu at the cursor — exactly its rows
        (no Copy / Paste folded in for a text box)."""
        take_rc_clip_widget()
        self._opt_btn.open_menu(ev.x_root, ev.y_root)
        return 'break'

    def _opt_items(self):
        rows = [(divider('Manage places'), None),
                ('Edit', lambda: self._manage_place('edit')),
                ('Create', lambda: self._manage_place('create')),
                ('Delete', lambda: self._manage_place('delete')),
                (divider('Search'), None),
                ('Search', self._open_search),
                (divider('View'), None),
                ('Reset view', self._reset_view)]
        rows += column_menu_rows(
            self.tree, [(c, t) for c, t, _w in self._COLS],
            self._hidden_cols, reopen=self._after_col_toggle)
        return rows

    def _fit_name_col(self, _e=None):
        """Grow the Name column to swallow any free space to the right of the
        other visible columns, so there's no empty gap. Every column is
        stretch=False (that's what stops ttk snapping a drag back on release);
        this re-fills the gap on a window resize / column show-hide instead, and
        never runs on a separator drag (that doesn't resize the tree widget)."""
        tree = getattr(self, 'tree', None)
        if tree is None:
            return
        try:
            total = tree.winfo_width()
        except tk.TclError:
            return
        if total <= 1:                       # not mapped / sized yet
            return
        disp = tree.cget('displaycolumns')
        if not disp or disp[0] == '#all':
            disp = tree.cget('columns')
        used = 0
        for cid in disp:
            if cid != 'name':
                try:
                    used += int(tree.column(cid, 'width'))
                except tk.TclError:
                    pass
        minw = self._col_defaults.get('name', 160)
        tree.column('name', width=max(total - used - 4, minw))

    def _after_col_toggle(self):
        """Re-fill the gap after a column is shown/hidden, then reopen the menu."""
        self._fit_name_col()
        self._opt_btn.reopen_menu()

    def _reset_view(self):
        """Options ▾ ▸ View ▸ Reset view — show every column at its default
        width and restore the default (Name ▲) sort."""
        self._hidden_cols.clear()
        apply_column_visibility(self.tree,
                                [(c, t) for c, t, _w in self._COLS],
                                self._hidden_cols)
        for cid, w in self._col_defaults.items():
            self.tree.column(cid, width=w)
        self._fit_name_col()
        self._sort = ('name', False)
        self._refresh()

    def _manage_place(self, action):
        places = filepick_load_places()
        chosen = self._selected_places()
        if action == 'delete' and chosen:
            # Delete the selected place(s) with a single confirmation popup — no
            # chooser dialog (the places are already selected) and no second
            # confirm. The Delete-place chooser only appears when nothing is
            # selected (below), so you can pick what to remove.
            self._delete_places(places, chosen)
            return
        if len(chosen) > 1:                   # Edit / Create: one place at a time
            messagebox.showwarning(
                'Manage places',
                '%d places are selected. %s works on one place: select '
                'a single place, or use Delete to remove the selected '
                'places.' % (len(chosen), action.capitalize()),
                parent=self)
            return
        if action != 'create' and not places:
            messagebox.showinfo('Manage places', 'There are no places yet.',
                                parent=self)
            return
        dlg = PlaceEditorDialog(self, action, places,
                                current=self._selected_place(),
                                path=self._cwd)
        self.wait_window(dlg)
        try:                                  # the editor took the input grab
            self.grab_set()
        except tk.TclError:
            pass
        if dlg.result is not None:
            filepick_save_places(dlg.result)
            self._fill_places()

    def _delete_places(self, places, chosen):
        """Delete the selected place(s) after one confirmation popup."""
        names = [filepick_place_label(places[i]) for i in chosen
                 if 0 <= i < len(places)]
        if not names:
            return
        if len(names) == 1:
            prompt = 'Delete the place "%s"?' % names[0]
        else:
            listed = '\n'.join('  • ' + n for n in names[:15])
            if len(names) > 15:
                listed += '\n  … and %d more' % (len(names) - 15)
            prompt = 'Delete these %d places?\n\n%s' % (len(names), listed)
        if not messagebox.askyesno('Delete places', prompt, parent=self):
            return
        gone = set(chosen)
        filepick_save_places([p for i, p in enumerate(places)
                              if i not in gone])
        self._fill_places()

    def _open_search(self):
        pop = getattr(self, '_search_pop', None)
        try:
            if pop is not None and pop.winfo_exists():
                pop._focus()
                return pop
        except tk.TclError:
            pass
        self._search_pop = FileSearchPopup(self)
        return self._search_pop

    def reveal_path(self, path):
        """Open `path`'s folder and select it in the list (a search hit)."""
        folder = os.path.dirname(path.rstrip(os.sep)) or os.sep
        if folder != self._cwd:
            self._load(folder)
        if self.filter_var.get():
            self.filter_var.set('')
        name = os.path.basename(path.rstrip(os.sep))
        for iid, row in self._rows.items():
            if row['name'] == name:
                self.tree.selection_set(iid)
                self.tree.focus(iid)
                self.tree.see(iid)
                return True
        return False

    # ── selection / preview ──
    def _selected(self):
        return [self._rows[i] for i in self.tree.selection() if i in self._rows]

    def _on_select(self, _e=None):
        rows = self._selected()
        files = [r for r in rows if not r['is_dir']]
        if self.mode == 'dir':
            if rows:
                self.name_var.set(rows[0]['name'])
        elif files:
            self.name_var.set(' '.join('"%s"' % r['name'] for r in files)
                              if len(files) > 1 else files[0]['name'])
        self._show_preview(rows[0] if len(rows) == 1 else None)

    def _show_preview(self, row):
        """The first lines of the selected file (blank for a folder or none)."""
        if self.preview is None:
            return
        self.preview.set_content('')
        if row is None or row['is_dir']:
            return
        text, _kind = filepick_preview(row['path'])
        self.preview.set_content(text)

    def _on_double(self, event):
        iid = self.tree.identify_row(event.y)
        row = self._rows.get(iid)
        if row is None:
            return
        if row['is_dir']:
            self._load(row['path'])
        elif self.mode != 'dir':
            self.tree.selection_set(iid)
            self._accept()
        return 'break'

    # ── result ──
    def _typed_names(self):
        """The File name field as a list of names ("a" "b" for several)."""
        raw = self.name_var.get().strip()
        if self.multiple and raw.startswith('"'):
            return [n for n in re.findall(r'"([^"]+)"', raw)]
        return [raw] if raw else []

    def _accept(self):
        sel = self._selected()
        try:
            in_tree = self.focus_get() is self.tree
        except (tk.TclError, KeyError):
            in_tree = False
        if in_tree and len(sel) == 1 and sel[0]['is_dir'] and self.mode != 'dir':
            self._load(sel[0]['path'])        # Enter on a folder opens it
            return
        names = self._typed_names()
        if self.mode == 'dir':
            sel = self._selected()
            target = sel[0]['path'] if sel else self._cwd
            if names and not sel:
                p = os.path.expanduser(names[0])
                p = p if os.path.isabs(p) else os.path.join(self._cwd, p)
                if not os.path.isdir(p):
                    messagebox.showerror('Folder not found', p, parent=self)
                    return
                target = p
            return self._finish(os.path.normpath(target))
        if not names:
            sel = [r for r in self._selected() if r['is_dir']]
            if sel:
                self._load(sel[0]['path'])
            return
        paths = []
        for n in names:
            p = os.path.expanduser(n)
            p = os.path.normpath(p if os.path.isabs(p)
                                 else os.path.join(self._cwd, p))
            if os.path.isdir(p):              # a typed folder: go there
                self._load(p)
                self.name_var.set('')
                return
            paths.append(p)
        if self.mode == 'save':
            path = filepick_save_target(self._cwd, names[0],
                                        self.defaultextension)
            if os.path.isdir(path):
                self._load(path)
                return
            if not os.path.isdir(os.path.dirname(path)):
                messagebox.showerror('Folder not found',
                                     os.path.dirname(path), parent=self)
                return
            if self.confirmoverwrite and os.path.exists(path) and \
                    not messagebox.askyesno(
                        'Replace file',
                        '%s already exists.\nReplace it?'
                        % os.path.basename(path), parent=self):
                return
            return self._finish(path)
        missing = [p for p in paths if not os.path.isfile(p)]
        if missing:
            messagebox.showerror('File not found', '\n'.join(missing),
                                 parent=self)
            return
        self._finish(tuple(paths) if self.multiple else paths[0])

    def _finish(self, result):
        global _filepick_last_dir
        self.result = result
        _filepick_last_dir = self._cwd
        dbg_info('file picked', cat='filepicker', mode=self.mode,
                 n=(len(result) if isinstance(result, tuple) else 1))
        self._close()

    def _cancel(self):
        global _filepick_last_dir
        self.result = None
        _filepick_last_dir = self._cwd
        self._close()

    def _close(self):
        pop = getattr(self, '_search_pop', None)
        if pop is not None:
            pop.close()
        try:
            self.destroy()
        except tk.TclError:
            pass


class PlaceEditorDialog(ModalToplevel):
    """Options ▾ ▸ Manage places ▸ Edit / Create / Delete. Edit and Delete
    first pick the place (preselected: the one selected in the Places list);
    Edit and Create set its Name, Category (an existing one from ▾, or a new
    name — created as it is typed) and Path (typed, or Browse…). On OK,
    `result` is the whole new places list; None on Cancel."""

    _BTN_W = 8

    def __init__(self, parent, action, places, current=None, path=''):
        super().__init__(parent, remember=False, resizable=False, bg=C['bg'])
        self.action = action
        self.places = [dict(p) for p in places]
        self.result = None
        self.title({'edit': 'Edit place', 'create': 'Create place',
                    'delete': 'Delete place'}[action])
        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=10, pady=(10, 4))
        body.columnconfigure(1, weight=1)
        row = 0

        def label(text):
            tk.Label(body, text=text, bg=C['bg'], fg=C['black'],
                     font=C['font_b'], anchor='e').grid(
                row=row, column=0, sticky='e', padx=(0, 6), pady=3)

        self._labels = [filepick_place_label(p) for p in self.places]
        self.idx = current if (current is not None and
                               0 <= current < len(self.places)) else 0
        self.place_var = tk.StringVar(
            value=self._labels[self.idx] if self.places else '')
        if action != 'create':
            label('Place:')
            self.place_dd = styled_dropdown(
                body, self.place_var, self._labels, command=self._pick,
                width=max([len(l) for l in self._labels] + [20]) + 2)
            self.place_dd.grid(row=row, column=1, columnspan=2, sticky='w',
                               pady=3)
            row += 1
        self.name_var = tk.StringVar()
        self.cat_var = tk.StringVar(value=FILEPICK_DEFAULT_CATEGORY)
        self.path_var = tk.StringVar(value=path or '')
        if action != 'delete':
            label('Name:')
            self.name_entry = Entry95(body, textvariable=self.name_var,
                                      width=34)
            self.name_entry.grid(row=row, column=1, columnspan=2,
                                 sticky='ew', pady=3)
            row += 1
            label('Category:')
            Entry95(body, textvariable=self.cat_var, width=28).grid(
                row=row, column=1, sticky='ew', pady=3)
            self.cat_btn = Btn(body, text='▾', width=2, command=self._pick_cat)
            self.cat_btn.grid(row=row, column=2, sticky='w', padx=(4, 0))
            row += 1
            label('Path:')
            Entry95(body, textvariable=self.path_var, width=28).grid(
                row=row, column=1, sticky='ew', pady=3)
            Btn(body, text='Browse…', command=self._browse).grid(
                row=row, column=2, sticky='w', padx=(4, 0))
            row += 1
            if action == 'edit' and self.places:
                self._pick(self.place_var.get())
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=10, pady=(4, 10))
        Btn(bar, text='Cancel', width=self._BTN_W,
            command=self._cancel).pack(side='right', padx=(6, 0))
        Btn(bar, text={'edit': 'Save', 'create': 'Create',
                       'delete': 'Delete'}[action], width=self._BTN_W,
            command=self._ok).pack(side='right')
        self.bind('<Return>', lambda _e: self._ok())
        self.bind('<Escape>', lambda _e: self._cancel())
        self._esc_passthrough = True
        self.protocol('WM_DELETE_WINDOW', self._cancel)

    def _pick(self, label):
        """The Place dropdown changed: load that place into the fields."""
        if label in self._labels:
            self.idx = self._labels.index(label)
            p = self.places[self.idx]
            self.name_var.set(p['name'])
            self.cat_var.set(p['category'])
            self.path_var.set(p['path'])

    def _pick_cat(self):
        scroll_pick(self.cat_btn, filepick_categories(self.places),
                    self.cat_var.set)

    def _browse(self):
        start = os.path.expanduser(self.path_var.get().strip() or '~')
        got = filedialog.askdirectory(
            parent=self, title='Choose the place\'s folder',
            initialdir=start if os.path.isdir(start) else None)
        if got:
            self.path_var.set(got)

    def _ok(self):
        if self.action == 'delete':
            # The dialog itself (with its Delete button) is the confirmation —
            # no second popup on top. It only opens when nothing was selected in
            # the Places list, so the dropdown is how you pick what to remove.
            del self.places[self.idx]
        else:
            name = self.name_var.get().strip()
            path = self.path_var.get().strip()
            if not name or not path:
                messagebox.showerror('Manage places',
                                     'A place needs a name and a path.',
                                     parent=self)
                return
            new = {'name': name, 'path': path,
                   'category': self.cat_var.get().strip()
                   or FILEPICK_DEFAULT_CATEGORY}
            if self.action == 'edit':
                self.places[self.idx] = new
            else:
                self.places.append(new)
        self.result = filepick_clean_places(self.places)
        self._close()

    def _cancel(self):
        self.result = None
        self._close()

    def _close(self):
        try:
            self.destroy()
        except tk.TclError:
            pass


class FileSearchPopup(ModalToplevel):
    """Options ▾ ▸ Search: a text line with ◀ ▶ that finds files and folders by
    name anywhere on the filesystem — the open folder first, then home, then
    '/' (breadth-first, on a worker thread). The first hit, and each ◀ ▶ step,
    opens the hit's folder in the picker and selects it. The line tints red
    when a finished search found nothing."""

    def __init__(self, picker):
        super().__init__(picker, modal=False, resizable=False, bg=C['bg'])
        self.picker = picker
        self.title('Search files')
        try:
            self.transient(picker)
        except tk.TclError:
            pass
        row = tk.Frame(self, bg=C['bg'])
        row.pack(fill='x', expand=True, padx=8, pady=8)
        Btn(row, text='▶', padx=4, command=lambda: self.step(1)).pack(
            side='right', padx=(1, 2))
        Btn(row, text='◀', padx=4, command=lambda: self.step(-1)).pack(
            side='right', padx=(6, 1))
        self.var = tk.StringVar()
        self.entry = Entry95(row, textvariable=self.var, width=32)
        self.entry.pack(side='left', fill='x', expand=True)
        self.entry.bind('<KeyRelease>', self._on_key)
        self.entry.bind('<Return>', lambda _e: self.step(1))
        self.entry.bind('<Shift-Return>', lambda _e: self.step(-1))
        self.bind('<Escape>', lambda _e: self.close())
        self._esc_passthrough = True
        self.protocol('WM_DELETE_WINDOW', self.close)
        self.found, self.i, self.done = [], -1, True
        self._query, self._token, self._job = None, 0, None
        self.update_idletasks()
        try:
            x = picker.winfo_rootx() + picker.winfo_width() - \
                self.winfo_reqwidth() - 24
            self.geometry('+%d+%d' % (max(x, 0), picker.winfo_rooty() + 48))
        except tk.TclError:
            pass
        self.after(30, self._focus)

    def _focus(self):
        try:
            self.lift()
            self.entry.focus_force()
        except tk.TclError:
            pass

    def _tint(self, ok):
        try:
            self.entry.config(bg=C['window'] if ok else C['bad_bg'])
        except tk.TclError:
            pass

    def _on_key(self, ev=None):
        if ev is not None and ev.keysym in ('Return', 'Up', 'Down'):
            return
        if self._job is not None:
            self.after_cancel(self._job)
        self._job = self.after(300, self.start)        # debounce typing

    def start(self, query=None):
        """(Re)start the search for the typed name (or `query`)."""
        self._job = None
        q = (self.var.get() if query is None else query).strip()
        if q == self._query:
            return
        self._query = q
        self._token += 1
        token, found = self._token, []
        self.found, self.i, self.done = found, -1, not q
        self._tint(True)
        if not q:
            return
        roots = [self.picker._cwd, '~', '/']

        def work():
            filepick_search_walk(q, roots, found,
                                 cancelled=lambda: token != self._token)
            self.done = True
        threading.Thread(target=work, daemon=True).start()
        self.after(60, lambda: self._poll(token))

    def _poll(self, token):
        if token != self._token or not self.winfo_exists():
            return
        if self.i < 0 and self.found:
            self.i = 0
            self.picker.reveal_path(self.found[0])
        if self.done:
            self._tint(bool(self.found))
            return
        self.after(100, lambda: self._poll(token))

    def step(self, delta):
        if self.var.get().strip() != self._query:
            self.start()
            return
        if not self.found:
            return
        n = len(self.found)
        self.i = (self.i + delta) % n if self.i >= 0 else 0
        self.picker.reveal_path(self.found[self.i])

    def close(self):
        self._token += 1                         # stops the worker
        try:
            self.destroy()
        except tk.TclError:
            pass


def ask_file(mode='open', parent=None, multiple=False, **kw):
    """Open the MitMagick file picker and block until it closes. Returns what
    the matching tkinter.filedialog function returns: a path, a tuple of paths
    (`multiple`), '' / () on Cancel."""
    root = parent if parent is not None else getattr(tk, '_default_root', None)
    prev_grab = None
    try:
        prev_grab = root.grab_current()
    except (tk.TclError, AttributeError, KeyError):
        pass
    dlg = FilePickerDialog(
        root, mode=mode, multiple=multiple, title=kw.get('title'),
        initialdir=kw.get('initialdir'), initialfile=kw.get('initialfile', ''),
        filetypes=kw.get('filetypes'),
        defaultextension=kw.get('defaultextension', ''),
        confirmoverwrite=kw.get('confirmoverwrite', True))
    try:
        dlg.grab_set()
        (dlg.name_entry if mode == 'save' else dlg.tree).focus_force()
    except tk.TclError:
        pass
    dlg.wait_window()
    if prev_grab is not None:                 # give the opener its grab back
        try:
            if prev_grab.winfo_exists():
                prev_grab.grab_set()
        except tk.TclError:
            pass
    if dlg.result is None:
        return () if multiple else ''
    return dlg.result


def install_file_picker():
    """Route tkinter.filedialog's ask* functions to `ask_file`. Without a Tk root
    (nothing to parent a window to) the original dialog runs. Idempotent."""
    for name, mode, multi in (('askopenfilename', 'open', False),
                              ('askopenfilenames', 'open', True),
                              ('asksaveasfilename', 'save', False),
                              ('askdirectory', 'dir', False)):
        orig = getattr(filedialog, name, None)
        if orig is None or getattr(orig, '_mitmagick_picker', False):
            continue

        def wrapper(*_a, _orig=orig, _mode=mode, _multi=multi, **kw):
            parent = kw.pop('parent', None)
            if parent is None and getattr(tk, '_default_root', None) is None:
                return _orig(*_a, **kw)
            return ask_file(_mode, parent=parent, multiple=_multi, **kw)
        wrapper._mitmagick_picker = True
        wrapper.__name__ = name
        setattr(filedialog, name, wrapper)


install_file_picker()
