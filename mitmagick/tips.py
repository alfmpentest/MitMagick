# ── mitmagick/tips.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, ttk, C, Btn, Text95, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Tips — a reading popup over the bundled web-security learning material
# ─────────────────────────────────────────────
# The data (mitmagick_tips.json at the install/repo root) holds PortSwigger Web
# Security Academy's Learning Paths (labs removed), kept in the Academy's own
# hierarchy:
#   category    = a learning path   (title, description)
#   subcategory = a section of it   (title)
#   item        = one page          (title, blocks)
# A page is a list of blocks:
#   {'k': 'h',    's': text}                    sub-heading
#   {'k': 'p',    's': text}                    paragraph
#   {'k': 'li',   's': text, 'n': 0|k, 'd': depth}   list item (n>0 = numbered)
#   {'k': 'code', 'seg': [[text, emph], …]}     code sample; emph '', 'red',
#                                               'blue', 'grey' or 'orange'
#   {'k': 'row',  'cells': [...], 'hdr': bool}  table row
# Every block may carry 'box': 1 (inside a Note / Tip / Warning box). Prose
# uses `code` and **bold** inline markup.
import json as _tips_json
import re as _tips_re

TIPS_FILE = 'mitmagick_tips.json'
_TIPS_CACHE = [None]          # parsed data, loaded once on first open
_TIPS_WIN = None              # the single open Tips popup

_TIPS_INLINE = _tips_re.compile(r'(\*\*.+?\*\*|`[^`]+`)')
_TIPS_SQL = _tips_re.compile(
    r"(?P<comment>--[^\n]*|#[^\n]*|/\*.*?\*/)|(?P<string>'(?:[^'\\]|\\.)*'?)|"
    r'(?P<number>\b\d+\b)|(?P<keyword>\b(?:SELECT|FROM|WHERE|AND|OR|NOT|UNION|ALL|'
    r'ORDER|BY|GROUP|HAVING|LIMIT|OFFSET|INSERT|INTO|VALUES|UPDATE|SET|DELETE|'
    r'DROP|TABLE|CREATE|NULL|LIKE|IS|AS|JOIN|ON|CASE|WHEN|THEN|ELSE|END|EXEC|'
    r'WAITFOR|DELAY|SLEEP|CAST|CONCAT|SUBSTRING|SUBSTR|COUNT|DISTINCT|LOAD_FILE|'
    r'INFORMATION_SCHEMA)\b)', _tips_re.I | _tips_re.S)
_TIPS_SQL_HINT = _tips_re.compile(
    r'\b(?:SELECT\b.+\bFROM|UNION\s+SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|'
    r'DELETE\s+FROM|ORDER\s+BY\s+\d)', _tips_re.I | _tips_re.S)
_TIPS_URL = _tips_re.compile(r'https?://\S+')


# Categories pinned to the front of the reader, in this order, whatever their
# position in the file: the curated Cheat sheets, then the lab Examples. The
# rest (the Academy learning paths) keep their file order after them.
_TIPS_PINNED = ('Cheat sheets', 'Examples')


def _pin_order(cats):
    """`cats` reordered so the pinned categories lead (in _TIPS_PINNED order),
    the rest trailing in their original order."""
    head = [c for name in _TIPS_PINNED
            for c in cats if c.get('title') == name]
    rest = [c for c in cats if c.get('title') not in _TIPS_PINNED]
    return head + rest


def load_tips(path=None):
    """The parsed tips data ({'categories': [...], ...}), cached after the first
    successful read of the bundled file. Categories are reordered so Cheat sheets
    and then Examples lead (see _pin_order). Raises OSError / ValueError when the
    file is missing or malformed (the popup shows that instead of content)."""
    if path is None and _TIPS_CACHE[0] is not None:
        return _TIPS_CACHE[0]
    with open(path or resource_path(TIPS_FILE), encoding='utf-8') as fh:
        data = _tips_json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get('categories'), list):
        raise ValueError('tips file has no "categories" list')
    data['categories'] = _pin_order(data['categories'])
    if path is None:
        _TIPS_CACHE[0] = data
    return data


def tips_pages(data):
    """Flat list of (iid, category, subcategory, item) for every page, in reading
    order. The iid is the page's Treeview id (see TipsDialog._fill)."""
    out = []
    for ci, cat in enumerate(data.get('categories', [])):
        for si, sub in enumerate(cat.get('subcategories', [])):
            for pi, item in enumerate(sub.get('items', [])):
                out.append((f'c{ci}s{si}p{pi}', cat, sub, item))
    return out


def tips_plain(s):
    """Prose with its `code` / **bold** markup removed."""
    return _TIPS_INLINE.sub(lambda m: m.group(0).strip('`*'), s or '')


def tips_item_text(item):
    """A page's plain text (title + every block) — what Search searches."""
    if '_plain' not in item:
        parts = [item.get('title', '')]
        for b in item.get('blocks', []):
            if b.get('k') == 'code':
                parts.append(''.join(t for t, _e in b.get('seg', [])))
            elif b.get('k') == 'row':
                parts.append('  '.join(tips_plain(c) for c in b.get('cells', [])))
            else:
                parts.append(tips_plain(b.get('s', '')))
        item['_plain'] = '\n'.join(parts)
    return item['_plain']


def tips_code_spans(text):
    """Syntax spans (tag, start, end) for a code sample: HTTP messages, JSON, JS,
    HTML/XML through syntax.py's lexer; SQL statements and URLs (query
    parameters) by small local rules. Tags are SYNTAX_COLORS keys."""
    first = text.lstrip().split('\n', 1)[0]
    lang = None
    if _tips_re.match(r'[A-Z]{3,7} \S+ HTTP/\d', first) or first.startswith('HTTP/'):
        head, sep, body = text.partition('\n\n')
        spans = list(highlight_spans(head, 'http-headers'))
        if sep and body.strip():
            off = len(head) + len(sep)
            blang = detect_lang('', body)
            if blang != 'text':
                spans += [(t, a + off, b + off) for t, a, b in highlight_spans(body, blang)]
        return spans
    if _TIPS_SQL_HINT.search(text):
        lang = 'sql'
    elif _TIPS_URL.match(text.strip()):
        lang = 'url'
    else:
        lang = detect_lang('', text)
    if lang == 'sql':
        return [(m.lastgroup, m.start(), m.end()) for m in _TIPS_SQL.finditer(text)]
    if lang == 'url':
        out = []
        for m in _TIPS_URL.finditer(text):
            url = m.group(0)
            q = url.find('?')
            out.append(('url', m.start(), m.start() + (q if q >= 0 else len(url))))
            if q >= 0:
                for p in _tips_re.finditer(r'([^=&]+)(=?)([^&]*)', url[q + 1:]):
                    base = m.start() + q + 1
                    out.append(('attr', base + p.start(1), base + p.end(1)))
                    if p.group(3):
                        out.append(('attrval', base + p.start(3), base + p.end(3)))
        return out
    if lang in (None, 'text'):
        return []
    return list(highlight_spans(text, lang))


class TipsDialog(tk.Toplevel):
    """Non-modal reading popup. Left: the category ▸ subcategory ▸ page tree with
    a title search; right: the selected page (or a category / subcategory
    overview), coloured from the active style. Options ▾ ▸ Search opens the
    Search / Search all popup over the clicked tree or reading pane."""

    _min_size = (860, 480)
    _BOX_KINDS = {'warning': 'err', 'note': 'ok', 'tip': 'ok'}

    def __init__(self, parent, app=None, data=None):
        super().__init__(parent, bg=C['bg'])
        self.app = app
        self.title('Tips — Web Security Academy learning paths')
        self.configure(bg=C['bg'])
        self.geometry('1100x640')
        remember_popup_geometry(self, 'TipsDialog')
        try:
            track_monitor_minsize(self, self._min_size)
        except Exception:
            pass
        self._error = None
        if data is None:
            try:
                data = load_tips()
            except (OSError, ValueError) as e:
                data, self._error = {'categories': []}, str(e)
        self.data = data
        self._pages = tips_pages(data)
        self._by_iid = {iid: (c, s, it) for iid, c, s, it in self._pages}
        self._build()
        self._fill()
        self._shown = None
        # restyle_app() calls this after a live style switch: redraw the open
        # page so every colour tag follows the new palette.
        self._on_style = self._restyle
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        if self._error:
            self._show_text(f'Tips data could not be loaded:\n\n{self._error}\n\n'
                            f'Expected file: {resource_path(TIPS_FILE)}')
        elif self._pages:
            # Show the first page, but leave every tree node collapsed.
            self.select(self._pages[0][0], reveal=False)

    # ---- layout ----
    def _build(self):
        # Two body rows shared by both columns: row 0 holds the captions
        # ('Learning paths' | breadcrumb + Options ▾), row 1 the tree and the
        # reading pane. Every caption sticks to the row's bottom, the same small
        # gap above the boxes. The button is then lifted so its bottom edge sits
        # on the breadcrumb TEXT's bottom line (_align_opt), not on the label
        # widget's edge below it.
        body = tk.Frame(self, bg=C['bg'])
        body.pack(side='top', fill='both', expand=True, padx=6, pady=6)
        body.rowconfigure(1, weight=1)
        body.columnconfigure(0, weight=2, uniform='t')
        body.columnconfigure(1, weight=3, uniform='t')

        # Left: caption, tree, title search.
        tk.Label(body, text='Learning paths', bg=C['bg'], fg=C['black'],
                 font=C['font_b']).grid(row=0, column=0, sticky='sw',
                                        padx=(0, 3), pady=(0, 2))
        left = tk.Frame(body, bg=C['bg'])
        left.grid(row=1, column=0, sticky='nsew', padx=(0, 3))
        left.rowconfigure(0, weight=1)
        left.columnconfigure(0, weight=1)
        box = tk.Frame(left, relief='sunken', bd=2, bg=C['window'])
        box.grid(row=0, column=0, sticky='nsew')
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        self.tree = ttk.Treeview(box, show='tree', selectmode='browse')
        self.tree.column('#0', width=320, stretch=True)
        vsb = tk.Scrollbar(left, orient='vertical', command=self.tree.yview)
        self.tree.config(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        self.tree.bind('<<TreeviewSelect>>', self._on_select)

        # Right: breadcrumb + Options ▾ (right-aligned), reading pane,
        # search-all.
        cap = tk.Frame(body, bg=C['bg'])
        cap.grid(row=0, column=1, sticky='sew', padx=(3, 0), pady=(0, 2))
        cap.columnconfigure(0, weight=1)
        self._crumb = tk.Label(cap, text='', bg=C['bg'], fg=C['accent'],
                               font=C['font_b'], anchor='w')
        self._crumb.grid(row=0, column=0, sticky='sew')
        self._opt_btn = scroll_menu(cap, 'Options', self._opt_items, width=10)
        self._opt_btn.grid(row=0, column=1, sticky='se')
        self._align_opt()
        right = tk.Frame(body, bg=C['bg'])
        right.grid(row=1, column=1, sticky='nsew', padx=(3, 0))
        right.rowconfigure(0, weight=1)
        right.columnconfigure(0, weight=1)
        tbox = tk.Frame(right, bg=C['bg'])
        tbox.grid(row=0, column=0, sticky='nsew')
        self.txt = Text95(tbox, wrap='word', font=C['font'], padx=10, pady=8,
                          spacing1=1, spacing3=1)
        dual_scrollbars(self.txt, horizontal=False)
        self._style_tags()
        self._text_ctl = TextSearchController(lambda: [self.txt])
        # Options ▾ ▸ Search, on the clicked widget. The Learning paths tree:
        # Search looks inside the selected page / section, Search all inside
        # every page (title + text), each hit opening its page. The reading
        # pane: the open page.
        self.search_hub = SearchHub(self, tables={
            self.tree: tree_rows_spec(
                self.tree, nested=True, text=self._page_text,
                select=lambda iid: self.select(iid),
                load=lambda iid: self._show(iid), text_ctl=self._text_ctl)})
        # Right-click anywhere in the popup opens the Options ▾ menu. The
        # pending text box bind_rightclick_menu records is dropped first, so
        # scroll_menu does not ALSO auto-fold Copy / Paste: _opt_items already
        # carries one Clipboard section (always for the reading pane).
        bind_rightclick_menu(self, self._open_opt_at)

    def _align_opt(self):
        """Lift Options ▾ so its bottom border sits on the breadcrumb text's
        bottom line: the label's border + bottom padding + its font's descent,
        all read from the live widget, so it follows any style or font."""
        try:
            cr = self._crumb
            off = (int(float(cr.cget('bd'))) + int(float(cr.cget('pady')))
                   + int(float(cr.cget('highlightthickness')))
                   + int(self.tk.call('font', 'metrics', cr.cget('font'),
                                      '-descent')))
            self._opt_btn.grid_configure(pady=(0, max(0, off)))
        except (tk.TclError, ValueError):
            pass

    def _open_opt_at(self, x, y):
        take_rc_clip_widget()
        self._opt_btn.open_menu(x, y)

    def _opt_items(self):
        """The Options ▾ rows — also the right-click menu. A Clipboard section
        (Copy / Paste, for the read-only reading pane) is always offered."""
        return [('Expand all', lambda: self._set_open_all(True)),
                ('Collapse all', lambda: self._set_open_all(False))] + \
            self.search_hub.rows() + clipboard_items(self.txt)

    def _set_open_all(self, is_open):
        """Open or close every category and section of the Learning paths tree."""
        def walk(parent):
            for iid in self.tree.get_children(parent):
                if self.tree.get_children(iid):
                    self.tree.item(iid, open=is_open)
                    walk(iid)
        try:
            walk('')
            sel = self.tree.selection()
            if sel and is_open:
                self.tree.see(sel[0])
        except tk.TclError:
            pass

    def _style_tags(self):
        """(Re)configure every colour tag from the active style (C) and the
        syntax palette — called before each render, so a style switch shows on
        the next page opened."""
        t = self.txt
        fam, size = C['font'][0], C['font'][1]
        mono = C['mono']
        syn = globals().get('SYNTAX_COLORS') or {}
        str_fg = (syn.get('string') or {}).get('foreground', C['accent'])
        try:
            t.config(bg=C['window'], fg=C['black'])
            self._crumb.config(bg=C['bg'], fg=C['accent'])
        except tk.TclError:
            pass
        t.tag_config('h1', font=(fam, size + 4, 'bold'), foreground=C['accent'],
                     spacing1=2, spacing3=2)
        t.tag_config('meta', foreground=C['disabled_fg'], spacing3=8)
        t.tag_config('h', font=(fam, size + 1, 'bold'), foreground=C['title_bg'],
                     spacing1=10, spacing3=4)
        t.tag_config('p', spacing3=6)
        t.tag_config('bold', font=(fam, size, 'bold'))
        t.tag_config('icode', font=mono, foreground=str_fg,
                     background=C['code_bg'])
        t.tag_config('bullet', foreground=C['accent'], font=(fam, size, 'bold'))
        for d in range(4):
            ind = 14 + 18 * d
            t.tag_config(f'li{d}', lmargin1=ind, lmargin2=ind + 16, spacing3=2)
        t.tag_config('code', font=mono, background=C['code_bg'],
                     foreground=C['black'], lmargin1=14, lmargin2=14, rmargin=8,
                     spacing1=0, spacing3=0)
        t.tag_config('code_gap', font=(fam, 4))
        t.tag_config('row', font=mono, lmargin1=14, lmargin2=14)
        t.tag_config('row_hdr', font=(mono[0], mono[1], 'bold'),
                     foreground=C['accent'])
        t.tag_config('box', background=C['heading_bg'], lmargin1=12,
                     lmargin2=12, rmargin=12)
        for kind, key in (('err', 'err'), ('ok', 'ok'), ('info', 'accent')):
            t.tag_config(f'boxh_{kind}', foreground=C[key],
                         font=(fam, size, 'bold'), spacing1=8)
        # Emphasis inside code samples (the source pages' highlighted payload
        # parts) sits above the syntax colours.
        t.tag_config('em_red', foreground=C['err'], font=(mono[0], mono[1], 'bold'))
        t.tag_config('em_blue', foreground=C['accent'], font=(mono[0], mono[1], 'bold'))
        t.tag_config('em_orange', foreground=C['warn'], font=(mono[0], mono[1], 'bold'))
        t.tag_config('em_grey', foreground=C['disabled_fg'])
        for tag in SYNTAX_TAGS if 'SYNTAX_TAGS' in globals() else ():
            spec = syn.get(tag) or {}
            t.tag_config('syn_' + tag, foreground=spec.get('foreground', C['black']),
                         font=tuple(mono[:2]) + tuple(
                             w for w in (spec.get('font_style') or '').split()
                             if w != 'normal'))
        for tag in ('em_red', 'em_blue', 'em_orange', 'em_grey'):
            t.tag_raise(tag)
        # Tree rows: sections in the title colour.
        self.tree.tag_configure('sub', foreground=C['title_bg'])

    def _fill(self):
        """Insert every category, subcategory and page into the tree."""
        for ci, cat in enumerate(self.data.get('categories', [])):
            self.tree.insert('', 'end', iid=f'c{ci}',
                             text=cat.get('title', ''))
            for si, sub in enumerate(cat.get('subcategories', [])):
                self.tree.insert(f'c{ci}', 'end', iid=f'c{ci}s{si}',
                                 text=sub.get('title', ''), tags=('sub',))
                for pi, item in enumerate(sub.get('items', [])):
                    self.tree.insert(f'c{ci}s{si}', 'end', iid=f'c{ci}s{si}p{pi}',
                                     text=item.get('title', ''))

    # ---- selection / rendering ----
    def select(self, iid, reveal=True):
        """Select and show tree node `iid`. `reveal` expands its parents and
        scrolls it into view (search / pick); False keeps the tree as it is
        (the popup opening with every node collapsed)."""
        try:
            if reveal:
                p = self.tree.parent(iid)
                while p:
                    self.tree.item(p, open=True)
                    p = self.tree.parent(p)
            self.tree.selection_set(iid)
            if reveal:
                self.tree.focus(iid)
                self.tree.see(iid)
        except tk.TclError:
            return
        self._show(iid)       # don't wait for <<TreeviewSelect>> (search relies on it)

    def _on_select(self, _ev=None):
        sel = self.tree.selection()
        if sel:
            self._show(sel[0])
            hub = getattr(self, 'search_hub', None)
            if hub is not None:                # keep a Search popup's hits
                hub.rehighlight()

    def _page_text(self, iid):
        """A tree node's searchable text: a page's full text (title + every
        block); a category / section, its label."""
        got = self._by_iid.get(iid)
        if got is not None:
            return tips_item_text(got[2])
        return ''

    def _restyle(self):
        try:
            self.configure(bg=C['bg'])
            self._align_opt()
            if self._shown is not None:
                self._show(self._shown)
            else:
                self._style_tags()
        except tk.TclError:
            pass

    def _show(self, iid):
        self._shown = iid
        cats = self.data.get('categories', [])
        if iid in self._by_iid:
            cat, sub, item = self._by_iid[iid]
            self._render_page(cat, sub, item)
            return
        if 's' in iid:
            ci, si = (int(x) for x in iid[1:].split('s'))
            self._render_sub(cats[ci], cats[ci]['subcategories'][si])
        else:
            self._render_cat(cats[int(iid[1:])])

    def _begin(self, crumb):
        self._style_tags()
        self._crumb.config(text=crumb)
        self.txt.delete('1.0', 'end')

    def _end(self):
        text_home(self.txt)

    def _ins(self, s, *tags):
        self.txt.insert('end', s, tags)

    def _inline(self, s, *tags):
        """Insert prose `s`, rendering its `code` and **bold** markup."""
        for part in _TIPS_INLINE.split(s or ''):
            if not part:
                continue
            if part.startswith('**') and part.endswith('**') and len(part) > 4:
                self._inline(part[2:-2], 'bold', *tags)
            elif part.startswith('`') and part.endswith('`') and len(part) > 2:
                self._ins(part[1:-1], 'icode', *tags)
            else:
                self._ins(part, *tags)

    def _code(self, block, box):
        """A code sample: shaded mono block, syntax-coloured, with the source's
        emphasised (payload) parts on top."""
        segs = block.get('seg') or []
        text = ''.join(t for t, _e in segs).strip('\n')
        if not text:
            return
        lead = len(''.join(t for t, _e in segs)) - len(
            ''.join(t for t, _e in segs).lstrip('\n'))
        extra = ('box',) if box else ()
        self._ins('\n', 'code_gap')
        start = self.txt.index('end-1c')
        self._ins(text + '\n', 'code', *extra)
        # emphasis segments
        off = -lead
        for t, emph in segs:
            if emph in ('red', 'blue', 'orange', 'grey') and t.strip():
                a, b = max(0, off), min(len(text), off + len(t))
                if b > a:
                    self.txt.tag_add('em_' + emph, f'{start}+{a}c', f'{start}+{b}c')
            off += len(t)
        try:
            spans = tips_code_spans(text)
        except Exception:
            spans = []
        for tag, a, b in spans:
            if b > a:
                self.txt.tag_add('syn_' + tag, f'{start}+{a}c', f'{start}+{b}c')
        self._ins('\n', 'code_gap')

    def _render_blocks(self, blocks):
        for b in blocks:
            k, box = b.get('k'), bool(b.get('box'))
            extra = ('box',) if box else ()
            if k == 'h':
                if box:
                    word = tips_plain(b.get('s', '')).strip().lower()
                    kind = self._BOX_KINDS.get(word, 'info')
                    self._ins(tips_plain(b.get('s', '')) + '\n', f'boxh_{kind}', 'box')
                else:
                    self._ins(tips_plain(b.get('s', '')) + '\n', 'h')
            elif k == 'p':
                self._inline(b.get('s', ''), 'p', *extra)
                self._ins('\n', 'p', *extra)
            elif k == 'li':
                d = min(int(b.get('d') or 0), 3)
                n = int(b.get('n') or 0)
                mark = f'{n}. ' if n else ('• ' if d == 0 else '◦ ')
                self._ins(mark, 'bullet', f'li{d}', *extra)
                self._inline(b.get('s', ''), f'li{d}', *extra)
                self._ins('\n', f'li{d}', *extra)
            elif k == 'code':
                self._code(b, box)
            elif k == 'row':
                cells = [tips_plain(c) for c in b.get('cells', [])]
                tags = ('row', 'row_hdr') if b.get('hdr') else ('row',)
                self._ins('  │  '.join(cells) + '\n', *tags, *extra)

    def _render_page(self, cat, sub, item):
        self._begin(f"{cat.get('title', '')}  ▸  {sub.get('title', '')}")
        self._ins(item.get('title', '') + '\n', 'h1')
        self._render_blocks(item.get('blocks', []))
        self._end()

    def _render_cat(self, cat):
        self._begin(cat.get('title', ''))
        self._ins(cat.get('title', '') + '\n', 'h1')
        subs = cat.get('subcategories', [])
        n = sum(len(s.get('items', [])) for s in subs)
        self._ins(f"{len(subs)} sections · "
                  f"{n} pages\n", 'meta')
        if cat.get('description'):
            self._inline(cat['description'], 'p')
            self._ins('\n', 'p')
        self._ins('Sections\n', 'h')
        for s in subs:
            self._ins('• ', 'bullet', 'li0')
            self._ins(f"{s.get('title', '')} ", 'li0')
            self._ins(f"({len(s.get('items', []))})\n", 'meta', 'li0')
        self._end()

    def _render_sub(self, cat, sub):
        self._begin(cat.get('title', ''))
        self._ins(sub.get('title', '') + '\n', 'h1')
        items = sub.get('items', [])
        self._ins(f'{len(items)} pages\n', 'meta')
        for it in items:
            self._ins('• ', 'bullet', 'li0')
            self._ins(it.get('title', '') + '\n', 'li0')
        self._end()

    def _show_text(self, text):
        self._begin('')
        self._ins(text)
        self._end()

    def _on_close(self):
        global _TIPS_WIN
        _TIPS_WIN = None
        self.destroy()


def open_tips(parent, app=None):
    """Open (or focus) the single Tips popup."""
    global _TIPS_WIN
    if _TIPS_WIN is not None:
        try:
            if _TIPS_WIN.winfo_exists():
                _TIPS_WIN.lift()
                _TIPS_WIN.focus_force()
                return _TIPS_WIN
        except tk.TclError:
            pass
    _TIPS_WIN = TipsDialog(parent, app)
    return _TIPS_WIN
