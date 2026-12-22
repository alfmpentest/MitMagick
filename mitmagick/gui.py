# ── mitmagick/gui.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# AI status badges — OK only once a connection test passed this session
# ─────────────────────────────────────────────
# Provider → this session's Manage AI ▸ Test Connection result, {'host', 'ok',
# 'msg', 'models'}, or None = not tested yet. A result does NOT outlive the
# session: every launch starts untested (badges OFF) until a test runs, since a
# saved result can go stale (the server/CLI may be gone). For Ollama the result
# counts only for the host it tested: editing the host reads as untested.
AI_TESTED = {'ollama': None, 'claude': None}
DEFAULT_OLLAMA_HOST = 'http://localhost:11434'


def norm_ollama_host(host):
    """The Ollama host as compared against a test result (default when empty,
    no trailing slash)."""
    return (host or '').strip().rstrip('/') or DEFAULT_OLLAMA_HOST


def ollama_test_for(host, tested=None, engine=None):
    """The last test result for `host`, or None when it was never tested (or the
    last test was of another host, or — when `engine` is given — of another
    engine; a result without an engine is an Ollama one)."""
    tested = AI_TESTED if tested is None else tested
    rec = tested.get('ollama')
    if isinstance(rec, dict) and rec.get('host') == norm_ollama_host(host) \
            and (engine is None
                 or rec.get('engine', 'ollama') == (engine or 'ollama')):
        return rec
    return None


def seed_ai_tested(settings):
    """Start each session untested — a Test Connection result is never restored
    from the saved settings, so both badges read OFF until the user tests this
    run (a persisted result could be stale: the server or CLI may be gone)."""
    AI_TESTED['ollama'] = None
    AI_TESTED['claude'] = None
# The live status bar's refreshers (set by gui.build_statusbar).
_AI_BADGE_REFRESH = [None]
_PROXY_BADGE_REFRESH = [None]


def ai_badge_state(name, settings, available, tested=None):
    """(text, colour) for a status-bar badge. The convention is OFF/ON/ERR.
    Selenium: ('ON', C['ok']) when its library is available, else ('ERR',
    C['err']). Ollama and Claude follow the last Test Connection: ('OFF',
    C['shadow']) while untested, ('ERR', C['err']) only after a test that failed,
    ('ON', C['ok']) after one that passed (ERR if the backend has since gone
    missing — the ollama library, or the `claude` CLI)."""
    if name == 'Ollama':
        rec = ollama_test_for(settings.get('ollama_host'), tested,
                              settings.get('ollama_engine') or 'ollama')
        if rec is not None and rec.get('engine', 'ollama') != 'ollama':
            available = True   # llama.cpp / Strata don't need the ollama library
    elif name == 'Claude':
        rec = (AI_TESTED if tested is None else tested).get('claude')
        rec = rec if isinstance(rec, dict) else None
    else:
        return ('ON', C['ok']) if available else ('ERR', C['err'])
    if rec is None:
        return ('OFF', C['shadow'])
    if rec.get('ok') and available:
        return ('ON', C['ok'])
    return ('ERR', C['err'])


def proxy_badge_state(proxy):
    """(text, colour) for the status-bar Proxy badge: ON + the listening port
    (green) while the intercepting listener runs, OFF (red) when it is stopped or
    failed to start."""
    try:
        if proxy is not None and proxy.running():
            return f'Proxy: ON :{proxy.port}', C['ok']
    except Exception:
        pass
    return 'Proxy: OFF', C['err']


def refresh_proxy_badge():
    """Recompute the status-bar Proxy badge (no-op before the status bar exists)."""
    fn = _PROXY_BADGE_REFRESH[0]
    if fn is not None:
        fn()


def mark_ai_tested(provider, value):
    """Record a Test Connection result for `provider` ('ollama'): the result
    dict {'host', 'ok', 'msg', 'models'} (None = untested), then refresh the
    badges. Persisting it is the caller's job (set_ollama_test)."""
    AI_TESTED[provider] = value
    refresh_ai_badges()


def refresh_ai_badges():
    """Recompute the status-bar AI badges (no-op before the status bar exists)."""
    fn = _AI_BADGE_REFRESH[0]
    if fn is not None:
        fn()


# ─────────────────────────────────────────────
# gui — declarative (matrix-driven) widget construction
# ─────────────────────────────────────────────
class gui:
    """Builds the application's widgets from declarative *matrices* — a list of
    rows where each row is one widget and its columns are its full config (id,
    type, label, size, variable, command, layout, …). Adding or editing a widget
    is therefore editing a data row, not code. Widget/variable handles are stored
    back onto the app object so the app's logic keeps addressing them by name.

    It also builds the top toolbar (a responsive input row split 50/50 between
    Target URL and Scope, over an action row) and the status bar."""

    def __init__(self, app):
        """Hold references to the owning app and its root window."""
        self.app = app
        self.root = app.root
        self.toolbar = None
        # Universal Copy / Paste on every Text & Entry (right-click menu + the
        # Ctrl-C / Ctrl-V keys), installed once at the widget-class level.
        install_clipboard_bindings(self.root)
        # Esc leaves the focused text box / line, in every window.
        install_escape_deselect(self.root)
        # Chicago-95 alert dialogs (no dotted focus ring around the buttons).
        install_styled_messageboxes()

    # ── generic matrix → widgets builder ──────────────────────────────
    @staticmethod
    def _font(key):
        """Resolve a row's 'font' column: a C[...] key, an explicit tuple, or
        the default body font."""
        if key is None:
            return C['font']
        if isinstance(key, str):
            return C.get(key, C['font'])
        return key

    def _make_var(self, row):
        """Create + register the row's bound variable on the app, if any."""
        if not row.get('var'):
            return None
        var = (tk.BooleanVar() if row.get('var_kind') == 'bool'
               else tk.StringVar())
        if 'var_value' in row:
            var.set(row['var_value'])
        setattr(self.app, row['var'], var)
        return var

    def _make_widget(self, parent, row, var, cmd):
        """Create the widget for a row. The optional 'opts' column is a dict of
        extra constructor kwargs passed straight through (so any widget option
        is settable from the matrix — 'every widget config possible')."""
        typ = row.get('type', 'label')
        opts = dict(row.get('opts', {}))
        if typ == 'label':
            kw = {'bg': C['bg'], 'font': self._font(row.get('font'))}
            if var is not None:
                kw['textvariable'] = var
            else:
                kw['text'] = row.get('text', '')
            if 'fg' in row:
                kw['fg'] = row['fg']
            kw.update(opts)
            return tk.Label(parent, **kw)
        if typ == 'entry':
            return Entry95(parent, textvariable=var, width=row.get('width', 10),
                           show=row.get('show', ''), **opts)
        if typ == 'button':
            kw = {'command': cmd}
            for k in ('bg', 'fg', 'state'):
                if k in row:
                    kw[k] = row[k]
            kw.update(opts)
            return Btn(parent, text=row.get('text', ''), **kw)
        if typ == 'checkbutton':
            kw = {'text': row.get('text', ''), 'variable': var, 'command': cmd,
                  'bg': C['bg'], 'activebackground': C['bg'],
                  'selectcolor': C['window'], 'highlightthickness': 0,
                  'font': self._font(row.get('font'))}
            kw.update(opts)
            return tk.Checkbutton(parent, **kw)
        if typ == 'progress':
            return Chicago95Progress(parent, width=row.get('width', 150),
                                     height=row.get('height', 16))
        if typ == 'statusbox':
            return StatusBox(parent, size=row.get('size', 18))
        return None

    def _register(self, w, row):
        """Store the widget on the app under its 'attr' and apply 'bind' rows."""
        if row.get('attr'):
            setattr(self.app, row['attr'], w)
        for ev, mname in row.get('bind', []):
            w.bind(ev, lambda e, m=mname: getattr(self.app, m)())

    def build_bar(self, parent, matrix):
        """Flat bar build (no groups/reflow): pack each row's widget directly,
        honouring side/padx/pady/fill/expand. Used for the statusbar."""
        for row in matrix:
            var = self._make_var(row)
            cmd = getattr(self.app, row['command']) if row.get('command') else None
            w = self._make_widget(parent, row, var, cmd)
            if w is None:
                continue
            pk = {'side': row.get('side', 'left'),
                  'padx': row.get('padx', 0), 'pady': row.get('pady', 0)}
            if 'fill' in row:
                pk['fill'] = row['fill']
            if row.get('expand'):
                pk['expand'] = True
            w.pack(**pk)
            self._register(w, row)

    # ── toolbar matrix + build ────────────────────────────────────────
    def build_toolbar(self):
        """Top toolbar in two rows. The input row stretches to fill the window:
        Target URL (label + entry) takes the left half, Scope the right half. The action row holds
        Tech Scan, the Modes selector, Scan/Stop, progress, status, Report and
        Settings. Per-host credentials are entered on demand during an Auth scan
        (toggled in Manage browser-scan / fuzzer-scan; no global user/pass
        fields)."""
        app = self.app
        self.toolbar = tk.Frame(self.root, bg=C['bg'])
        self.toolbar.pack(fill='x')

        def mkvar(name, value=''):
            """Create a StringVar, store it on the app as `name`, and return it."""
            v = tk.StringVar(value=value)
            setattr(app, name, v)
            return v

        # ── Row 1: inputs (URL | Scope) ──
        top = tk.Frame(self.toolbar, bg=C['bg'])
        top.pack(fill='x', padx=4, pady=(3, 1))

        # Input row: two equal halves — 'Target URL:' + entry on the left,
        # 'Scope:' + entry on the right. Each half is its own frame; both
        # columns share a uniform group, so they always split the row 50/50.
        halves = []
        for col in (0, 1):
            half = tk.Frame(top, bg=C['bg'])
            half.grid(row=0, column=col, sticky='ew', padx=2, pady=1)
            half.grid_columnconfigure(1, weight=1)
            top.grid_columnconfigure(col, weight=1, uniform='input_half')
            halves.append(half)

        def lbl(parent, text):
            """Build a bold toolbar label."""
            return tk.Label(parent, text=text, bg=C['bg'], font=C['font_b'])

        app.target_ent = Entry95(halves[0], textvariable=mkvar('target_var'),
                                 width=18)
        app.target_ent.bind('<Return>', lambda e: app._scan_start())
        attach_tooltip(app.target_ent,
                       'The URL to scan (e.g. https://example.com). Press Enter '
                       'to start the scan.')
        # Scope (glob/regex) sits to the right of the URL: it constrains the crawl
        # AND the proxy — out-of-scope requests are never sent. '*' is a wildcard;
        # comma/newline separates OR'd patterns. Empty = no restriction. Committing
        # (Enter) re-applies it to a running proxy.
        app.scope_ent = Entry95(halves[1], textvariable=mkvar('scope_var'),
                                width=18)
        app.scope_ent.bind('<Return>', lambda e: app._apply_scope())
        attach_tooltip(app.scope_ent,
                       "Limit the crawl and proxy to matching URLs. '*' is a "
                       'wildcard; separate patterns with commas. Blank = no limit.')
        # Per-host auth is handled by the Auth-scan popup (toggled in Manage
        # browser-/fuzzer-scan). The crawl is unbounded (no max-pages cap);
        # concurrency is set in Scan Settings ▸ Manage browser-scan.
        for half, text, ent in ((halves[0], 'Target URL:', app.target_ent),
                                (halves[1], 'Scope:', app.scope_ent)):
            lbl(half, text).grid(row=0, column=0, sticky='w', padx=(0, 4))
            ent.grid(row=0, column=1, sticky='ew')

        # ── Row 2: actions ──
        bot = tk.Frame(self.toolbar, bg=C['bg'])
        bot.pack(fill='x', padx=4, pady=(1, 3))
        # Scan Results sits in a pixel-sized holder: _align_tech_scan() widens it
        # until the Scan Settings dropdown's right border lines up with the Site
        # Structure panel's right border.
        self._tech_holder = tk.Frame(bot, bg=C['bg'])
        self._tech_holder.pack(side='left', padx=2)
        self._tech_holder.pack_propagate(False)
        app.tech_scan_btn = Btn(self._tech_holder, text='Scan Results',
                                command=app._open_scan_results)
        app.tech_scan_btn.pack(fill='both', expand=True)
        self._tech_holder.config(width=app.tech_scan_btn.winfo_reqwidth(),
                                 height=app.tech_scan_btn.winfo_reqheight())
        self._build_modes_menu(bot)
        # (Auth scan moved to the Scan Settings popups: a checkbox in Manage
        # browser-scan and in Manage fuzzer-scan — see App._scan_start.)
        # (Probe POST is gone — discovered non-GET endpoints are auto-probed when
        # their path is allowlisted + non-destructive; control it in the
        # Scan Settings ▸ Manage browser-scan popup.)
        app.scan_btn = Btn(bot, text='  SCAN TARGET  ', command=app._scan_start,
                           bg=C['go_bg'], fg=C['action_fg'])
        app.scan_btn.pack(side='left', padx=2)
        app.stop_btn = Btn(bot, text=' STOP ', command=app._scan_stop,
                           bg=C['stop_bg'], fg=C['action_fg'], state='disabled')
        app.stop_btn.pack(side='left', padx=2)
        app.progress = Chicago95Progress(bot, width=150, height=16)
        app.progress.pack(side='left', padx=6)
        # Single state box right of the loading bar: yellow pause (paused on an
        # intercepted request), green check (concluded) or red X (failed).
        app.status_box = StatusBox(bot, size=18)
        app.status_box.pack(side='left', padx=2)
        self._settings_btn = Btn(bot, text='⚙ Settings',
                                 command=app._open_settings)
        self._settings_btn.pack(side='right', padx=2)
        # (Collaborator (OAST) now lives under the Tools section of every Options ▾
        # dropdown — the standalone toolbar button was removed.)
        # (Import HAR now lives in the Proxy panel's Options ▾ menu, wired via
        # ProxyPanel(on_import_har=...); Add Headers moved into the Manage Proxy
        # popup as an editor section.)

    def _build_modes_menu(self, parent):
        """The Scan Settings dropdown (static-label scroll_menu — same look as the others):
        two grouped choices that are always both active — the scan INTENSITY
        (Stealth / Normal / Aggressive) and the scan TYPE (Browser / Fuzzing). The
        active choice in each group is marked ●; the menu reopens after a pick so
        you can set the other group too."""
        app = self.app
        # scan_mode_var stays on DEFAULT_SCAN_MODE: the Intensity picker was removed
        # (pacing is the per-scan Delay, Tech breadth is Passive/Active), but the
        # mode constant still drives the crawl/fuzz caps and probe breadth.
        app.scan_mode_var = tk.StringVar(value=DEFAULT_SCAN_MODE)
        app.scan_type_var = tk.StringVar(value='browser')

        def pick_type(v):
            app.scan_type_var.set(v)
            app._status(f'Scan type: {v.capitalize()}')
            btn.open_menu()

        def items():
            # Intensity (Stealth/Normal/Aggressive) was removed: pacing is now the
            # per-scan Delay (Manage popups) and the Tech Scan's Passive/Active.
            out = [(divider('Type'), None)]
            out += mark_rows((('browser', 'Browser'), ('fuzzing', 'Fuzzing'),
                              ('tech', 'Tech')),
                             lambda v: app.scan_type_var.get() == v, pick_type,
                             on='●', off='○')
            out.append((divider('Manage'), None))
            out += [('Manage tech-scan…', app._open_manage_tech_scan),
                    ('Manage fuzzer-scan…', app._open_manage_fuzzer_scan),
                    ('Manage browser-scan…', app._open_manage_browser_scan)]
            return out
        btn = scroll_menu(parent, 'Scan Settings', items, width=14)
        btn.pack(side='left', padx=2)
        self._scan_settings_btn = btn

    # ── statusbar matrix + build ──────────────────────────────────────
    def statusbar_matrix(self):
        """One row per status-bar widget: the status/log line (left, stretches),
        then — packed right-to-left — both AI badges (Ollama on the left, Claude
        on its right; each OFF/ERR/ON on its own, see ai_badge_state, recomputed
        by refresh_ai_badges) and the Proxy badge (ON :port / OFF, see
        proxy_badge_state, recomputed by refresh_proxy_badge)."""
        rows = [
            {'type': 'label', 'var': 'status_var', 'var_value': 'Ready',
             'attr': 'status_lbl',
             'side': 'left', 'fill': 'x', 'expand': True,
             # width=1 keeps the label's *requested* width tiny so a long status
             # message never forces the window wider; fill+expand stretches it to
             # the free space and _status() clips the text to fit (… suffix).
             'opts': {'anchor': 'w', 'padx': 6, 'width': 1}},
        ]
        settings = getattr(self.app, 'settings', None) or {}
        # side='right' packs the first-appended badge rightmost, so _ai_badges is
        # ordered Claude-then-Ollama to render Ollama on the left, Claude on the
        # right; the Proxy badge (appended last) sits left of both.
        for label, available in self._ai_badges():
            text, fg = ai_badge_state(label, settings, available)
            rows.append({'type': 'label', 'side': 'right',
                         'attr': f'{label.lower()}_badge',
                         'text': f'{label}: {text}', 'fg': fg,
                         'opts': {'padx': 8, 'relief': 'sunken'}})
        text, fg = proxy_badge_state(getattr(self.app, 'proxy', None))
        rows.append({'type': 'label', 'side': 'right', 'attr': 'proxy_badge',
                     'text': text, 'fg': fg,
                     'opts': {'padx': 8, 'relief': 'sunken'}})
        return rows

    def _ai_badges(self):
        """Both status-bar AI badges, in packing order (rightmost first): Claude
        (the `claude` CLI present) then Ollama (the ollama library present), so
        they render Ollama-left / Claude-right. Each (label, available) is scored
        independently by ai_badge_state — OFF until tested, ERR only on a failed
        test, OK on a passed one."""
        return [('Claude', claude_cli_available()),
                ('Ollama', OLLAMA_AVAILABLE)]

    def refresh_ai_badges(self):
        """Recompute both AI badges' OFF/ON/ERR text and colour from the app's
        saved settings and this session's Test Connection results."""
        settings = getattr(self.app, 'settings', None) or {}
        for label, available in self._ai_badges():
            w = getattr(self.app, f'{label.lower()}_badge', None)
            if w is None:
                continue
            text, fg = ai_badge_state(label, settings, available)
            try:
                w.config(text=f'{label}: {text}', fg=fg)
            except tk.TclError:
                pass

    def refresh_proxy_badge(self):
        """Recompute the Proxy badge from the controller's live state."""
        w = getattr(self.app, 'proxy_badge', None)
        if w is None:
            return
        text, fg = proxy_badge_state(getattr(self.app, 'proxy', None))
        try:
            w.config(text=text, fg=fg)
        except tk.TclError:
            pass

    def build_statusbar(self):
        """Create the bottom status bar from the statusbar matrix."""
        sb = tk.Frame(self.root, bg=C['bg'], relief='sunken', bd=1)
        sb.pack(side='bottom', fill='x')
        self.statusbar = sb
        self.build_bar(sb, self.statusbar_matrix())
        _AI_BADGE_REFRESH[0] = self.refresh_ai_badges
        _PROXY_BADGE_REFRESH[0] = self.refresh_proxy_badge

    # ── main area (Site Structure | Proxy, with the inspector below) ──────
    def build_main(self):
        """Build the main work area: a horizontal split with the Site Structure
        tree on the left (narrow, ~1/5) and the Proxy panel on the right, and the
        node Inspector spanning the full width below both. Handles are stored on
        the app."""
        app = self.app
        main = tk.Frame(self.root, bg=C['bg'])
        main.pack(fill='both', expand=True, padx=4, pady=4)

        # Inspector first (bottom, full width, fixed height) so the split above
        # claims the rest.
        app.info_panel = InfoPanel(main, ai=app.ai,
                                   on_new_node=app._add_edited_node,
                                   on_open_browser=app.open_node_in_browser,
                                   on_open_console=app._open_console)
        app.info_panel.pack(side='bottom', fill='x', pady=(4, 0))
        # A touch taller than before (300) to make room for the inspector's new
        # bottom Search bar without squeezing the Request/Response boxes; the top
        # Site Structure | Proxy split (expand=True) gives up the extra ~34px.
        app.info_panel.configure(height=334)
        app.info_panel.pack_propagate(False)
        # The Overview fields sit as far below the tab strip as the Scope field
        # sits below the window's top border (Links gives up that height).
        app.info_panel.align_fields_to(app.scope_ent)

        # Top: fixed Site Structure | Proxy split. Site Structure is pinned to a
        # left column just wide enough to hold its dropdown row with symmetric
        # left/right margins (a container with pack_propagate off, sized after the
        # row is realised); the Proxy panel fills the rest. The 4px gap before the
        # Proxy panel matches the inspector's 4px gap below.
        top = tk.Frame(main, bg=C['bg'])
        top.pack(side='top', fill='both', expand=True)
        self._ss_left = tk.Frame(top, bg=C['bg'], width=220)
        self._ss_left.pack(side='left', fill='y')
        self._ss_left.pack_propagate(False)
        app.graph_panel = GraphPanel(self._ss_left, on_select=app._node_selected,
                                     on_clear=app._clear,
                                     on_save_json=app._save_json,
                                     on_save_json_all=app._save_json_all,
                                     on_load_json=app._load_json,
                                     on_delete=app._delete_node,
                                     on_deselect=app._node_deselected,
                                     scope_var=app.scope_var,
                                     on_open_console=app._open_console,
                                     on_deleted=app._graph_nodes_changed)
        app.graph_panel.pack(fill='both', expand=True)
        app.proxy_panel = ProxyPanel(top, controller=app.proxy,
                                     on_open_browser=app._open_browser,
                                     on_save_node=app._save_proxy_saved_node,
                                     on_repeat_node=app._repeat_proxy_saved_node,
                                     on_fuzz_node=app._fuzz_proxy_saved_node,
                                     is_scan_active=app._scan_active,
                                     on_intercept_change=app._on_intercept_change,
                                     on_import_har=app.import_har,
                                     on_export_har=app.export_har,
                                     on_manage_proxy=app._open_manage_proxy,
                                     on_open_console=app._open_console)
        app.proxy_panel.pack(side='left', fill='both', expand=True, padx=(4, 0))
        # Scan ↔ intercept are mutually exclusive: sync the button lock now.
        app._lock_scan_intercept()
        # Repeater (R) and Fuzzer (F) sends are logged into the proxy history.
        set_history_sink(app.proxy_panel.record_external)
        # Shrink the left column to fit the dropdown row exactly (symmetric gaps),
        # and refit it whenever the style changes: another style's font is wider
        # or narrower, and a column fitted to the old one clipped its dropdowns.
        self.root.after(120, self._fit_site_structure)
        self._ss_left._on_style = lambda: self.root.after(
            50, self._fit_site_structure)
        # Scan Results follows the Site Structure column's right border (column
        # refit, window resize, style change).
        for w in (self._ss_left, self._scan_settings_btn):
            w.bind('<Configure>', lambda _e: self._align_tech_scan(), add='+')
        self._tech_holder._on_style = lambda: self.root.after(
            80, self._align_tech_scan)
        # Let the graph's right-click node menu drive the inspector's tools, and
        # give the proxy controller a way to paint trapped flows.
        app.graph_panel.info_panel = app.info_panel
        app.info_panel.graph_panel = app.graph_panel
        if app.proxy is not None:
            app.proxy_panel.set_controller(app.proxy)

    # The style whose Site Structure width every style uses.
    _SS_REF_STYLE = 'Cyberpunk'

    def _btn_req_in(self, b, font):
        """Requested width of Btn `b` if it were drawn in `font` (another style's
        font): a dropdown by its label + char width (dd_width_px), any other
        button by its text."""
        from tkinter import font as _tkfont
        cur = b.cget('font')
        label = getattr(b, '_dd_label', None)
        if label is not None:
            chars = getattr(b, '_dd_chars', 0)
            # Tk's padding around the text (border, padx, its own extra px).
            # A stretched dropdown's text is padded to its stretched width, so
            # its inset was taken before it was stretched (dd_fill).
            inset = getattr(b, '_dd_inset', None)
            if inset is None:
                inset = b.winfo_reqwidth() - dd_width_px(label, chars, cur)
            return inset + dd_width_px(label, chars, font)
        t = str(b.cget('text'))
        return (b.winfo_reqwidth() - _tkfont.Font(font=cur).measure(t)
                + _tkfont.Font(font=font).measure(t))

    def _ss_natural_in(self, font, gap):
        """Site Structure column width that just holds its control row in
        `font`: the Domain dropdown at its natural width, the `gap`, Options,
        plus the row's padding and the panel border."""
        gp = self.app.graph_panel
        dom, opt = gp.subdomain_btn, gp._options_btn
        pad = sum(2 * int(w.pack_info().get('padx', 0))
                  for w in (gp._domain_holder, opt))
        # dom/opt paddings already include one 4 px pair; `gap` replaces it.
        return (self._btn_req_in(dom, font) + self._btn_req_in(opt, font)
                + pad + (gap - 4) + 2 * 4 + 2 * 2)

    def _align_tech_scan(self):
        """Lay out the Site Structure column and the toolbar row above it:

        * the column is as wide as it is in the Cyberpunk style, in EVERY style
          (computed with Cyberpunk's font; never narrower than its own control
          row needs in the current font);
        * Scan Results widens so the Scan Settings dropdown's right border lines
          up with the column's right border (if its label alone pushes the
          dropdown further, the column widens to it instead);
        * the Domain dropdown stretches until its gap to Options equals the
          gap between the Collaborator and Settings buttons."""
        try:
            holder, btn = self._tech_holder, self.app.tech_scan_btn
            dd, col = self._scan_settings_btn, self._ss_left
            gp = self.app.graph_panel
            self.root.update_idletasks()
            # Measure only what is really on screen: before the dropdown/column
            # are drawn Tk reports a 1 px width, which made the dropdown's right
            # border read as its LEFT one (Scan Results ended up aligned instead).
            # Try again shortly; the <Configure> bindings also re-run this.
            if not (dd.winfo_ismapped() and col.winfo_ismapped()
                    and dd.winfo_width() > 1 and col.winfo_width() > 1):
                self.root.after(100, self._align_tech_scan)
                return
            # The Domain↔Options gap mirrors the standard toolbar inter-button
            # spacing: every toolbar Btn packs with padx=2, so adjacent buttons
            # sit 4px apart. (This used to be measured off the Collaborator→
            # Settings pair, but the Collaborator button was removed.)
            gap = 4
            ref = STYLES[self._SS_REF_STYLE]
            ref_font = (_first_family(ref['font_stack']), C['font'][1])
            cx = col.winfo_rootx()
            # Where the Scan Settings dropdown's right border lands in the
            # reference style, with Scan Results at its natural width there.
            dd_right_ref = (holder.winfo_rootx() - cx
                            + self._btn_req_in(btn, ref_font)
                            + dd.winfo_rootx() - (holder.winfo_rootx()
                                                  + holder.winfo_width())
                            + self._btn_req_in(dd, ref_font))
            natural = self._ss_natural_in(C['font'], gap)
            width = max(natural, self._ss_natural_in(ref_font, gap), dd_right_ref)
            self._ss_natural = width
            right = dd.winfo_rootx() + dd.winfo_width()
            want = max(btn.winfo_reqwidth(),
                       holder.winfo_width() + (cx + width - right))
            h = btn.winfo_reqheight()
            if (want, h) != (int(holder.cget('width')),
                             int(holder.cget('height'))):
                holder.config(width=want, height=h)
            right += want - holder.winfo_width()
            col_w = max(width, right - cx)
            if col_w != int(col.cget('width')):
                col.config(width=col_w)
            # Domain: fill the control row up to `gap` before Options.
            dh, opt = gp._domain_holder, gp._options_btn
            ctrl_w = col_w - 2 * 4 - 2 * 2
            pads = sum(2 * int(w.pack_info().get('padx', 0)) for w in (dh, opt))
            dw = max(1,
                     ctrl_w - opt.winfo_reqwidth() - pads - (gap - 4))
            dh_h = gp.subdomain_btn.winfo_reqheight()
            if (dw, dh_h) != (int(dh.cget('width')), int(dh.cget('height'))):
                dh.config(width=dw, height=dh_h)
        except (AttributeError, tk.TclError):
            pass

    def _fit_site_structure(self):
        """(Re)lay out the Site Structure column — see _align_tech_scan."""
        try:
            self.app.graph_panel.update_idletasks()
            self._align_tech_scan()
        except Exception:
            pass


