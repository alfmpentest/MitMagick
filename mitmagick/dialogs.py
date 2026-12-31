# ── mitmagick/dialogs.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.



def _auth_dep_available(key):
    """Whether the optional backend dependency for auth type `key` is installed.
    NTLM needs the optional `requests_ntlm` package (flag REQUESTS_NTLM_AVAILABLE,
    same <NAME>_AVAILABLE convention as deps.py); every other type is stdlib
    (mTLS included). Missing OR False = unavailable, so the user sees the hint
    rather than picking an NTLM path that would error at request time."""
    if key != 'ntlm':
        return True
    return bool(globals().get('REQUESTS_NTLM_AVAILABLE', False))


def _append_dep_hint(frame, key, row):
    """Add a small red hint row under a credential-field grid when `key`'s
    optional dependency is missing (non-blocking: backend degrades gracefully,
    so the row is still selectable — the hint just explains why it won't run)."""
    if _auth_dep_available(key):
        return
    tk.Label(frame,
             text="⚠ requires the 'requests_ntlm' package — install it to use NTLM",
             bg=C['bg'], fg=C['err'], font=C['font']).grid(
                 row=row, column=0, columnspan=2, sticky='w', padx=2, pady=(4, 0))


# Optional anti-CSRF auto-refresh (feature #13): the Repeater/Fuzzer each show an
# "Auto-refresh CSRF token" checkbox (default OFF). When ON, the send passes the
# active CSRF config into send_raw_request(..., csrf=...); both the provider
# registration (set_csrf_config_provider, called by app.py at startup) and the
# lookup (get_csrf_config) live in backend's helpers — we only read it here.
def _csrf_arg(enabled):
    """The `csrf=` value for send_raw_request: backend's active CSRF config when
    the toggle is on, else None (unchanged behaviour). Never raises."""
    if not enabled:
        return None
    try:
        return get_csrf_config()
    except Exception:
        return None

# ─────────────────────────────────────────────
# Settings dialog
# ─────────────────────────────────────────────
APP_VERSION = '1.3.6'   # shown in Settings ▸ About next to the name

# Settings ▸ Change log: (version, one line per new feature / fix) for every
# published version. Add the new version's lines here when publishing it; the
# tab sorts them by version number, so the order here doesn't matter.
CHANGELOG = (
    ('1.0.0', (
        'First release.',
    )),
    ('1.1.0', (
        'llama.cpp and Strata engines beside Ollama',
        'Install list with every Unsloth GGUF chat model, one section per model',
        '(O) abliterated variant for every model that has one',
        'GGUF quant choice (UD-IQ4_XS, UD-Q4_K_M, UD-Q4_K_XL)',
        'GPU and RAM detection, with size and fit mark (✓ ◐ ✗) per model',
        'Install warnings for incompatible setups, never blocking',
        'Install log popup with progress bar and Abort',
        'Split GGUF models merged and imported into Ollama',
        'Temperature, top_p and num_ctx sliders',
        "Model dropdown shows the Install list's names",
        'Raw models: Modelfile and build script removed',
        'All Manage AI selections saved on Apply/OK',
    )),
    ('1.1.1', (
        'install.sh now installs the Ollama server (not just its Python '
        'client), warning only if it fails',
    )),
    ('1.1.2', (
        'Change log tab in Settings, before About',
        'Status bar log line stays one line (line breaks removed)',
        "Ollama Model dropdown reads '(no models installed)' when a passed "
        'test finds no models',
    )),
    ('1.1.3', (
        'App version and Change log updated on every publish',
    )),
    ('1.1.4', (
        'Manage AI no longer cuts its buttons when opened with Claude selected',
    )),
    ('1.1.5', (
        "Quant lists only what the picked model has, or 'None available'",
        'Install warns when Ollama is too old for the model',
        '(O) models look in 5 Hugging Face repos instead of 3',
        "Chat says what to do when Ollama can't load a model",
    )),
    ('1.1.6', (
        'Wizard knowledge base now teaches web-security concepts directly '
        'instead of narrating a third-party training course and its labs',
        'Every Burp Suite / PortSwigger / Web Security Academy brand and '
        'product mention removed from the knowledge base, Tips, cheat sheets, '
        'examples, README and code comments, each replaced with its MitMagick '
        'equivalent',
        'OAST Collaborator feature renamed to Servitor everywhere, including '
        'the fuzzer token (§COLLAB§ → §SERV§); saved settings are migrated '
        'automatically',
    )),
    ('1.1.7', (
        'Restored the sample media fixtures and their generator so the media '
        'test suite no longer fails with FileNotFoundError',
        'Stopped the broad media/ gitignore rule from excluding the committed '
        'test fixtures',
    )),
    ('1.1.8', (
        'The Wizard now loads its MitMagick operating manual as the leading '
        'system message on every AI backend and grounds answers in MitMagick\'s '
        'own Examples and cheat sheets, so its guidance maps onto real tools',
        'The install list rates a Mixture-of-Experts model too big to hold '
        'whole as runnable on the Strata engine (◔), streaming its idle experts '
        'off the SSD, instead of marking it too big to load',
    )),
    ('1.1.9', (
        'Bundled the attack-surface data (gitleaks secret rules and retire.js '
        'vulnerable-library definitions) that a packaging gitignore rule had '
        'excluded, so the Possible Attack Surface scanner finds secrets and '
        'vulnerable libraries on a fresh install instead of falling back to a '
        'tiny built-in rule set',
        'Bundled the attack-wordlist index the file picker reads, so its '
        'built-in attack Places appear on a fresh install',
    )),
    ('1.1.10', (
        "Manage AI's Provider dropdown shows Local instead of Ollama",
        "The status bar's Ollama badge is now Local",
    )),
    ('1.2.0', (
        'Proto-polluter: a client-side prototype-pollution scanner and exploit '
        'builder that drives a headless browser to find pollution sources, scan '
        'for gadgets, and generate an alert(1) proof-of-concept URL',
        'Repeater JS render: an Options toggle that sends via a headless browser '
        "running the page's JavaScript (final DOM + JS events) instead of a raw "
        'HTTP send',
    )),
    ('1.2.1', (
        'Wizard popup: ON/OFF button for the AI engine, with its live '
        'state (Ollama online, Claude online, Server offline)',
        'Changing the engine or provider in Manage AI turns the '
        'previous engine off on Apply / OK',
        'Each engine (Ollama, llama.cpp, Strata) has its own Host',
        'llama.cpp serves every downloaded model without starting it by '
        'hand',
        'install.sh also installs Strata',
        "The Model list shows only the selected engine's models",
        'install.sh only installs: it no longer leaves the Ollama and '
        'Tor services it installs running',
    )),
    ('1.3.0', (
        'Renamed Proto-polluter to DOMer and gave it a mode dropdown that '
        'switches between its tools, a DOM-Invader-style DOM-vulnerability '
        'workbench',
        'DOMer source \u2192 sink (canary) tracer: inject a canary into query, '
        'hash, cookie, localStorage, sessionStorage, postMessage and form-field '
        'sources and report every DOM-XSS sink it reaches, with JavaScript stack '
        'traces and an auto-click/auto-fire option',
        'DOMer prototype pollution adds cookie and web-message (postMessage) '
        'source vectors alongside query and hash',
        'DOMer postMessage monitor and replay: watch the messages a page '
        'receives and send a crafted message to probe for sinks',
        'DOMer augmented-DOM view: snapshot the live DOM with shadow roots '
        'expanded',
    )),
    ('1.3.1', (
        'DOMer results are shown in sortable tables with scrollbars, like '
        'History',
        'DOMer read-only text boxes have vertical and horizontal '
        'scrollbars',
        "DOMer Options menu: pick the mode in Type, set each type's "
        'sources, auto-click, target URL and highlighted canary in Manage',
        'Each DOMer type keeps its own log, with its own Clear log',
        'DOMer title bar shows the current type and target URL',
        'DOMer no longer stays stuck as busy when the type is switched '
        'during a scan',
        'Menu rows that share a label now each run their own action',
    )),
    ('1.3.2', (
        'Scan Settings has a Set target section: Set target URL and Set '
        'scope each open a small popup',
        "The main window's toolbar is a single row, without the Target URL "
        'and Scope fields',
    )),
    ('1.3.3', (
        "DOMer action buttons sit in the popup's bottom left corner",
        'DOMer Options menu is on the same line as the labels',
        'DOMer Augmented DOM view has its missing label',
    )),
    ('1.3.4', (
        'Examples: each DOMer-solvable DOM / prototype-pollution / '
        'web-message lab gains a DOMer solution alongside the manual one',
        'Tips: the client-side prototype-pollution source and gadget '
        'theory pages show how DOMer finds them',
        'Knowledge base: the DOM XSS and prototype-pollution automation '
        'notes name DOMer',
    )),
    ('1.3.5', (
        'Settings Global tab now shows only the controls the current choice '
        'uses (Disabled hides all, Auto shows the auto panel, Manual shows the '
        'manual fields) instead of greying them out',
    )),
    ('1.3.6', (
        'DOMer Options ▾ now has a View section: Reset view (clears table '
        'sorts and shows every column) and a Columns submenu to show/hide '
        "each table's columns",
        'DOMer labels no longer carry helper text in parentheses or after a '
        'dash',
    )),
)


def _version_key(v):
    """Sort key for a 'X.Y.Z' version string (numeric, so 1.10 > 1.9)."""
    return tuple(int(p) if p.isdigit() else 0
                 for p in str(v).lstrip('vV').split('.'))


def changelog_text(entries=CHANGELOG):
    """The Change log tab's text: one 'vX.Y.Z: <change>' line per feature / fix,
    ordered by version number (oldest first; a version's lines keep their
    order)."""
    lines = []
    for ver, items in sorted(entries, key=lambda e: _version_key(e[0])):
        lines.extend('v%s: %s' % (ver, item) for item in items)
    return '\n'.join(lines)


def _about_hat_photo(target_px=28):
    """The app icon (mitmagick-icons/mitmagick-ico.png — the same image as the
    window icon) sized for the About title (28px), or None when the file or
    Pillow/Tk can't load it (title shows text only). Requires a Tk root."""
    path = os.path.join(_node_icon_dir(), 'mitmagick-ico.png')
    if not os.path.isfile(path):
        return None
    try:
        from PIL import Image, ImageTk
        im = Image.open(path).convert('RGBA').resize(
            (target_px, target_px), Image.LANCZOS)
        return ImageTk.PhotoImage(im)
    except Exception:
        pass
    try:
        img = tk.PhotoImage(file=path)
        f = max(1, round(img.width() / target_px))
        return img.subsample(f, f)
    except Exception:
        return None


# Uniform width (chars) of every OK / Apply / Cancel button in the settings
# popups, so the three line up as one even-sized group.
_DLG_BTN_W = 8


class _SettingsPopup(ModalToplevel):
    """Base for the FIXED-size settings popups — Settings plus the Manage AI /
    Proxy / Browser-scan / Fuzzer-scan popups. Lays out a bottom button bar
    (uniform-width Cancel · Apply · OK on the right, an optional left slot via
    `_build_left_buttons`) and a body built by `_build_body`. Apply hands the
    subclass's changed keys (`_gather()`, a partial dict) to `on_apply(patch)`,
    which merges them into the app's live settings — so two popups open at once
    never overwrite each other's keys with stale copies."""
    _TITLE = 'Settings'
    _SIZE = (480, 400)

    def __init__(self, parent, settings, on_apply):
        """Copy the current settings, build the button bar + body and centre the
        dialog (at its fixed `_SIZE`) over `parent`."""
        super().__init__(parent, resizable=False)
        self.settings = dict(settings)
        self.on_apply = on_apply
        self.title(self._TITLE)
        self.configure(bg=C['bg'])

        # Buttons first so the OK/Apply/Cancel bar is reserved at the bottom
        # before the body claims the remaining space: the dialog has a fixed
        # height, and packing the bar after an expanding body let it get
        # squeezed off the bottom.
        self._build_buttons()
        body = tk.Frame(self, bg=C['bg'])
        body.pack(fill='both', expand=True, padx=8, pady=6)
        self._build_body(body)

        self.update_idletasks()
        w, h = self._SIZE
        # Grow past the nominal size when the content needs more room (e.g. a
        # larger font), so nothing on the right/bottom edge gets cut.
        rw, rh = self._content_size()
        w = max(w, rw)
        h = max(h, rh)
        px = parent.winfo_rootx() + parent.winfo_width()  // 2 - w // 2
        py = parent.winfo_rooty() + parent.winfo_height() // 2 - h // 2
        self.geometry(f'{w}x{h}+{max(px, 0)}+{max(py, 0)}')

    def _build_body(self, body):
        """Build the dialog's content into `body` (subclass hook)."""
        raise NotImplementedError

    def _content_size(self):
        """The (width, height) the content needs; the dialog is never smaller
        (subclass hook, e.g. to size for a layout that isn't shown yet)."""
        return self.winfo_reqwidth(), self.winfo_reqheight()

    def _build_buttons(self):
        """Build the Cancel / Apply / OK bar (all the same width), bottom right;
        `_build_left_buttons` may add actions on the bottom left."""
        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(side='bottom', fill='x', padx=8, pady=6)
        Btn(bar, text='OK', width=_DLG_BTN_W,
            command=self._ok).pack(side='right', padx=4)
        Btn(bar, text='Apply', width=_DLG_BTN_W,
            command=self._apply).pack(side='right', padx=4)
        Btn(bar, text='Cancel', width=_DLG_BTN_W,
            command=self.destroy).pack(side='right', padx=4)
        self._build_left_buttons(bar)

    def _build_left_buttons(self, bar):
        """Bottom-left actions (subclass hook; none by default)."""

    def _gather(self) -> dict:
        """The settings keys this dialog edits, from its widgets (subclass hook)."""
        return {}

    def _apply(self):
        """Gather this dialog's keys and hand them to the app to merge, persist
        and apply (without closing the dialog)."""
        patch = self._gather()
        self.settings.update(patch)
        self.on_apply(patch)
        refresh_ai_badges()

    def _ok(self):
        """Apply the settings and close the dialog."""
        self._apply()
        try:
            self.destroy()
        except Exception:
            pass


class SettingsDialog(_SettingsPopup):
    """The Settings dialog: interface options (font size), the session Logs and
    the About tab. (AI, Proxy and Performance moved to their own Manage popups:
    Guidance ▸ AI-Helper ▸ Manage AI, Proxy Options ▸ Manage proxy, Scan Settings ▸ Manage browser-scan /
    fuzzer-scan.)"""
    _TITLE = 'Settings'
    _SIZE = (480, 540)

    def __init__(self, parent, settings, on_apply, ai=None,
                 get_log=None, clear_log=None, initial_tab=None):
        """`get_log`/`clear_log` back the Logs tab; `initial_tab='logs'` opens
        straight on it."""
        self.ai = ai
        self.get_log = get_log
        self.clear_log = clear_log
        super().__init__(parent, settings, on_apply)
        if initial_tab == 'logs':
            self.select_logs()

    # ── Tabs ────────────────────────────────
    def _build_body(self, body):
        """Build the notebook with the Global, Interface, Logs, Change log and
        About tabs."""
        nb = ttk.Notebook(body)
        nb.pack(fill='both', expand=True)
        self._nb = nb
        self._tab_global(nb)
        self._tab_interface(nb)
        self._tab_logs(nb)
        self._tab_changelog(nb)
        self._tab_about(nb)

    def _tab_global(self, nb):
        """Build the Global tab (first): request anonymisation. When ON, every
        request MitMagick sends has its identifying headers rewritten so tool
        fingerprints (e.g. sqlmap's UA) never leak. Two ways, chosen by Mode:
        Auto (a random realistic identity, per-session or per-request) or Manual
        (the user's own values below; a blank field keeps that header's default).
        Disabled hides everything below the master toggle; Auto shows only the
        auto controls; Manual shows only the manual fields (like Manage AI, which
        shows only the selected provider's row)."""
        page = tk.Frame(nb, bg=C['bg'], padx=12, pady=10)
        nb.add(page, text='Global')
        page.columnconfigure(1, weight=1)

        def _mklabel(text, r):
            lab = tk.Label(page, text=text, bg=C['bg'], font=C['font_b'], anchor='w',
                           width=14)
            lab.grid(row=r, column=0, sticky='nw', pady=6)
            return lab

        # ── Master toggle: Anonymize requests Enable / Disable ──
        _mklabel('Anonymize:', 0)
        self._anon_var = tk.StringVar(
            value='enable' if self.settings.get('anonymize_requests', False)
            else 'disable')
        arow = tk.Frame(page, bg=C['bg'])
        arow.grid(row=0, column=1, sticky='w', padx=(2, 0), pady=6)
        self._anon_master_cbs = exclusive_checks(
            arow, self._anon_var, [('enable', 'Enable'), ('disable', 'Disable')],
            command=self._anon_refresh_state)
        for cb in self._anon_master_cbs:
            cb.config(padx=0)
            attach_tooltip(cb, 'Rewrite the identifying headers (User-Agent and, '
                               'for Chromium identities, matching client hints) of '
                               'EVERY request MitMagick sends — proxy, crawl, '
                               'probes, Repeater/Fuzzer/Race/WebSocket and the '
                               'external CLI tools — so probes are not fingerprinted.')

        # ── Mode: Auto / Manual (shown only while anonymisation is enabled) ──
        self._anon_mode_lbl = _mklabel('Mode:', 1)
        self._anon_mode_var = tk.StringVar(
            value='manual' if self.settings.get('anonymize_mode', 'auto') == 'manual'
            else 'auto')
        self._anon_mode_row = mrow = tk.Frame(page, bg=C['bg'])
        mrow.grid(row=1, column=1, sticky='w', padx=(2, 0), pady=6)
        self._anon_mode_cbs = exclusive_checks(
            mrow, self._anon_mode_var, [('auto', 'Auto'), ('manual', 'Manual')],
            command=self._anon_refresh_state)
        for cb in self._anon_mode_cbs:
            cb.config(padx=0)
        attach_tooltip(self._anon_mode_cbs[0], 'Auto: a random realistic browser '
                       'identity picked at runtime. Manual: pin your own values '
                       'in the fields below.')

        self._anon_sep = ttk.Separator(page, orient='horizontal')
        self._anon_sep.grid(row=2, column=0, columnspan=2, sticky='ew', pady=8)

        # ── Auto panel: rotation + the active identity. Spans both columns (no
        #    label), so the New identity button sits at the extreme left. ──
        self._anon_auto_panel = auto = tk.Frame(page, bg=C['bg'])
        auto.grid(row=3, column=0, columnspan=2, sticky='ew', pady=6)
        auto.columnconfigure(1, weight=1)
        self._anon_perreq_var = tk.IntVar(
            value=1 if self.settings.get('anonymize_per_request', False) else 0)
        self._anon_perreq_cb = tk.Checkbutton(
            auto, text='New identity on every request', bg=C['bg'],
            activebackground=C['bg'], selectcolor=C['window'], highlightthickness=0,
            takefocus=0, font=C['font'], anchor='w', variable=self._anon_perreq_var,
            command=self._anon_refresh_state)
        self._anon_perreq_cb.grid(row=0, column=0, columnspan=2, sticky='w')
        attach_tooltip(self._anon_perreq_cb, 'OFF: one random identity for the whole '
                       'run (like sqlmap --random-agent) — least suspicious. ON: a '
                       'fresh identity for every request.')
        # New identity button (extreme left) + the active identity shown in a
        # read-only 3-line textbox on the same line.
        self._anon_newid_btn = Btn(auto, text='New identity',
                                   command=self._anon_new_identity)
        self._anon_newid_btn.grid(row=1, column=0, sticky='nw', pady=(6, 0))
        self._anon_ua_box = Text95(auto, height=3, width=52, wrap='word')
        self._anon_ua_box.configure(state='disabled')
        self._anon_ua_box.grid(row=1, column=1, sticky='ew', padx=(8, 0),
                               pady=(6, 0))

        # ── Manual panel: one textline per identifying header. The label is on
        #    its own line; the fields sit UNDER it, left-justified. (Only one of
        #    the Auto / Manual panels is ever shown, so no divider between them.) ──
        self._anon_manual_lbl = tk.Label(page, text='Manual headers:', bg=C['bg'],
                                         font=C['font_b'], anchor='w')
        self._anon_manual_lbl.grid(row=5, column=0, columnspan=2, sticky='w',
                                   pady=(6, 2))
        self._anon_manual_panel = man = tk.Frame(page, bg=C['bg'])
        man.grid(row=6, column=0, columnspan=2, sticky='w', pady=2)
        saved_manual = self.settings.get('anonymize_manual_headers', {}) or {}
        saved_lower = {str(k).lower(): v for k, v in saved_manual.items()}
        self._anon_manual_vars = {}
        self._anon_manual_entries = {}
        for i, field in enumerate(ANON_MANUAL_FIELDS):
            tk.Label(man, text=field + ':', bg=C['bg'], font=C['font'], anchor='w'
                     ).grid(row=i, column=0, sticky='w', pady=2, padx=(0, 6))
            var = tk.StringVar(value=str(saved_lower.get(field.lower(), '') or ''))
            ent = Entry95(man, textvariable=var, width=46)
            ent.grid(row=i, column=1, sticky='w', pady=2)
            self._anon_manual_vars[field] = var
            self._anon_manual_entries[field] = ent

        self._anon_refresh_state()

    def _anon_new_identity(self):
        """Re-roll the per-session random identity and refresh the preview."""
        try:
            reroll_identity()
        except Exception:
            dbg_exc('rerolling anon identity', cat='ui')
        self._anon_update_preview()

    def _anon_update_preview(self):
        """Show the User-Agent the Auto identity would use right now in the
        read-only 3-line identity textbox."""
        box = getattr(self, '_anon_ua_box', None)
        if box is None:
            return
        try:
            ua = session_profile()['ua']
        except Exception:
            ua = ''
        try:
            box.configure(state='normal')
            box.delete('1.0', 'end')
            box.insert('1.0', ua)
            box.configure(state='disabled')
        except tk.TclError:
            pass

    def _anon_refresh_state(self, *_a):
        """Show only the controls the current choice uses (like Manage AI showing
        one provider's row): Disabled hides everything below the master toggle;
        Auto shows the Mode switch, the separator and the Auto panel; Manual shows
        the Mode switch, the separator and the Manual fields."""
        enabled = self._anon_var.get() == 'enable'
        manual = self._anon_mode_var.get() == 'manual'

        def _vis(widget, on):
            if widget is None:
                return
            try:
                widget.grid() if on else widget.grid_remove()
            except tk.TclError:
                pass

        # Mode switch + divider: shown only while anonymisation is enabled.
        _vis(getattr(self, '_anon_mode_lbl', None), enabled)
        _vis(getattr(self, '_anon_mode_row', None), enabled)
        _vis(getattr(self, '_anon_sep', None), enabled)
        # Auto panel: shown only when enabled AND in Auto mode.
        _vis(getattr(self, '_anon_auto_panel', None), enabled and not manual)
        # Manual label + fields: shown only when enabled AND in Manual mode.
        man_on = enabled and manual
        _vis(getattr(self, '_anon_manual_lbl', None), man_on)
        _vis(getattr(self, '_anon_manual_panel', None), man_on)
        self._anon_update_preview()

    def _tab_interface(self, nb):
        """Build the Interface tab (font size, help tooltips, style)."""
        page = tk.Frame(nb, bg=C['bg'], padx=12, pady=10)
        nb.add(page, text='Interface')
        page.columnconfigure(1, weight=1)

        tk.Label(page, text='Font Size:', bg=C['bg'], font=C['font_b'],
                 anchor='w', width=14).grid(row=0, column=0, sticky='w', pady=8)
        self._font_var = tk.IntVar(value=self.settings.get('font_size', 8))
        tk.Spinbox(page, textvariable=self._font_var, from_=7, to=14, increment=1,
                   width=5, bg=C['window'], fg=C['black'], relief='sunken',
                   bd=2, font=C['font']).grid(row=0, column=1, sticky='w',
                                              padx=(6, 0), pady=8)

        tk.Label(page, text='Tooltips:', bg=C['bg'], font=C['font_b'],
                 anchor='w', width=14).grid(row=1, column=0, sticky='w', pady=8)
        self._tooltips_var = tk.StringVar(
            value='enable' if self.settings.get('show_tooltips', True)
            else 'disable')
        trow = tk.Frame(page, bg=C['bg'])
        # padx (2,0) + the checkbuttons' own padx=0 line the 'Enable' indicator
        # square up with the Font Size spinbox's left edge above it.
        trow.grid(row=1, column=1, sticky='w', padx=(2, 0), pady=8)
        for cb in exclusive_checks(trow, self._tooltips_var,
                                   [('enable', 'Enable'), ('disable', 'Disable')]):
            cb.config(padx=0)

        tk.Label(page, text='Style:', bg=C['bg'], font=C['font_b'],
                 anchor='w', width=14).grid(row=2, column=0, sticky='w', pady=8)
        self._style_var = tk.StringVar(
            value=style_name(self.settings.get('ui_style')))

        def _pick_style(name):
            self._style_var.set(name)
            _menu_btn_settext(self._style_btn, name)
            self._style_btn.open_menu()
        self._style_btn = scroll_menu(
            page, self._style_var.get(),
            lambda: mark_rows([(n, n) for n in STYLE_NAMES],
                              lambda n: self._style_var.get() == n,
                              _pick_style, on='●', off='○'),
            # Fixed: room for the longest name and its ▾, whichever is picked.
            width=max(map(len, STYLE_NAMES)) + 3)
        self._style_btn.grid(row=2, column=1, sticky='w', padx=(6, 0), pady=8)
        attach_tooltip(self._style_btn, "The app's colours and fonts. Applies to "
                                        'every open window as soon as you press '
                                        'Apply or OK.')

    def _tab_logs(self, nb):
        """Build the Logs tab — a read-only view of the session status log with
        a button to clear it."""
        page = tk.Frame(nb, bg=C['bg'], padx=10, pady=8)
        nb.add(page, text='Logs')
        self._logs_page = page

        bar = tk.Frame(page, bg=C['bg'])
        bar.pack(fill='x')
        self._log_title = tk.Label(bar, text='Session log:', bg=C['bg'],
                                   font=C['font_b'])
        self._log_title.pack(side='left')
        Btn(bar, text='Clear Log', command=self._clear_logs).pack(side='right')
        # Right side, left to right: ☐ Verbose · Open log file · Clear Log.
        Btn(bar, text='Open log file',
            command=self._open_log_file).pack(side='right', padx=(0, 10))
        # Verbose toggle: swap the view between the readable session log and the
        # full diagnostic channel (every operation, outcome and swallowed error).
        self._verbose_var = tk.IntVar(value=0)
        tk.Checkbutton(bar, text='Verbose', variable=self._verbose_var,
                       bg=C['bg'], activebackground=C['bg'],
                       selectcolor=C['window'], highlightthickness=0,
                       takefocus=0, font=C['font'], anchor='w',
                       command=self._refresh_logs).pack(side='right', padx=(0, 6))

        tw = tk.Frame(page, bg=C['bg'])
        tw.pack(fill='both', expand=True, pady=(4, 0))
        self._log_txt = dual_scrollbars(Text95(tw, width=40, height=8))

        # Footer: where the verbose file lives (clickable path is informational).
        try:
            _p = debug_log_path()
        except Exception:
            _p = None
        self._log_path_lbl = tk.Label(
            page, text=(f'Debug log file: {_p}' if _p
                        else 'Debug log file: (in-memory only)'),
            bg=C['bg'], fg=C['black'], font=C['font'], anchor='w')
        self._log_path_lbl.pack(fill='x', pady=(4, 0))

        self._refresh_logs()

    def _refresh_logs(self):
        """Fill the log view from the chosen source — the readable session log,
        or (Verbose) the full diagnostic ring — coloured per line by kind (the
        same rules as the splash and the status line, logstyle.py)."""
        verbose = bool(getattr(self, '_verbose_var', None)
                       and self._verbose_var.get())
        if verbose:
            try:
                text = debug_log_text()
            except Exception:
                text = ''
            self._log_title.config(text='Debug log (verbose):')
            empty = '(no debug entries yet)'
        else:
            text = self.get_log() if self.get_log else ''
            self._log_title.config(text='Session log:')
            empty = '(no log entries yet)'
        self._log_txt.delete('1.0', 'end')
        if text:
            log_insert(self._log_txt, text, C)
        else:
            self._log_txt.insert('1.0', empty)
        text_log_end(self._log_txt)          # logs open at the LAST line, col 1

    def _open_log_file(self):
        """Open today's verbose log file in the OS default viewer."""
        try:
            path = debug_log_path()
        except Exception:
            path = None
        if path and open_external(path):
            dbg_info('opened debug log file', cat='ui', path=path)
        else:
            dbg_warn('debug log file unavailable to open', cat='ui')

    def select_logs(self):
        """Switch the notebook to the Logs tab (used when opened from a log line)."""
        try:
            self._nb.select(self._logs_page)
        except Exception:
            pass

    def _clear_logs(self):
        """Clear the active log (the session log, or the verbose ring when the
        Verbose view is on) and empty the on-screen view."""
        verbose = bool(getattr(self, '_verbose_var', None)
                       and self._verbose_var.get())
        if verbose:
            try:
                debug_log_clear()
            except Exception:
                pass
        elif self.clear_log:
            self.clear_log()
        self._log_txt.set_content('')

    def _tab_changelog(self, nb):
        """Build the Change log tab: a read-only text box (the same widget as the
        Logs tab's) listing every published change, one 'vX.Y.Z: …' line each,
        ordered by version number."""
        page = tk.Frame(nb, bg=C['bg'], padx=10, pady=8)
        nb.add(page, text='Change log')
        self._changelog_page = page
        tk.Label(page, text='Change log:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x')
        tw = tk.Frame(page, bg=C['bg'])
        tw.pack(fill='both', expand=True, pady=(4, 0))
        self._changelog_txt = dual_scrollbars(Text95(tw, width=40, height=8))
        self._changelog_txt.set_content(changelog_text())

    def _tab_about(self, nb):
        """Build the About tab (name + version, description and the tools it
        uses)."""
        page = tk.Frame(nb, bg=C['bg'], padx=14, pady=14)
        nb.add(page, text='About')

        # Everything is gridded straight onto the page: the title (hat icon on
        # its left, via compound) and the two text lines span both columns, then
        # the tool bullets fill column 0 top-down, then column 1.
        # Title row: hat + 'MITMAGICK', then the version on the same line —
        # all caps, bold mono, black.
        head = tk.Frame(page, bg=C['bg'])
        head.grid(row=0, column=0, columnspan=2, sticky='w')
        hat = _about_hat_photo()
        title = tk.Label(head, text='MITMAGICK', bg=C['bg'], fg=C['black'],
                         font=(C['mono'][0], 12, 'bold'))
        if hat is not None:
            title.config(image=hat, compound='left', padx=0)
            title._hat_img = hat        # keep a ref so Tk doesn't drop it
        title.pack(side='left')
        # Same size as the title; centred so both texts share the hat's middle.
        tk.Label(head, text='v' + APP_VERSION, bg=C['bg'], fg=C['black'],
                 font=(C['mono'][0], 12, 'bold')).pack(side='left', padx=(8, 0))
        tk.Label(page, text='AI-powered MitM proxy tool.',
                 bg=C['bg'], fg=C['black'], font=C['font']).grid(
            row=1, column=0, columnspan=2, sticky='w', pady=(4, 10))

        tk.Label(page, text='Tools used:', bg=C['bg'], fg=C['black'],
                 font=C['font_b']).grid(row=2, column=0, columnspan=2,
                                        sticky='w')
        tools = ('Selenium', 'Requests', 'BeautifulSoup4', 'Cryptography',
                 'Pillow', 'NetworkX', 'Matplotlib', 'h2', 'PySocks',
                 'requests-ntlm', 'Ollama',
                 'Firefox ESR', 'certutil (NSS)', 'WhatWeb', 'Nmap', 'wafw00f',
                 'httpx', 'Tor', 'hashcat', 'hashid', 'bcrypt',
                 'python-Wappalyzer', 'dnspython', 'python-whois')
        per_col = (len(tools) + 1) // 2
        for i, tool in enumerate(tools):
            col, row = divmod(i, per_col)
            tk.Label(page, text='•  ' + tool, bg=C['bg'], fg=C['black'],
                     font=C['font']).grid(row=3 + row, column=col, sticky='w',
                                          padx=(8, 0) if col == 0 else (24, 0))
        # Attribution for the bundled learning material (Tips / Cheat sheets /
        # Examples), under the tools list, spanning both columns.
        tk.Label(page, text='Tips, Cheat Sheets and Examples from BurpSuite Academy',
                 bg=C['bg'], fg=C['black'], font=C['font']).grid(
            row=3 + per_col, column=0, columnspan=2, sticky='w', pady=(12, 0))

    def _gather(self) -> dict:
        """The Global + Interface tab keys."""
        return {'font_size': int(self._font_var.get()),
                'show_tooltips': self._tooltips_var.get() == 'enable',
                'ui_style': self._style_var.get(),
                'anonymize_requests': self._anon_var.get() == 'enable',
                'anonymize_mode': self._anon_mode_var.get(),
                'anonymize_per_request': bool(self._anon_perreq_var.get()),
                'anonymize_manual_headers': {
                    field: var.get().strip()
                    for field, var in self._anon_manual_vars.items()
                    if var.get().strip()}}


class AISettingsDialog(_SettingsPopup):
    """Manage AI (Options ▾ ▸ Guidance ▸ AI-Helper ▸ Manage AI): pick the provider
    (local Ollama — host + a model from the server's models — or the Claude Code
    CLI), test the connection (its result is kept between sessions), toggle the
    Wizard character, and clear the Wizard's chat history / distilled memory."""
    _TITLE = 'Manage AI'
    _SIZE = (655, 320)
    _NO_MODEL = '(run Test first)'   # Ollama placeholder until models load
    _EMPTY_MODEL = '(no models installed)'  # a passed test, but the server has none
    # Gaps of the Ollama install cluster (right of Provider): before the cluster,
    # after the 'Install:' label, and before the Install-model button. Shared by
    # the build and _wizard_button_slots, which places the memory buttons there
    # for BOTH providers (computed even while the cluster is hidden).
    _IROW_GAP, _ILBL_GAP, _IGO_GAP = 12, 6, 8
    _ERR_MODEL = 'ERR: not connected'  # shown in the Model dropdown on a failed test

    def __init__(self, parent, settings, on_apply,
                 on_clear_wizard_chat=None, on_clear_wizard_memory=None):
        """`on_clear_wizard_chat`/`on_clear_wizard_memory` back the Wizard
        memory buttons (they reset an open Wizard's in-session state)."""
        self.on_clear_wizard_chat = on_clear_wizard_chat
        self.on_clear_wizard_memory = on_clear_wizard_memory
        super().__init__(parent, settings, on_apply)

    def _build_body(self, body):
        """Build the provider picker and the selected provider's config (Ollama:
        host + model on one line; Claude: model), the shared connection test, and
        the Wizard character / memory controls. The label/input rows share one
        aligned grid, so the provider dropdown keeps its place when the panel
        swaps."""
        page = tk.Frame(body, bg=C['bg'], padx=6, pady=4)
        page.pack(fill='both', expand=True)
        page.columnconfigure(1, weight=1)
        # label-column width; Provider / Host / Ollama-model / Claude-model share
        # one width (FIELDW). INSTW fits the LONGEST installable name (plus the ▾
        # and padding) so the install dropdown never resizes as you change the
        # selection. INLBLW is the fixed width of the inline 'Install:' / 'Host:'
        # labels, so the install dropdown and the Host textline left-align.
        LBLW, FIELDW = 12, 22
        INSTW = 23     # catalog names are cut to fit (see _dd_short below)
        INLBLW = len('Install:')
        row = 0

        def _lbl(text, r):
            lab = tk.Label(page, text=text, bg=C['bg'], font=C['font_b'],
                           anchor='w', width=LBLW)
            lab.grid(row=r, column=0, sticky='w', pady=5)
            return lab

        def _sep(r):
            s = ttk.Separator(page, orient='horizontal')
            s.grid(row=r, column=0, columnspan=2, sticky='ew', pady=7)
            return s

        # ── Wizard animation toggle + memory controls, all on one line (spans
        #    both columns so the long label doesn't widen the Provider/Model
        #    column below). ──
        self._wizard_enabled_var = tk.StringVar(
            value='enable' if self.settings.get('wizard_enabled', True)
            else 'disable')
        # 'ew' so the row spans the full width: the two memory buttons below are
        # repositioned (by _align_wizard_buttons) to sit over the Ollama install
        # dropdown / Install-model button, which live near the right border.
        self._wrow = wrow = tk.Frame(page, bg=C['bg'])
        wrow.grid(row=row, column=0, columnspan=2, sticky='ew', pady=5)
        # Invisible strut: placed widgets don't size their parent, so without it
        # the row is only as tall as the label/checkboxes and clips the two
        # memory buttons placed over the install cluster (sized in
        # _align_wizard_buttons to the buttons' height).
        self._wrow_strut = tk.Frame(wrow, bg=C['bg'], width=1, height=1)
        self._wrow_strut.pack(side='left')
        tk.Label(wrow, text='Wizard animation:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(side='left', padx=(0, 8))
        for cb in exclusive_checks(wrow, self._wizard_enabled_var,
                                   [('enable', 'Enable'), ('disable', 'Disable')]):
            cb.config(padx=0)
            attach_tooltip(cb, 'Disable to remove the animated wizard. Its speech '
                               'balloon becomes a plain text box; the chat, Analyze '
                               'and Test Scheduler keep working.')
        # Packed for the first paint; _align_wizard_buttons then places each one
        # over the install dropdown / Install-model button (Ollama), or repacks
        # them here (Claude, where that cluster is hidden).
        self._clear_chat_btn = Btn(wrow, text='Clear chat history',
                                   command=self._clear_wizard_chat)
        self._clear_chat_btn.pack(side='left', padx=(16, 0))
        self._clear_mem_btn = Btn(wrow, text='Clear AI memory',
                                  command=self._clear_wizard_memory)
        self._clear_mem_btn.pack(side='left', padx=(8, 0))
        row += 1
        _sep(row); row += 1

        # ── Line 1 — Provider (always shown), with its line-mate on the right:
        #    the Ollama install cluster, or (Claude) the Log in button. ──
        _lbl('Provider:', row)
        self._prow = tk.Frame(page, bg=C['bg'])
        # 'ew' + col-1 weight: the frame fills the line, so the Claude login
        # button can sit on the far-right border.
        self._prow.grid(row=row, column=1, sticky='ew', pady=5)
        self._provider_var = tk.StringVar(
            value='Claude' if self.settings.get('ai_provider') == 'claude'
            else 'Local')
        self._provider_btn = styled_dropdown(
            self._prow, self._provider_var, ['Local', 'Claude'],
            command=lambda _v: self._sync_provider(), width=FIELDW)
        self._provider_btn.pack(side='left')
        attach_tooltip(self._provider_btn,
                       'Local: a model server you run (Ollama, llama.cpp or '
                       'Strata). Claude: the Claude Code '
                       'CLI driven as a persistent session — no API key, it uses '
                       "the CLI's own login.")

        # Ollama install cluster (right of Provider): pick a popular model + pull
        # it onto the server. Packed into _prow by _sync_provider for Ollama.
        self._irow = tk.Frame(self._prow, bg=C['bg'])
        # Fixed label width (== the 'Host:' label below), so the install dropdown
        # and the Host textline share the same left border.
        self._install_lbl = tk.Label(self._irow, text='Install:', bg=C['bg'],
                                     font=C['font_b'], anchor='w', width=INLBLW)
        self._install_lbl.pack(side='left', padx=(0, self._ILBL_GAP))
        # The model last picked to install (saved), else the default; the list
        # is filled (sized and rated) by _sync_engine_state.
        saved_install = self.settings.get('gguf_install') or DEFAULT_INSTALL
        self._install_var = tk.StringVar(value=saved_install)
        i_opts, i_divs = [saved_install], set()
        self._install_btn = styled_dropdown(
            self._irow, self._install_var, i_opts, width=INSTW, dividers=i_divs,
            command=lambda _v: self._check_quants())
        self._install_btn.pack(side='left')
        # A catalog name longer than the button is shown cut (the list shows it
        # whole), so a long GGUF name never stretches the dialog.
        self._install_btn._dd_short = lambda v, n=INSTW - 4: fit_text(
            gguf_label_name(v), n)
        # Sized (in characters) to fit the WIDEST of its own label and the
        # 'Clear AI memory' button that _align_wizard_buttons places over it —
        # otherwise that button inherits a too-narrow width and gets cut.
        # (With Claude, 'Log in to Claude' takes this button's slot and size.)
        self._install_go = Btn(self._irow, text='Install model',
                               width=max(len('Install model'),
                                         len('Clear AI memory')),
                               command=self._install_model)
        self._install_go.pack(side='left', padx=(self._IGO_GAP, 0))
        attach_tooltip(self._install_btn,
                       'Every chat model Unsloth publishes as GGUF on Hugging Face, '
                       'one section per model with all its versions, at the Quant '
                       'below. Ollama: pulled onto the server (joins the Model '
                       'list). llama.cpp / Strata: downloaded to ~/.mitmagick/'
                       'models. Downloads can be tens of GB.')

        # Claude login (right of Provider, Claude only): starts the CLI sign-in
        # silently (opens the browser). Packed into _prow by _sync_provider.
        self._claude_login_btn = Btn(self._prow, text='Log in to Claude',
                                     command=self._claude_login)
        attach_tooltip(self._claude_login_btn,
                       'Sign in to the Claude Code CLI — opens your browser '
                       '(no terminal). The Claude provider rides that login, no '
                       'API key. After signing in, Test Connection.')
        row += 1

        # ── Line 2 — Model, with its line-mate on the right: the Ollama Host (the
        #    model dropdown first, then Host), or (Claude) nothing. ──
        cfg_row = row
        self._omodel_lbl = _lbl('Model:', cfg_row)
        self._orow = tk.Frame(page, bg=C['bg'])
        # 'ew' so the Host entry can stretch rightward across the line; a trailing
        # spacer (sized by _align_wizard_buttons) trims the fill so the entry's
        # right border lands exactly on the Install-model button's right border.
        self._orow.grid(row=cfg_row, column=1, sticky='ew', pady=5)
        saved_model = self._model_label(self.settings.get('wizard_model', ''))
        if saved_model == 'wizard-ai':      # the removed custom model — not a pick
            saved_model = ''
        self._wizard_model_var = tk.StringVar(value=saved_model or self._NO_MODEL)
        # Model dropdown as wide as Provider/Host (FIELDW).
        # Built on the placeholder: a long saved name (hf.co/…) shown before
        # _dd_short is set would grow the button for good.
        self._model_btn = styled_dropdown(
            self._orow, self._wizard_model_var, [self._NO_MODEL], width=FIELDW)
        self._model_btn.pack(side='left')
        # Models are shown by the name the Install list uses (the server's own
        # name, e.g. hf.co/<org>/<Repo>-GGUF:<quant>, stays the value), and both
        # the button and its list keep one fixed width: long names are cut.
        self._model_names = {}
        # Each engine has its own model pick (engine key → served model name):
        # the saved one belongs to the saved engine. _sync_engine swaps them.
        self._shown_engine = engine_key(
            engine_label(self.settings.get('ollama_engine', 'ollama')))
        self._engine_picks = {
            self._shown_engine: self.settings.get('wizard_model', '')}
        # ... and its own Host (engine key → URL), swapped the same way.
        self._engine_hosts = engine_hosts(self.settings)
        self._model_btn._dd_label = self._model_shown
        self._model_btn._dd_fixed = True
        self._model_btn._dd_short = lambda v, n=FIELDW - 4: fit_text(
            self._model_shown(v), n)
        self._model_btn._dd_chars = FIELDW       # never wider than this
        self._wizard_model_var.set(saved_model or self._NO_MODEL)
        fill_dropdown(self._model_btn, [saved_model] if saved_model
                      else [self._NO_MODEL])
        attach_tooltip(self._model_btn,
                       'The model the Wizard chats through — only those served by '
                       'the Engine below. Lists them (grouped by family) after '
                       'a successful Test Connection, and reads "ERR: not connected" '
                       'if it fails. Names are the ones the Install list uses.')
        self._host_inline_lbl = tk.Label(self._orow, text='Host:', bg=C['bg'],
                                         font=C['font_b'], anchor='w', width=INLBLW)
        self._host_inline_lbl.pack(side='left', padx=(12, 6))
        self._host_var = tk.StringVar(
            value=self._engine_hosts[self._shown_engine])
        self._host_entry = Entry95(self._orow, textvariable=self._host_var,
                                   width=FIELDW)
        # fill+expand lets the entry grow past its FIELDW natural width; the
        # trailing spacer absorbs the remainder of the line so the entry stops at
        # the Install-model button's right border (width set in _align_wizard_buttons).
        self._host_entry.pack(side='left', fill='x', expand=True)
        self._host_spacer = tk.Frame(self._orow, bg=C['bg'], width=0)
        self._host_spacer.pack(side='left')
        attach_tooltip(self._host_entry, 'Base URL of the selected engine\'s server; '
                       'each engine keeps its own. Defaults: Ollama '
                       'http://localhost:11434, llama.cpp http://localhost:8081, '
                       'Strata http://localhost:8082.')

        # ── Line 3 (Ollama only) — Engine, with its line-mate on the right: the
        #    GGUF Quant applied when installing a Hugging Face GGUF model. ──
        eng_row = cfg_row + 1
        self._engine_lbl = _lbl('Engine:', eng_row)
        self._erow = tk.Frame(page, bg=C['bg'])
        self._erow.grid(row=eng_row, column=1, sticky='ew', pady=5)
        self._engine_var = tk.StringVar(
            value=engine_label(self.settings.get('ollama_engine', 'ollama')))
        self._engine_btn = styled_dropdown(
            self._erow, self._engine_var,
            [lbl for lbl, _k in OLLAMA_ENGINES],
            command=lambda _v: self._sync_engine(), width=FIELDW)
        self._engine_btn.pack(side='left')
        attach_tooltip(self._engine_btn,
                       'The local engine serving the model. Ollama: its own API '
                       '(Install pulls models onto it). llama.cpp (llama-server) '
                       'and Strata: the OpenAI-style /v1 API at Host (Install '
                       'downloads the GGUF to ~/.mitmagick/models). Each engine '
                       'has its own Host. Applying another engine turns the '
                       'previous one off; turn this one on with the ON/OFF '
                       'button of the Wizard popup.')
        self._quant_lbl = tk.Label(self._erow, text='Quant:', bg=C['bg'],
                                   font=C['font_b'], anchor='w', width=INLBLW)
        self._quant_lbl.pack(side='left', padx=(12, 6))
        quant = self.settings.get('gguf_quant', DEFAULT_GGUF_QUANT)
        self._quant_var = tk.StringVar(
            value=quant if quant in GGUF_QUANTS else DEFAULT_GGUF_QUANT)
        self._quant_held = None     # the user's quant while its model lacks it
        self._quants_known = {}     # model name → its available quants
        self._quants_asked = set()  # model names being looked up
        self._quant_btn = styled_dropdown(
            self._erow, self._quant_var, list(GGUF_QUANTS),
            command=self._pick_quant,
            width=max(len(q) for q in GGUF_QUANTS) + 5)
        self._quant_btn.pack(side='left')
        attach_tooltip(self._quant_btn,
                       'GGUF quantization used by Install: 4-bit or higher only, '
                       'as 3-bit '
                       'loses too much quality. UD-IQ4_XS is the smallest, UD-Q4_K_M '
                       'the standard 4-bit, UD-Q4_K_XL the most accurate. The '
                       'Install list shows each model\'s size at this quant. '
                       'Only the quants the picked model has are listed.')

        # ── Line 4 (Ollama only) — the detected hardware the install list is
        #    rated against (✓ fits the GPU · ◐ needs RAM offload · ✗ too big). ──
        hw_row = eng_row + 1
        self._hw_lbl = _lbl('Hardware:', hw_row)
        self._hw_text = tk.Label(page, text=hardware_summary(HW_INFO[0]),
                                 bg=C['bg'], font=C['font'], anchor='w')
        self._hw_text.grid(row=hw_row, column=1, sticky='w', pady=5)
        attach_tooltip(self._hw_text,
                       'Detected GPU (VRAM) and system RAM. Whether a model runs is '
                       'about memory, not speed: in the Install list ✓ = fits in '
                       'the GPU (fast), ◐ = fits in GPU + RAM (part runs on the '
                       'CPU, slower), ✗ = too big for this machine. On the Strata '
                       'engine, ◔ = a Mixture-of-Experts model too big to hold '
                       'whole, but run by streaming its idle experts off the SSD '
                       '(slower still). Sizes are estimates at the chosen Quant.')

        # ── Line 5 (Ollama only) — sampling sliders, side by side: temperature,
        #    top_p and the context window (num_ctx), each with its value. ──
        smp_row = hw_row + 1
        self._smp_lbl = _lbl('Sampling:', smp_row)
        self._srow = tk.Frame(page, bg=C['bg'])
        self._srow.grid(row=smp_row, column=1, sticky='w', pady=2)

        def num(key, default, lo, hi):
            try:
                return min(hi, max(lo, float(self.settings.get(key, default))))
            except (TypeError, ValueError):
                return default
        self._temp_var = tk.DoubleVar(value=num('temperature', 0.7, 0.0, 2.0))
        self._top_p_var = tk.DoubleVar(value=num('top_p', 0.95, 0.05, 1.0))
        ctx = int(num('num_ctx', 8192, NUM_CTX_STEPS[0], NUM_CTX_STEPS[-1]))
        self._ctx_var = tk.IntVar(value=min(
            range(len(NUM_CTX_STEPS)), key=lambda i: abs(NUM_CTX_STEPS[i] - ctx)))
        self._temp_scale = self._slider(
            'Temp', self._temp_var, 0.0, 2.0, 0.05, lambda v: '%.2f' % v,
            'Temperature: randomness of the replies. Low (0.2-0.5) = focused and '
            'repeatable, high (1+) = more varied. Default 0.7.')
        self._top_p_scale = self._slider(
            'top_p', self._top_p_var, 0.05, 1.0, 0.05, lambda v: '%.2f' % v,
            'top_p (nucleus sampling): only the most likely words whose chances '
            'add up to this are considered. Lower = safer wording. Default 0.95.')
        self._ctx_scale = self._slider(
            'num_ctx', self._ctx_var, 0, len(NUM_CTX_STEPS) - 1, 1,
            lambda v: '%dK' % (NUM_CTX_STEPS[int(round(v))] // 1024),
            'num_ctx: the context window in tokens — how much chat, page and '
            'knowledge-base text the model sees at once. Bigger uses more memory '
            '(and slows a model that already needs RAM offload). Applied by '
            'Ollama per chat; llama.cpp / Strata take it when the server starts '
            '(llama-server -c). Default 8K.')

        # Claude model: same row/column as Model+Host, so Provider keeps its place.
        self._cmodel_lbl = _lbl('Model:', cfg_row)
        c_opts, c_divs = claude_model_sections()
        self._claude_model_var = tk.StringVar(
            value=claude_model_label(self.settings.get('claude_model', 'default')))
        self._claude_model_btn = styled_dropdown(
            page, self._claude_model_var, c_opts, width=FIELDW, dividers=c_divs)
        self._claude_model_btn.grid(row=cfg_row, column=1, sticky='w', pady=5)
        attach_tooltip(self._claude_model_btn,
                       'Which Claude model to chat through, grouped by family. '
                       "'Default' leaves the choice to the CLI.")
        # grid-managed rows per provider (the install cluster / login button are
        # pack-managed inside _prow and toggled separately in _sync_provider).
        self._ollama_rows = (self._omodel_lbl, self._orow,
                             self._engine_lbl, self._erow,
                             self._hw_lbl, self._hw_text,
                             self._smp_lbl, self._srow)
        self._claude_rows = (self._cmodel_lbl, self._claude_model_btn)
        row += 4

        # (Test Connection and the status indicator live in the bottom button bar,
        #  on the Apply line — see _build_left_buttons.)

        # Show the active provider's fields and its last test. Editing the Ollama
        # host makes it untested again (Ollama only — it must not clobber a shown
        # Claude result).
        self._sync_provider()
        self._host_var.trace_add('write', lambda *_a: (
            self._provider_var.get() != 'Claude'
            and self._show_test(self._ollama_test())))
        # Align the two memory buttons over the install cluster, and stretch the
        # Host entry to the Install-model button — once the geometry is settled,
        # and again whenever the dialog is resized.
        self._align_pending = False
        self.bind('<Configure>', self._align_wizard_buttons_soon, add='+')
        self.after_idle(self._align_wizard_buttons)

    def _content_size(self):
        """Size for the Ollama layout even when the dialog opens on Claude: the
        memory buttons and 'Log in to Claude' sit at the Ollama install
        cluster's spots, so a Claude-sized (narrower) dialog cut them off. The
        cluster and Ollama rows are shown just to measure, then hidden again."""
        if self._provider_var.get() != 'Claude':
            return super()._content_size()
        self._irow.pack(side='left', padx=(self._IROW_GAP, 0))
        for w in self._ollama_rows:
            w.grid()
        try:
            self.update_idletasks()
            return super()._content_size()
        finally:
            self._irow.pack_forget()
            for w in self._ollama_rows:
                w.grid_remove()
            self.update_idletasks()

    def _align_wizard_buttons_soon(self, _event=None):
        """Coalesce the bursts of <Configure> events a resize fires into a single
        deferred alignment pass (idle), so we re-measure once things settle."""
        if getattr(self, '_align_pending', False):
            return
        self._align_pending = True
        try:
            self.after_idle(self._align_wizard_buttons)
        except tk.TclError:
            self._align_pending = False

    def _wizard_button_slots(self):
        """The Ollama geometry of the two Wizard-memory buttons, relative to the
        wizard row: ((x, w, h) of the install dropdown, (x, w, h) of the
        Install-model button). Computed from the Provider dropdown's right edge
        plus the cluster's natural sizes and gaps, so it is the SAME whether or
        not the cluster is shown — Claude mode uses the Ollama positions too."""
        pb, lbl = self._provider_btn, self._install_lbl
        drop, go = self._install_btn, self._install_go
        x0 = (pb.winfo_rootx() + pb.winfo_width() - self._wrow.winfo_rootx()
              + self._IROW_GAP)
        drop_x = x0 + lbl.winfo_reqwidth() + self._ILBL_GAP
        go_x = drop_x + drop.winfo_reqwidth() + self._IGO_GAP
        return ((drop_x, drop.winfo_reqwidth(), drop.winfo_reqheight()),
                (go_x, go.winfo_reqwidth(), go.winfo_reqheight()))

    def _align_wizard_buttons(self):
        """Lay out the two Wizard-memory buttons at the Ollama install cluster's
        place — 'Clear chat history' at the install dropdown's position and size,
        'Clear AI memory' at the Install-model button's — for BOTH providers (in
        Claude mode the cluster is hidden but the buttons keep the same spots).
        With Ollama the Host entry is also stretched so its right border meets
        that button's. Driven on build, on a provider change and on every resize;
        purely cosmetic, so any Tk error is swallowed."""
        self._align_pending = False
        chat = getattr(self, '_clear_chat_btn', None)
        mem = getattr(self, '_clear_mem_btn', None)
        wrow = getattr(self, '_wrow', None)
        if chat is None or mem is None or wrow is None:
            return
        try:
            if not self.winfo_exists():
                return
            self.update_idletasks()
            if self._provider_btn.winfo_width() <= 1:
                return                      # not laid out yet (re-run on map)
            (cx, cw, ch), (mx, mw, mh) = self._wizard_button_slots()
            # Never narrower than the button's own text needs (a font-size
            # change can make the label outgrow the slot it sits in).
            for b, x, w, h in ((chat, cx, cw, ch), (mem, mx, mw, mh)):
                if b.winfo_manager() == 'pack':
                    b.pack_forget()
                b.place(in_=wrow, x=x, rely=0.5, anchor='w',
                        width=max(w, b.winfo_reqwidth()), height=h)
            # Grow the row to the placed buttons' full height (never clipped).
            strut = getattr(self, '_wrow_strut', None)
            need = max(ch, mh, chat.winfo_reqheight(), mem.winfo_reqheight())
            if strut is not None and int(strut.cget('height')) != need:
                strut.configure(height=need)
            if self._provider_var.get() == 'Claude':
                # Log in to Claude: the Install-model button's size and spot on
                # the Provider line (that button is hidden with Claude).
                login, prow = self._claude_login_btn, self._prow
                login.place(in_=prow,
                            x=wrow.winfo_rootx() + mx - prow.winfo_rootx(),
                            rely=0.5, anchor='w',
                            width=max(mw, login.winfo_reqwidth()), height=mh)
                return
            # Host entry (Ollama): trim the fill via the trailing spacer so the
            # entry's right border lands on the Install-model button's.
            orow = self._orow
            go_right = wrow.winfo_rootx() + mx + max(mw, mem.winfo_reqwidth())
            orow_right = orow.winfo_rootx() + orow.winfo_width()
            spacer_w = max(0, orow_right - go_right)
            # Never more than the row's spare room: a spacer that overflows the
            # row widens the dialog, which widens the spacer again, without end.
            others = orow.winfo_reqwidth() - int(self._host_spacer.cget('width'))
            spacer_w = min(spacer_w, max(0, orow.winfo_width() - others))
            if int(self._host_spacer.cget('width')) != spacer_w:
                self._host_spacer.configure(width=spacer_w)
        except tk.TclError:
            pass

    def _build_left_buttons(self, bar):
        """Put Test Connection on the bottom-left, on the SAME line as Apply/OK.
        There is NO status text in the dialog — the result shows only in the
        status-bar badges (OFF/ON/ERR) and, on a failure, in the Model dropdown
        ('ERR: not connected')."""
        Btn(bar, text='Test Connection',
            command=self._test_connection).pack(side='left')

    def _apply(self):
        """Apply the settings and, when the provider or engine changed, turn the
        other engines off. Merely picking another one in the dropdowns, or
        Cancel, never does. (The Wizard popup has the ON/OFF button.)"""
        def chosen():
            return (self.settings.get('ai_provider') == 'claude'
                    or self.settings.get('ollama_engine') or 'ollama')
        before = chosen()
        super()._apply()
        if chosen() != before:
            others = other_engines(self.settings)
            forget_engine_test([k for k, _h in others])
            run_engine_work(self.master, lambda: stop_engines(others))

    @staticmethod
    def _model_label(name):
        """A model's name as listed: Ollama's implicit ':latest' tag dropped."""
        name = (name or '').strip()
        return name[:-len(':latest')] if name.endswith(':latest') else name

    def _model_shown(self, value):
        """The text the Model dropdown shows for a served model name."""
        if value in (self._NO_MODEL, self._EMPTY_MODEL, self._ERR_MODEL):
            return value
        return self._model_names.get(value) or model_display_name(value)

    def _show_test(self, rec):
        """Report a test result in the ACTIVE provider's Model dropdown (there is
        no status text in the dialog). The dropdown reads '(run Test first)'
        before a test, 'ERR: not connected' after a failed one, and — for Ollama —
        the server's models after a passed one ('(no models installed)' when the
        server has none)."""
        failed = rec is not None and not rec.get('ok')
        # No status text in the dialog: the result shows only in the status-bar
        # badges and (on failure) the Model dropdown, below.
        if self._provider_var.get() == 'Claude':
            # The Claude model list is fixed; a failed test shows the error in its
            # place, and a later non-failed result restores the saved choice.
            if failed:
                self._claude_model_var.set(self._ERR_MODEL)
            elif self._claude_model_var.get() == self._ERR_MODEL:
                self._claude_model_var.set(claude_model_label(
                    self.settings.get('claude_model', 'default')))
            return
        # Local: the dropdown doubles as the result display.
        self._keep_pick()
        if failed:
            self._model_btn._dd_dividers = set()
            fill_dropdown(self._model_btn, [self._ERR_MODEL])
            return
        cur = self._wizard_model_var.get()
        if cur in (self._NO_MODEL, self._EMPTY_MODEL,
                   self._ERR_MODEL):             # fall back to the engine's pick
            cur = self._model_label(
                self._engine_picks.get(self._shown_engine, ''))
            if cur == 'wizard-ai':
                cur = ''
        models = [self._model_label(m) for m in
                  ((rec or {}).get('models') or []) if rec and rec.get('ok')]
        if models:
            # keep a saved pick the server didn't list (so it isn't lost)
            if cur and cur not in models:
                models.append(cur)
            opts, divs = ollama_model_sections(models)
            self._model_names = model_display_names(models)
        elif cur:
            opts, divs = [cur], set()        # untested: keep the saved pick
        elif rec and rec.get('ok'):
            # Tested and connected, but the server lists no model at all.
            opts, divs = [self._EMPTY_MODEL], set()
        else:
            opts, divs = [self._NO_MODEL], set()
        self._model_btn._dd_dividers = divs
        fill_dropdown(self._model_btn, opts)

    def _sync_provider(self):
        """Show only the selected provider's field row — Ollama (host + model) or
        Claude (model) — keeping the Provider row fixed, and show that provider's
        last Test Connection result. Called on build and on every provider
        change."""
        claude = self._provider_var.get() == 'Claude'
        for w in (self._ollama_rows if claude else self._claude_rows):
            w.grid_remove()
        for w in (self._claude_rows if claude else self._ollama_rows):
            w.grid()
        # The Provider line's mate: the install cluster packs on the LEFT next to
        # the provider dropdown (Ollama); with Claude the Log in button takes the
        # Install-model button's exact slot (placed by _align_wizard_buttons).
        if claude:
            self._irow.pack_forget()
            self._show_test(AI_TESTED.get('claude'))
        else:
            self._claude_login_btn.place_forget()
            self._irow.pack(side='left', padx=(self._IROW_GAP, 0))
            self._show_test(self._ollama_test())
            self._sync_engine_state()
        # The install cluster just appeared/vanished — re-place the memory
        # buttons and re-trim the Host entry for the new layout (if built).
        if getattr(self, '_wrow', None) is not None:
            self.after_idle(self._align_wizard_buttons)

    def _slider(self, label, var, lo, hi, step, fmt, tip):
        """One labelled slider of the Sampling row: 'label [====|===] value',
        packed left-to-right into the row (Chicago-95 look: sunken trough,
        raised thumb, the value shown beside it)."""
        cell = tk.Frame(self._srow, bg=C['bg'])
        cell.pack(side='left', padx=(0, 14))
        tk.Label(cell, text=label, bg=C['bg'], font=C['font'],
                 anchor='w').pack(side='left', padx=(0, 4))
        val = tk.Label(cell, text=fmt(var.get()), bg=C['bg'], font=C['font'],
                       width=5, anchor='w')
        scale = tk.Scale(cell, variable=var, from_=lo, to=hi, resolution=step,
                         orient='horizontal', showvalue=False, length=88,
                         sliderlength=14, width=12, bd=1, relief='sunken',
                         sliderrelief='raised', bg=C['bg'], troughcolor=C['window'],
                         activebackground=C['bg'], highlightthickness=0,
                         command=lambda v: val.config(text=fmt(float(v))))
        scale.pack(side='left')
        val.pack(side='left', padx=(4, 0))
        for w in (cell, scale, val):
            attach_tooltip(w, tip)
        return scale

    def _ollama_test(self):
        """The last test of the shown host with the shown engine (or None)."""
        return ollama_test_for(self._host_var.get(),
                               engine=engine_key(self._engine_var.get()))

    def _keep_pick(self):
        """Remember the shown model (unless a placeholder) as its engine's pick."""
        cur = self._wizard_model_var.get().strip()
        if cur and cur not in (self._NO_MODEL, self._EMPTY_MODEL,
                               self._ERR_MODEL):
            self._engine_picks[self._shown_engine] = cur

    def _keep_host(self):
        """Remember the shown Host as its engine's (blank = the default) and
        return it."""
        host = (self._host_var.get().strip().rstrip('/')
                or ENGINE_HOSTS[self._shown_engine])
        self._engine_hosts[self._shown_engine] = host
        return host

    def _sync_engine(self):
        """An Engine change: refill the install list for the engine, and list only
        that engine's models (its last test and its own pick, never the previous
        engine's). Host switches to the engine's own address."""
        self._keep_pick()
        self._keep_host()
        self._shown_engine = engine_key(self._engine_var.get())
        self._wizard_model_var.set(self._NO_MODEL)
        self._host_var.set(self._engine_hosts[self._shown_engine])
        self._sync_engine_state()
        self._show_test(self._ollama_test())

    def _sync_engine_state(self):
        """The install list — the same for every engine: the whole Hugging Face
        GGUF catalog, one section per model with all its versions. Ollama pulls
        the pick onto the server; llama.cpp and Strata get the GGUF file
        downloaded. The catalog shows from its cache at once and is refreshed
        from Hugging Face once per dialog."""
        self._detect_hardware()
        opts, divs = gguf_catalog_sections(
            load_gguf_catalog(), self._rating_quant(), HW_INFO[0],
            load_gguf_abliterated(), engine_key(self._engine_var.get()))
        # Keep the picked model across a refill (its row's size/mark change
        # with the quant or hardware); start on Qwen4-35B-A3B otherwise.
        cur = gguf_label_name(self._install_var.get())
        by_name = {gguf_label_name(o): o for o in opts if o not in divs}
        pick = by_name.get(cur) or by_name.get(DEFAULT_INSTALL)
        if pick:
            self._install_var.set(pick)
        self._fetch_gguf_catalog()
        self._show_hardware()
        try:
            self._install_btn._dd_dividers = divs
            fill_dropdown(self._install_btn, opts)
        except tk.TclError:
            return
        self._check_quants()

    def _rating_quant(self):
        """The quant the install list is sized at: the shown one, or the user's
        while it shows 'None available'."""
        shown = self._quant_var.get()
        return shown if shown in GGUF_QUANTS else (
            self._quant_held or DEFAULT_GGUF_QUANT)

    def _pick_quant(self, _value=None):
        """The user picked a quant: it replaces the held one."""
        if self._quant_var.get() in GGUF_QUANTS:
            self._quant_held = None
        self._sync_engine_state()

    def _check_quants(self):
        """Offer only the quants the picked model has on Hugging Face, looked up
        once per model on a worker thread. Until that is known (or when the
        lookup fails) every quant is offered."""
        name = gguf_label_name(self._install_var.get())
        known = self._quants_known.get(name)
        self._show_quants(GGUF_QUANTS if known is None else known)
        if known is not None or not name or name in self._quants_asked \
                or not REQUESTS_AVAILABLE:
            return
        # (a catalog refresh replaces both, dropping lookups still running)
        found, asked = self._quants_known, self._quants_asked
        asked.add(name)
        inbox = UiInbox.of(self)

        def worker():
            try:
                quants = gguf_available_quants(name)
            except Exception as e:
                dbg_warn('gguf quants not looked up', cat='ai', model=name, err=e)
                quants = None

            def done():
                asked.discard(name)
                if quants is None:
                    return
                found[name] = quants
                if found is self._quants_known and \
                        gguf_label_name(self._install_var.get()) == name:
                    self._check_quants()
            inbox.post(done)

        threading.Thread(target=worker, daemon=True).start()

    def _show_quants(self, quants):
        """List `quants` in the Quant dropdown, or 'None available' (with Install
        off) when empty. The user's quant is held while the model lacks it, and
        comes back with a model that has it."""
        before = self._rating_quant()
        want = self._quant_held or before
        opts = list(quants) or [NO_GGUF_QUANT]
        pick = want if want in opts else opts[0]
        self._quant_held = None if pick == want else want
        try:
            if self._quant_var.get() != pick:
                self._quant_var.set(pick)
            fill_dropdown(self._quant_btn, opts)
            if self._install_go.cget('text') == 'Install model':  # not busy
                self._install_go.config(state=self._install_state())
        except tk.TclError:
            return
        if self._rating_quant() != before:
            self._sync_engine_state()          # re-size the install list

    def _install_state(self):
        return 'disabled' if self._quant_var.get() == NO_GGUF_QUANT else 'normal'

    def _detect_hardware(self):
        """Detect the GPU / VRAM / RAM once per session on a worker thread, then
        re-rate the install list."""
        if HW_INFO[0] is not None or getattr(self, '_hw_detecting', False):
            return
        self._hw_detecting = True
        inbox = UiInbox.of(self)

        def worker():
            HW_INFO[0] = detect_hardware()
            inbox.post(self._sync_engine_state)

        threading.Thread(target=worker, daemon=True).start()

    def _show_hardware(self):
        """The Hardware line: the detected GPU / RAM, plus a note when Strata is
        the engine and does not list this GPU."""
        text = hardware_summary(HW_INFO[0])
        if engine_key(self._engine_var.get()) == 'strata' \
                and strata_supports(HW_INFO[0]) is False:
            text += '  (not a Strata-supported GPU)'
        try:
            self._hw_text.config(text=text)
        except tk.TclError:
            pass

    def _fetch_gguf_catalog(self):
        """Refresh the GGUF catalog from Hugging Face on a worker thread (once per
        dialog), then refill the install list."""
        if getattr(self, '_gguf_fetching', False) or not REQUESTS_AVAILABLE:
            return
        self._gguf_fetching = True
        inbox = UiInbox.of(self)

        def worker():
            try:
                fetch_gguf_catalog()
            except Exception as e:
                log_event('✖ AI: GGUF model list not refreshed from Hugging '
                          'Face: %s' % e)
                return

            def done():
                # a model's repos may have changed: look its quants up again
                self._quants_known, self._quants_asked = {}, set()
                self._sync_engine_state()
            inbox.post(done)

        threading.Thread(target=worker, daemon=True).start()

    def _claude_login(self):
        """Start the Claude Code CLI sign-in SILENTLY — no terminal. The CLI opens
        the browser itself for the user to navigate; the Claude provider rides that
        login (no API key). After signing in, click Test Connection."""
        launch_claude_login()

    def _install_model(self):
        """Install the selected model in the background. Ollama engine: pull it
        onto the server from Hugging Face at the chosen Quant (a split GGUF is
        downloaded, merged and imported — see ollama_install_gguf), and on success
        it joins the Model list (via a fresh Test Connection of the same host).
        llama.cpp / Strata: download the GGUF at the chosen Quant to
        ~/.mitmagick/models, for the engine to serve when it is turned on."""
        name, quant = self._install_var.get().strip(), self._quant_var.get()
        engine = engine_key(self._engine_var.get())
        if not name or quant == NO_GGUF_QUANT:
            return
        host = self._host_var.get()
        if engine == 'ollama' and engine_local_port(host) is not None \
                and not engine_running(engine, host, timeout=1):
            self.run_child_dialog(
                messagebox.showinfo, 'Install model',
                'Ollama is off, and it installs models itself.\n\n'
                'Turn it on first with the ON/OFF button at the top left '
                'of the Wizard popup.')
            return
        # Never blocked: every incompatibility is shown, the user decides.
        warns = install_warnings(name, quant, engine, HW_INFO[0],
                                 norm_ollama_host(self._host_var.get()),
                                 self._ollama_test())
        if warns and not self.run_child_dialog(
                messagebox.askyesno, 'Install warning',
                '%s (%s):\n\n%s\n\nInstall anyway?' % (
                    gguf_label_name(name), quant,
                    '\n\n'.join('• ' + w for w in warns)),
                icon='warning'):
            return
        label = gguf_label_name(name)
        try:
            self._install_go.config(
                text='Installing…' if engine == 'ollama' else 'Downloading…',
                state='disabled')
        except tk.TclError:
            return
        host = norm_ollama_host(self._host_var.get())
        # The install log: the startup popup's log box + block bar + ok/fail
        # mark, without its banner. Fed from the worker through the inbox.
        cancel = threading.Event()        # the popup's Abort sets it
        pop = ProgressPopup(self, title='Install model — %s %s' % (label, quant),
                            expected_steps=100, banner=False, close_ms=1500,
                            keep_on_fail=True, on_abort=cancel.set)
        pop.log('%s %s → %s' % (label, quant, engine_label(engine) + (
            ' (%s)' % host if engine == 'ollama'
            else ' (download to %s)' % GGUF_MODELS_DIR)))
        self._install_pop = pop
        inbox = UiInbox.of(self)

        def progress(msg=None, frac=None):
            def ui():
                if msg:
                    pop.log(msg, advance=0)
                if frac is not None:
                    pop.set_progress(frac)
                    pop.set_status('%d%%' % round(frac * 100))
            inbox.post(ui)

        def worker():
            if engine == 'ollama':
                ok, msg = ollama_install_gguf(host, name, quant,
                                              progress=progress, cancel=cancel)
                line = ('✔ AI (Ollama install %s %s): %s' if ok else
                        '✖ AI (Ollama install %s %s): %s') % (label, quant, msg)
            else:
                ok, msg = gguf_download(name, quant, progress=progress,
                                        cancel=cancel)
                line = ('✔ AI: downloaded %s %s → %s' if ok else
                        '✖ AI (download %s %s): %s') % (label, quant, msg)
            log_event(line)
            done_msg = (('Installed: %s' % msg) if engine == 'ollama'
                        else 'Downloaded: %s — %s serves it once it is ON.'
                        % (msg, engine_label(engine))) if ok else (
                'Aborted — nothing was installed.' if msg == ABORTED
                else 'Failed: %s' % msg)

            def end():
                pop.finish(ok=ok, msg=done_msg)
                # a failure stays in the popup (red X + the error), no 2nd popup
                self._install_done(ok and engine == 'ollama', host)
                if ok and engine == 'llamacpp':
                    self._reload_engine(engine, host)
            inbox.post(end)

        threading.Thread(target=worker, daemon=True).start()

    def _reload_engine(self, engine, host):
        """A model was downloaded: a running llama.cpp is restarted to list it."""
        num_ctx = NUM_CTX_STEPS[int(self._ctx_var.get())]
        inbox = UiInbox.of(self)

        def worker():
            if engine_reload(engine, host, num_ctx):
                inbox.post(lambda: self._shown_engine == engine
                           and self._provider_var.get() != 'Claude'
                           and self._test_connection())

        threading.Thread(target=worker, daemon=True).start()

    def _install_done(self, ok, host):
        """Main-thread end of an install: restore the button and, on success,
        refresh the Model list if the host is still the one we pulled onto. (The
        outcome itself is in the Install popup.)"""
        try:
            self._install_go.config(text='Install model',
                                    state=self._install_state())
        except tk.TclError:
            return
        if ok and self._provider_var.get() != 'Claude' \
                and engine_key(self._engine_var.get()) == 'ollama' \
                and norm_ollama_host(self._host_var.get()) == host:
            self._test_connection()

    def _clear_wizard_chat(self):
        """Delete the Wizard's raw chat-history log (~/.mitmagick/conversation.json)."""
        if not self.run_child_dialog(
                messagebox.askyesno, 'Clear chat history',
                "Delete the Wizard's saved chat history?\n"
                "(Its distilled memory is kept — clear that separately.)"):
            return
        WizardMemory.clear_log()
        if self.on_clear_wizard_chat:
            self.on_clear_wizard_chat()

    def _clear_wizard_memory(self):
        """Delete the Wizard's distilled AI memory (~/.mitmagick/memory.md)."""
        if not self.run_child_dialog(
                messagebox.askyesno, 'Clear AI memory',
                "Erase the Wizard's distilled memory of earlier findings?\n"
                "It will no longer recall prior sessions."):
            return
        WizardMemory.clear_notes()
        if self.on_clear_wizard_memory:
            self.on_clear_wizard_memory()

    def _gather(self) -> dict:
        """The AI keys (provider, Ollama model/host/engine/GGUF quant + the model
        picked to install, the sampling sliders, Claude model, Wizard toggle)."""
        model = self._wizard_model_var.get().strip()
        if model in (self._NO_MODEL, self._EMPTY_MODEL,
                     self._ERR_MODEL):          # placeholders, not a pick:
            model = self._engine_picks.get(self._shown_engine, '')  # keep its own
        clabel = self._claude_model_var.get()
        claude_model = (self.settings.get('claude_model', 'default')
                        if clabel == self._ERR_MODEL      # keep the saved choice
                        else claude_model_arg(clabel))
        return {
            'ai_provider': 'claude' if self._provider_var.get() == 'Claude'
            else 'ollama',
            'wizard_model': model,
            'ollama_host': self._keep_host(),
            'engine_hosts': dict(self._engine_hosts),
            'ollama_engine': engine_key(self._engine_var.get()),
            'gguf_quant': self._quant_held or self._quant_var.get(),
            'gguf_install': gguf_label_name(self._install_var.get()),
            'temperature': round(float(self._temp_var.get()), 2),
            'top_p': round(float(self._top_p_var.get()), 2),
            'num_ctx': NUM_CTX_STEPS[int(self._ctx_var.get())],
            'claude_model': claude_model,
            'wizard_enabled': self._wizard_enabled_var.get() == 'enable',
        }

    def _test_connection(self):
        """Test the ACTIVE provider's connection on a background thread; the
        result updates the status-bar badge (and the Model dropdown on failure)
        and is kept for the next session. Claude: a tiny `claude -p` ping (needs
        the CLI login, no API key). Ollama: a /api/tags query of the host."""
        if self._provider_var.get() == 'Claude':
            self._test_claude()
            return
        host = norm_ollama_host(self._host_var.get())
        engine = engine_key(self._engine_var.get())
        url = (f'{host}/api/tags' if engine == 'ollama'
               else openai_base(host) + '/v1/models')
        # The test request itself, as sent.
        log_event('AI test connection (%s %s) → request: GET %s'
                  % (engine_label(engine), host, url))

        def fail(msg):
            return {'host': host, 'engine': engine, 'ok': False,
                    'msg': '✗  ' + msg, 'models': []}
        if not REQUESTS_AVAILABLE:
            self._conn_result(fail('requests not installed'))
            return
        if engine == 'ollama' and not OLLAMA_AVAILABLE:
            self._conn_result(fail('ollama library not installed'))
            return
        inbox = UiInbox.of(self)

        def worker():
            rec, detail = test_engine(engine, host)
            inbox.post(lambda: self._conn_result(rec, detail))

        threading.Thread(target=worker, daemon=True).start()

    @staticmethod
    def _log_test(provider, target, rec, detail=''):
        """One session-log line (Settings ▸ Logs) with a Test Connection's
        result: '✔ AI test connection (…): Connected — N model(s)' or
        '✖ AI test connection (…): <why>' (+ the error detail)."""
        msg = str((rec or {}).get('msg') or '').lstrip('●✗✖ ').strip()
        ok = bool((rec or {}).get('ok'))
        line = '%s AI test connection (%s %s) ← %s: %s' % (
            '✔' if ok else '✖', provider, target,
            'success' if ok else 'failure', msg or ('OK' if ok else 'failed'))
        models = (rec or {}).get('models') or []
        if ok and provider != 'Claude,' and models:
            line += ' [%s]' % ', '.join(models[:20]) + (
                ' …' if len(models) > 20 else '')
        if detail and not ok:
            line += ' — %s' % detail
        log_event(line)

    def _conn_result(self, rec, detail=''):
        """Main-thread end of a Test Connection: log the result, record it
        (`rec` = {'host', 'ok', 'msg', 'models'}) for the status-bar badge, keep it
        in the settings file, and show it (unless the host was edited
        meanwhile). `detail` is the error text of a failed connect."""
        self._log_test(engine_label(rec.get('engine', 'ollama')),
                       rec.get('host', ''), rec, detail)
        mark_ai_tested('ollama', rec)
        set_ollama_test(rec)
        try:
            if norm_ollama_host(self._host_var.get()) == rec.get('host') \
                    and engine_key(self._engine_var.get()) \
                    == rec.get('engine', 'ollama'):
                self._show_test(rec)
        except tk.TclError:
            pass

    def _test_claude(self):
        """Ping the Claude Code CLI on a worker thread (a tiny prompt in a
        throwaway session) and report it; the result is kept for the badge and the
        next session."""
        # The CLI model id for the shown label (like _gather): a failed test's
        # 'ERR: not connected' placeholder falls back to the saved choice.
        clabel = self._claude_model_var.get().strip()
        model = (self.settings.get('claude_model', 'default')
                 if clabel in ('', self._ERR_MODEL)
                 else claude_model_arg(clabel)) or 'default'
        self._claude_test_model = claude_model_label(model)
        # The test request itself: the one-shot CLI call and its prompt.
        log_event('AI test connection (Claude, model %s) → request: '
                  'claude -p --output-format json%s  prompt: "Reply with '
                  'exactly: OK"' % (self._claude_test_model,
                                    '' if model == 'default'
                                    else ' --model ' + model))
        if not claude_cli_available():
            self._claude_result({'ok': False, 'msg': '✗  Claude CLI not found',
                                 'models': list(CLAUDE_MODELS)})
            return
        inbox = UiInbox.of(self)

        def worker():
            rec = claude_cli.ping(model=model)
            inbox.post(lambda: self._claude_result(rec))

        threading.Thread(target=worker, daemon=True).start()

    def _claude_result(self, rec):
        """Main-thread end of a Claude Test Connection: record the result for the
        badge, keep it in the settings file, and show it (if Claude is still the
        selected provider). The result is also logged."""
        self._log_test('Claude,', 'model %s' % getattr(
            self, '_claude_test_model', 'default'), rec)
        mark_ai_tested('claude', rec)
        set_claude_test(rec)
        try:
            if self._provider_var.get() == 'Claude':
                self._show_test(rec)
        except tk.TclError:
            pass


class ProxySettingsDialog(_SettingsPopup):
    """Manage proxy (Proxy Options ▸ Manage proxy): the intercepting-proxy listen
    port and the CA certificate actions for HTTPS interception, plus the send-side
    controls that used to live in the Options ▾ ▸ Manage submenu — Send body as
    CRLF, WS Intercept, Use system proxy, and the Add-Headers editor. The CRLF /
    system-proxy / WS toggles apply LIVE (like the old menu rows); the port and the
    extra headers apply on Apply/OK."""
    _TITLE = 'Manage Proxy'
    _SIZE = (525, 500)

    def __init__(self, parent, settings, on_apply, panel=None,
                 on_apply_headers=None, on_apply_replace=None):
        """`panel` is the live ProxyPanel (for the WS Intercept toggle — its
        controller, on_intercept_change hook and scan-lock state); None disables
        that one control. `on_apply_headers(text)` persists + activates the extra
        request headers (app._apply_headers); `on_apply_replace(text, add)`
        persists + activates the Replace-headers rules + 'add if not present' flag
        (app._apply_replace_headers)."""
        self._panel = panel
        self._on_apply_headers = on_apply_headers
        self._on_apply_replace = on_apply_replace
        self._ws_cb = None
        self._ws_note = None
        super().__init__(parent, settings, on_apply)

    def _build_body(self, body):
        """Build the port spinbox, a two-column band (HTTPS-interception CA |
        live Send-side toggles), and the equal-height Add / Replace header
        editors. No drawn separators — spacing does the grouping."""
        page = tk.Frame(body, bg=C['bg'], padx=6, pady=4)
        page.pack(fill='both', expand=True)
        page.columnconfigure(0, weight=1)
        r = 0

        # ── Proxy port ──
        port_row = tk.Frame(page, bg=C['bg'])
        port_row.grid(row=r, column=0, sticky='w', pady=(4, 0))
        tk.Label(port_row, text='Proxy port:', bg=C['bg'], font=C['font_b'],
                 anchor='w', width=14).pack(side='left')
        self._proxy_port_var = tk.IntVar(
            value=int(self.settings.get('proxy_port', 8080)))
        _port_sb = tk.Spinbox(port_row, textvariable=self._proxy_port_var, from_=1,
                              to=65535, increment=1, width=8, bg=C['window'],
                              fg=C['black'], relief='sunken', bd=2, font=C['font'])
        _port_sb.pack(side='left', padx=(6, 0))
        attach_tooltip(_port_sb, 'TCP port the intercepting proxy listens on '
                                 '(default 8080).')
        r += 1

        # ── Two-column band: HTTPS interception CA | Send-side options ──
        # Col 0 holds the CA block at its natural width (left); col 1 takes the
        # slack and pins the Send-side group to the dialog's right border. The
        # dialog width (_SIZE) is kept tight so the two columns nearly meet.
        band = tk.Frame(page, bg=C['bg'])
        band.grid(row=r, column=0, sticky='ew', pady=(14, 0))
        band.columnconfigure(0, weight=0)
        band.columnconfigure(1, weight=1)
        r += 1

        # Left column — HTTPS interception CA.
        ca = tk.Frame(band, bg=C['bg'])
        ca.grid(row=0, column=0, sticky='nw')
        tk.Label(ca, text='HTTPS interception CA:', bg=C['bg'],
                 font=C['font_b'], anchor='w').pack(fill='x')
        tk.Label(ca, text=str(PROXY_CA_CERT), bg=C['bg'], fg=C['accent'],
                 font=C['mono'], anchor='w', justify='left',
                 wraplength=250).pack(fill='x', pady=(2, 6))
        if not CRYPTO_AVAILABLE:
            tk.Label(ca, text='(install the "cryptography" package to enable '
                     'HTTPS interception)', bg=C['bg'], fg=C['err'], justify='left',
                     font=C['font'], anchor='w', wraplength=250).pack(fill='x')
        cabar = tk.Frame(ca, bg=C['bg'])
        cabar.pack(fill='x', pady=(4, 0))
        # Side by side in one row.
        Btn(cabar, text='Export CA',
            command=self._export_ca).pack(side='left')
        Btn(cabar, text='Install into system trust',
            command=self._install_ca_system).pack(side='left', padx=(6, 0))

        # Right column — Send-side options (live toggles), pinned to the right.
        side = tk.Frame(band, bg=C['bg'])
        side.grid(row=0, column=1, sticky='ne')
        # Leading space nudges the header right to align with the checkbox column.
        tk.Label(side, text=' Send-side options:', bg=C['bg'],
                 font=C['font_b'], anchor='w').pack(fill='x')

        def _check(var, text, tip, command):
            cb = tk.Checkbutton(side, text=text, variable=var, bg=C['bg'],
                                activebackground=C['bg'], selectcolor=C['window'],
                                highlightthickness=0, takefocus=0, font=C['font'],
                                anchor='w', justify='left', command=command)
            cb.pack(fill='x', anchor='w', padx=(2, 0))
            attach_tooltip(cb, tip)
            return cb

        # CRLF body — live toggle (persisted by toggle_crlf_body()).
        self._crlf_var = tk.BooleanVar(value=crlf_body_enabled())
        _check(self._crlf_var, 'Send body as CRLF',
               'Force CRLF (\\r\\n) line endings in request bodies sent upstream.',
               self._toggle_crlf)
        # Show as CRLF — display only (never changes what is sent).
        self._show_crlf_var = tk.BooleanVar(value=show_crlf_enabled())
        _check(self._show_crlf_var, 'Show as CRLF',
               'Show each CR (\\r) in request/response boxes as ♪ followed by '
               'its line break. Off hides the CR. Display only: what is sent '
               'is unchanged, with Send body as CRLF on or off.',
               self._toggle_show_crlf)

        # Use system proxy — live toggle (persisted by set_use_system_proxy()).
        where = system_proxy_label()
        self._sys_var = tk.BooleanVar(value=use_system_proxy_enabled())
        _check(self._sys_var,
               'Use system proxy (%s)' % where if where else 'Use system proxy',
               'Route upstream requests through the environment HTTP(S) proxy '
               '(HTTP_PROXY / HTTPS_PROXY); off connects directly.',
               self._toggle_sys)

        # WS Intercept — live toggle via the panel (controller + scan lock). Hold
        # every WebSocket frame in the proxy panel's boxes, like HTTP Intercept.
        self._ws_var = tk.BooleanVar(value=self._ws_enabled())
        self._ws_cb = _check(
            self._ws_var, 'WS Intercept',
            'Hold every WebSocket text/binary frame in the Proxy panel for '
            'edit/forward/drop, like HTTP Intercept. Frames are only held while '
            'the master Intercept toggle is ON. Disabled while a scan runs '
            '(scanning and intercepting are mutually exclusive).',
            self._toggle_ws)
        # The scan-lock note wraps within the narrow column (never widens the box).
        # It is packed ONLY while a scan is running (refresh_ws_lock manages it), so
        # it reserves no blank band under WS Intercept when idle.
        self._ws_note = tk.Label(side, text='', bg=C['bg'], fg=C['err'],
                                  font=C['font'], anchor='w', justify='left',
                                  wraplength=200)
        self.refresh_ws_lock()

        # Force fresh responses — live toggle (persisted by set_force_fresh()),
        # directly under WS Intercept.
        self._fresh_var = tk.BooleanVar(value=force_fresh_enabled())
        _check(self._fresh_var, 'Force fresh responses',
               'Strip If-None-Match / If-Modified-Since and send Cache-Control: '
               'no-cache so servers return a full 200 body instead of an empty '
               '304 (useful for Repeater/Fuzzer replays).',
               self._toggle_fresh)

        # ── Add headers editor ──
        tk.Label(page, text='Add headers:', bg=C['bg'], font=C['font_b'],
                 anchor='w').grid(row=r, column=0, sticky='w', pady=(16, 2))
        r += 1
        tf = tk.Frame(page, bg=C['bg'])
        tf.grid(row=r, column=0, sticky='nsew')
        page.rowconfigure(r, weight=1)
        # Small explicit width so the editor's reqwidth (Tk's default is 80 chars
        # ~ 646px) doesn't force the window minsize past the two-column auto-fit;
        # sticky='nsew' still makes it fill its column.
        self._headers_txt = dual_scrollbars(
            EditText95(tf, width=20, height=4, wrap='none'))
        attach_tooltip(self._headers_txt, 'Headers added to every request '
                                          'MitMagick sends, one "Name: value" per '
                                          'line.')
        _initial_headers = self.settings.get('custom_headers', '')
        if _initial_headers:
            self._headers_txt.set_content(_initial_headers)
        r += 1

        # ── Replace headers editor (label row carries the 'Add if not present'
        #    checkbox, flush right) ──
        rrow = tk.Frame(page, bg=C['bg'])
        rrow.grid(row=r, column=0, sticky='ew', pady=(16, 2))
        rrow.columnconfigure(0, weight=1)
        tk.Label(rrow, text='Replace headers:', bg=C['bg'], font=C['font_b'],
                 anchor='w').grid(row=0, column=0, sticky='w')
        self._replace_add_var = tk.BooleanVar(
            value=bool(self.settings.get('replace_headers_add', False)))
        _radd = tk.Checkbutton(
            rrow, text='Add if not present', variable=self._replace_add_var,
            bg=C['bg'], activebackground=C['bg'], selectcolor=C['window'],
            highlightthickness=0, takefocus=0, font=C['font'], anchor='e')
        _radd.grid(row=0, column=1, sticky='e')
        attach_tooltip(_radd,
                       'Checked: add the header (or overwrite it if present). '
                       'Unchecked: only replace a header that is already present '
                       '(never add a missing one).')
        r += 1
        rf = tk.Frame(page, bg=C['bg'])
        rf.grid(row=r, column=0, sticky='nsew')
        page.rowconfigure(r, weight=1)
        self._replace_txt = dual_scrollbars(
            EditText95(rf, width=20, height=4, wrap='none'))
        attach_tooltip(self._replace_txt,
                       'Rewrite header values on every request MitMagick sends, '
                       'one "Name: value" per line. The "Add if not present" box '
                       'decides whether a rule also adds a missing header.')
        _initial_replace = self.settings.get('replace_headers', '')
        if _initial_replace:
            self._replace_txt.set_content(_initial_replace)

        # Size the dialog to the two columns' real widths (the Send-side group's
        # width varies with the system-proxy label), so that column stays pinned
        # near the right border with only a small gap — never a wide empty band —
        # whatever the label length. Clamped so the header editors stay usable.
        self.update_idletasks()
        need = ca.winfo_reqwidth() + side.winfo_reqwidth() + 12 + 20
        self._SIZE = (max(420, min(600, need)), 500)

    # ── live send-side toggles (apply immediately, like the old menu rows) ──
    def _toggle_crlf(self):
        """Flip 'Send body as CRLF' live (toggle_crlf_body persists it)."""
        toggle_crlf_body()
        self._crlf_var.set(crlf_body_enabled())

    def _toggle_show_crlf(self):
        """Flip 'Show as CRLF' live (display only; set_show_crlf persists it
        and refreshes every open request/response box)."""
        set_show_crlf(bool(self._show_crlf_var.get()))

    def _toggle_sys(self):
        """Flip 'Use system proxy' live (set_use_system_proxy persists it)."""
        set_use_system_proxy(not use_system_proxy_enabled())
        self._sys_var.set(use_system_proxy_enabled())

    def _toggle_fresh(self):
        """Flip 'Force fresh responses' live (set_force_fresh persists it)."""
        set_force_fresh(not force_fresh_enabled())
        self._fresh_var.set(force_fresh_enabled())

    def _ws_enabled(self):
        """Current WS-intercept state via the panel (False when no panel)."""
        p = self._panel
        return bool(p is not None and p._ws_intercept_enabled())

    def _ws_locked(self):
        """True when a scan is running (WS Intercept can't be flipped) or there is
        no panel to drive."""
        p = self._panel
        return p is None or bool(getattr(p, '_intercept_locked', False))

    def _toggle_ws(self):
        """Flip WS Intercept via the panel — runs exactly _toggle_ws_intercept
        (controller.set_ws_intercept, on_intercept_change to kill a scan + re-lock,
        _update_buttons). No-ops while locked; the checkbox is re-synced either
        way so a blocked click doesn't leave it half-ticked."""
        p = self._panel
        if p is not None and not self._ws_locked():
            p._toggle_ws_intercept()
        self.refresh_ws_lock()

    def refresh_ws_lock(self):
        """Re-sync the WS Intercept checkbox + note to the live state/scan lock.
        Called at build and by the app when a scan starts/stops while this popup
        is open."""
        if self._ws_cb is None:
            return
        locked = self._ws_locked()
        show_note = locked and self._panel is not None
        try:
            self._ws_var.set(self._ws_enabled())
            self._ws_cb.config(state=('disabled' if locked else 'normal'))
            self._ws_note.config(
                text='(scan running — stop the scan to change this)'
                if show_note else '')
            # Pack the note only while shown (directly under WS Intercept) so it
            # reserves no blank band when idle; forget it otherwise.
            if show_note:
                if not self._ws_note.winfo_manager():
                    self._ws_note.pack(fill='x', anchor='w', padx=(18, 0),
                                       after=self._ws_cb)
            else:
                self._ws_note.pack_forget()
        except tk.TclError:
            pass

    def _apply(self):
        """Apply the port (via the settings patch), the extra headers AND the
        replace-header rules (live, via the app callbacks). The live toggles
        already applied on click."""
        super()._apply()
        if self._on_apply_headers is not None:
            self._on_apply_headers(
                self._headers_txt.get('1.0', 'end').rstrip('\n'))
        if self._on_apply_replace is not None:
            self._on_apply_replace(
                self._replace_txt.get('1.0', 'end').rstrip('\n'),
                bool(self._replace_add_var.get()))

    def _export_ca(self):
        """Save a copy of the proxy CA cert for manual import into a browser."""
        if not PROXY_CA_CERT.exists():
            self.run_child_dialog(
                messagebox.showinfo, 'No CA yet',
                'The CA is generated when the proxy first starts.')
            return
        fn = self.run_child_dialog(
            filedialog.asksaveasfilename, title='Export proxy CA certificate',
            defaultextension='.crt', initialfile='mitmagick-ca.crt',
            filetypes=[('Certificate', '*.crt *.pem'), ('All files', '*.*')])
        if not fn:
            return
        try:
            shutil.copyfile(PROXY_CA_CERT, fn)
            self.run_child_dialog(messagebox.showinfo, 'Exported',
                                  f'CA written to:\n{fn}')
        except Exception as e:
            self.run_child_dialog(messagebox.showerror, 'Export error', str(e))

    def _install_ca_system(self):
        """Install the CA into the OS trust store via install_ca_os_trust():
        Linux (incl. WSL) → update-ca-certificates through pkexec/sudo; macOS →
        the login keychain. On failure shows the manual steps (ca_trust_hint)."""
        if not PROXY_CA_CERT.exists():
            self.run_child_dialog(
                messagebox.showinfo, 'No CA yet',
                'The CA is generated when the proxy first starts.')
            return
        if sys.platform == 'darwin':
            msg = ('This adds the MitMagick CA to your login keychain as trusted '
                   '(asks for your password). Continue?')
        else:
            msg = ('This copies the CA into /usr/local/share/ca-certificates and '
                   'runs update-ca-certificates (needs root). Continue?')
        if not self.run_child_dialog(messagebox.askokcancel,
                                     'Install CA into system trust', msg):
            return
        try:
            ok = install_ca_os_trust(interactive=True)
        except Exception:
            ok = False
        if ok:
            self.run_child_dialog(
                messagebox.showinfo, 'Installed',
                'CA installed into the OS trust store.\n\n'
                'Chromium/Chrome trust it now; the MitMagick-launched Firefox '
                'reads it via security.enterprise_roots.enabled (restart that '
                'Firefox if it is open).')
        else:
            self.run_child_dialog(messagebox.showerror, 'Install failed',
                                  ca_trust_hint())

    def _gather(self) -> dict:
        """The proxy listen port (clamped to 1..65535)."""
        return {'proxy_port': max(1, min(65535, int(self._proxy_port_var.get())))}


class _SafetyListMixin:
    """The Blacklist / Whitelist choice over a safety list's text box. Switching
    keeps a list the user edited exactly as it is; an untouched default becomes the
    new type's default, because the same risky words as a whitelist would allow
    only the risky paths."""

    # What turning the list OFF means, for the confirmation; set by each dialog.
    _SAFETY_OFF_WARNING = ''

    def _build_safety_list(self, page, kind, text, enabled, tooltip):
        """Pack the list's section into `page`: ONE row with the Type choice on
        the left and the 'Safe-path list:' label + ON/OFF button on the right,
        then the text box taking the remaining space."""
        self._wl_enabled = tk.BooleanVar(value=bool(enabled))
        top = tk.Frame(page, bg=C['bg'])
        top.pack(fill='x')
        # A fixed width, so ON and OFF are the same size.
        self._wl_toggle = Btn(top, text='', width=5, command=self._toggle_whitelist)
        self._wl_toggle.pack(side='right')
        tk.Label(top, text='Safe-path list:', bg=C['bg'],
                 font=C['font_b']).pack(side='right', padx=(10, 4))
        self._refresh_wl_toggle()
        type_slot = top                 # the Type row joins this same line
        self._safety_top = top          # (Browser-scan adds Auth scan here)
        # Explicit small width/height so the Text's natural size (default 80x24)
        # can't force the fixed-size dialog; fill='both'+expand lets it grow to
        # take exactly the space left below the controls.
        tw = tk.Frame(page, bg=C['bg'])
        tw.pack(fill='both', expand=True, pady=(6, 0))
        self._wl_txt = dual_scrollbars(EditText95(tw, width=40, height=8))
        attach_tooltip(self._wl_txt, tooltip)
        self._wl_txt.set_content(text or default_safety_list(kind))
        self._build_safety_type(type_slot, kind, self._wl_txt).pack(side='left')

    def _auth_scan_check(self, parent, key):
        """'Auth scan:' + an ON/OFF button (the same kind as the safe-path list's)
        bound to settings `key`: when ON, the scan pauses on an auth wall (401 /
        login form) and prompts once per host for credentials. Returns the
        (unpacked) frame holding both."""
        self._auth_scan_var = tk.BooleanVar(value=bool(self.settings.get(key, False)))
        box = tk.Frame(parent, bg=C['bg'])
        tk.Label(box, text='Auth scan:', bg=C['bg'],
                 font=C['font_b']).pack(side='left', padx=(0, 4))
        # A fixed width, so ON and OFF are the same size.
        self._auth_toggle = Btn(box, text='', width=5,
                                command=self._toggle_auth_scan)
        self._auth_toggle.pack(side='left')
        attach_tooltip(self._auth_toggle,
                       'Authenticated scan: on an auth wall (401 or a login '
                       'form) the scan pauses and asks once per host for '
                       'credentials, then reuses them for that host.')
        self._refresh_auth_toggle()
        return box

    def _refresh_auth_toggle(self):
        """Repaint the Auth scan toggle: green ON, red OFF."""
        on = self._auth_scan_var.get()
        self._auth_toggle.config(text='ON' if on else 'OFF',
                                 bg=(C['go_bg'] if on else C['stop_bg']),
                                 fg=C['action_fg'])

    def _toggle_auth_scan(self):
        """Flip Auth scan on/off."""
        self._auth_scan_var.set(not self._auth_scan_var.get())
        self._refresh_auth_toggle()

    def _reset_safety_list(self):
        self._safety_box.set_content(default_safety_list(self._safety_kind))

    def _refresh_wl_toggle(self):
        """Repaint the on/off toggle: green ON, red OFF."""
        on = self._wl_enabled.get()
        self._wl_toggle.config(text='ON' if on else 'OFF',
                               bg=(C['go_bg'] if on else C['stop_bg']), fg=C['action_fg'])

    def _toggle_whitelist(self):
        """Flip the list on/off. Turning it OFF asks for confirmation first."""
        if self._wl_enabled.get():
            if not self.run_child_dialog(
                    messagebox.askokcancel, 'Disable the list?',
                    self._SAFETY_OFF_WARNING, icon='warning'):
                return
            self._wl_enabled.set(False)
        else:
            self._wl_enabled.set(True)
        self._refresh_wl_toggle()

    def _build_safety_type(self, parent, kind, box):
        """The 'Type:' row for the list in text box `box`."""
        self._safety_box = box
        self._safety_kind = kind
        self._safety_type_var = tk.StringVar(value=kind)
        row = tk.Frame(parent, bg=C['bg'])
        tk.Label(row, text='Type:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(side='left', padx=(0, 6))
        for cb in exclusive_checks(row, self._safety_type_var, SAFETY_TYPES,
                                   command=self._on_safety_type):
            cb.config(padx=0)
            attach_tooltip(cb, 'Blacklist: everything is sent except what matches '
                               'the list. Whitelist: only what matches the list is '
                               'sent.')
        return row

    def _on_safety_type(self):
        new, old = self._safety_type_var.get(), self._safety_kind
        if new == old:
            return
        self._safety_kind = new
        if is_default_safety_list(self._safety_text(), old):
            self._safety_box.set_content(default_safety_list(new))

    def _safety_text(self) -> str:
        return self._safety_box.get('1.0', 'end').rstrip('\n')

    def _gather_safety_list(self) -> str:
        """The list's text, '' when it is its type's default (which stays current
        with the app that way)."""
        text = self._safety_text()
        return '' if is_default_safety_list(text, self._safety_kind) else text


class BrowserScanDialog(_SafetyListMixin, _SettingsPopup):
    """Manage browser-scan (Scan Settings ▸ Manage): concurrent-browser and
    fingerprint-worker limits plus the safe-path list, a whitelist or a blacklist,
    deciding which non-GET endpoints the crawler auto-probes (and recovers params
    for). One rule per line; '#' starts a comment. Destructive paths are always
    withheld."""
    _TITLE = 'Manage Browser-Scan'
    _SIZE = (480, 480)
    _SAFETY_OFF_WARNING = (
        'Turning the safe-path list OFF lets the crawler auto-probe (send + recover '
        'params for) EVERY non-GET path it finds, whatever the list says. Destructive '
        'paths (delete, exec, logout, upload, credential ops) are still withheld.'
        '\n\nContinue with the list OFF?')

    def _build_body(self, body):
        """Build the concurrency spinboxes and the safe-path list editor."""
        page = tk.Frame(body, bg=C['bg'], padx=6, pady=4)
        page.pack(fill='both', expand=True)

        # ── Concurrency controls: browser + fingerprint limits. Laid out in a
        # shared grid so the spinboxes line up under one column regardless of the
        # differing label widths (a proportional font makes packed labels unequal).
        nums = tk.Frame(page, bg=C['bg'])
        nums.pack(fill='x', pady=(0, 6))
        tk.Label(nums, text='Max concurrent browsers:', bg=C['bg'],
                 font=C['font_b'], anchor='w').grid(row=0, column=0, sticky='w', pady=(0, 6))
        self._concurrency_var = tk.IntVar(
            value=max(1, int(self.settings.get('max_concurrent_browsers', 5))))
        _conc_sb = tk.Spinbox(nums, textvariable=self._concurrency_var, from_=1,
                              to=20, increment=1, width=5, bg=C['window'],
                              fg=C['black'], relief='sunken', bd=2, font=C['font'])
        _conc_sb.grid(row=0, column=1, sticky='w', padx=(6, 0), pady=(0, 6))
        attach_tooltip(_conc_sb, 'Maximum browser instances the crawler runs at '
                                 'once.')

        tk.Label(nums, text='Max fingerprint workers:', bg=C['bg'],
                 font=C['font_b'], anchor='w').grid(row=1, column=0, sticky='w')
        self._fp_workers_var = tk.IntVar(
            value=max(1, int(self.settings.get('max_fingerprint_workers', 8))))
        _fpw_sb = tk.Spinbox(nums, textvariable=self._fp_workers_var, from_=1,
                             to=32, increment=1, width=5, bg=C['window'],
                             fg=C['black'], relief='sunken', bd=2, font=C['font'])
        _fpw_sb.grid(row=1, column=1, sticky='w', padx=(6, 0))
        attach_tooltip(_fpw_sb, 'Maximum parallel workers used for technology '
                                'fingerprinting.')
        tk.Label(nums, text='Request delay (s):', bg=C['bg'], font=C['font_b'],
                 anchor='w').grid(row=2, column=0, sticky='w', pady=(6, 0))
        self._browser_delay_var = tk.StringVar(
            value=_fmt_delay(self.settings.get('browser_delay', 0.0)))
        _bd_sb = delay_spinbox(nums, self._browser_delay_var, width=5)
        _bd_sb.grid(row=2, column=1, sticky='w', padx=(6, 0), pady=(6, 0))
        attach_tooltip(_bd_sb, 'Seconds to wait before each request the crawl sends '
                               '(decimals allowed, 0.5 = half a second); 0 = no wait.')
        ttk.Separator(page, orient='horizontal').pack(fill='x', pady=(2, 8))

        kind = safety_type_value(self.settings.get('browser_safety_type'), 'whitelist')
        self._build_safety_list(
            page, kind, self.settings.get('whitelist_paths'),
            self.settings.get('whitelist_enabled', True),
            "Non-GET paths the crawler may (Whitelist) or may not (Blacklist) "
            "auto-probe. One word or '*' pattern per line, '#' starts a comment.")
        # 'Auth scan: ON/OFF' sits between Type (packed left) and Safe-path list
        # (packed right) on the list's top line.
        self._auth_scan_check(self._safety_top, 'browser_auth_scan').pack(
            side='left', padx=(10, 0))

    def _build_left_buttons(self, bar):
        """Load list… and Reset at the bottom left."""
        Btn(bar, text='Load list…', command=self._load_whitelist).pack(side='left', padx=4)
        Btn(bar, text='Reset',
            command=self._reset_safety_list).pack(side='left', padx=(0, 4))

    def _load_whitelist(self):
        """Append a file's paths (one per line) to the whitelist textbox."""
        fn = self.run_child_dialog(
            filedialog.askopenfilename, title='Load safe-path list',
            filetypes=[('Text files', '*.txt *.lst *.dict'),
                       ('All files', '*.*')])
        if not fn:
            return
        try:
            with open(fn, 'r', encoding='utf-8', errors='ignore') as f:
                data = f.read()
        except Exception as e:
            self.run_child_dialog(messagebox.showerror, 'Load error', str(e))
            return
        current = self._wl_txt.get('1.0', 'end').rstrip('\n')
        self._wl_txt.set_content((current + '\n' + data) if current else data)

    def _gather(self) -> dict:
        """The concurrency limits and the safe-path list's state, type and rules."""
        return {
            'whitelist_enabled': bool(self._wl_enabled.get()),
            'whitelist_paths': self._gather_safety_list(),
            'browser_safety_type': self._safety_kind,
            'max_concurrent_browsers': max(1, int(self._concurrency_var.get())),
            'max_fingerprint_workers': max(1, int(self._fp_workers_var.get())),
            'browser_delay': delay_value(self._browser_delay_var.get()),
            'browser_auth_scan': bool(self._auth_scan_var.get()),
        }


class FuzzerScanDialog(_SafetyListMixin, _SettingsPopup):
    """Manage fuzzer-scan (Scan Settings ▸ Manage): the root path wordlist the Fuzzing
    scan type brute-forces (/admin, /backup, …), how many subfolder levels to combine
    it into and the extensions to try on every path (see fuzz_paths), in the Wordlist
    tab, plus whether the scan fuzzes subdomains (FUZZ.example.com), directories
    (example.com/FUZZ) or both, with a Subdomain wordlist beside the Directory one;
    the Safety tab holds the list of what the scan may or may not request. Each box
    shows the user's wordlist, or the built-in default when none is set; the Load
    button under it replaces it with a file's contents. Saving text identical to
    the default stores nothing, so the default keeps tracking the built-in list."""
    _TITLE = 'Manage Fuzzer-Scan'
    _SIZE = (480, 480)
    _SAFETY_OFF_WARNING = (
        'Turning the safe-path list OFF lets the Fuzzing scan request EVERY path, '
        'including ones like /logout or /install, which some apps act on even for a '
        'plain GET.\n\nContinue with the list OFF?')

    def _build_body(self, body):
        """Build the Wordlist and Safety tabs."""
        nb = ttk.Notebook(body)
        nb.pack(fill='both', expand=True)
        self._nb = nb
        self._tab_wordlist(nb)
        self._tab_safety(nb)
        nb.bind('<<NotebookTabChanged>>', self._sync_load_button, add='+')

    def _tab_safety(self, nb):
        """The Safety tab: the same layout as Wordlist, for the list every request
        of the scan must pass."""
        page = tk.Frame(nb, bg=C['bg'], padx=6, pady=4)
        nb.add(page, text='Safety')
        self._safety_page = page
        self._build_safety_list(
            page, safety_type_value(self.settings.get('fuzz_safety_type')),
            self.settings.get('fuzz_safety_list'),
            self.settings.get('fuzz_safety_enabled', True),
            "Requests the scan may (Whitelist) or may not (Blacklist) send. One word "
            "or '*' pattern per line, matched against the path and query; '#' starts "
            "a comment.")

    def _tab_wordlist(self, nb):
        """The Wordlist tab: the Subdomain / Directory checkboxes, the two
        editable wordlist boxes side by side (each with its Load button under it)
        and, below them, the subfolder and extension controls."""
        page = tk.Frame(nb, bg=C['bg'], padx=6, pady=4)
        nb.add(page, text='Wordlist')
        self._build_combinations(page)
        self._build_targets(page)
        lists = tk.Frame(page, bg=C['bg'])
        lists.pack(fill='both', expand=True, pady=(6, 0))
        # uniform= keeps the two columns exactly half each, whatever their content.
        lists.columnconfigure(0, weight=1, uniform='fzlists')
        lists.columnconfigure(1, weight=1, uniform='fzlists')
        lists.rowconfigure(1, weight=1)
        self._fz_sub_txt, self._fz_sub_load = self._wordlist_column(
            lists, 0, 'Subdomain wordlist:', 'Load subdomain wordlist…',
            self.settings.get('fuzz_sub_wordlist'), DEFAULT_SUBDOMAIN_WORDLIST,
            "Labels the Fuzzing scan tries as FUZZ.example.com, one per line ('#' "
            "comments). Each one that resolves gets its own scan. Text matching the "
            "default stores nothing and keeps following the built-in list, sized "
            "by the scan mode.", self._load_sub_wordlist, padx=(0, 3))
        self._fz_txt, self._fz_dir_load = self._wordlist_column(
            lists, 1, 'Directory wordlist:', 'Load directory wordlist…',
            self.settings.get('fuzz_wordlist'), DEFAULT_FUZZ_WORDLIST,
            "Paths the Fuzzing scan brute-forces as example.com/FUZZ, one per line "
            "('#' comments, leading '/' optional); text matching the default "
            "stores nothing and keeps following the built-in list.",
            self._load_dir_wordlist, padx=(3, 0))
        self._build_delay(lists, 0, padx=(0, 3))
        self._build_subfolders(lists, 1, padx=(3, 0))
        self._sync_targets()

    def _build_delay(self, grid, col, padx):
        """Delay (s): label + spinbox under Load subdomain wordlist…, on the same
        line as Subfolders."""
        row = tk.Frame(grid, bg=C['bg'])
        row.grid(row=3, column=col, sticky='w', padx=padx, pady=(6, 0))
        tk.Label(row, text='Delay (s):', bg=C['bg'], font=C['font_b'], anchor='w'
                 ).pack(side='left')
        self._fz_delay_var = tk.StringVar(
            value=_fmt_delay(self.settings.get('fuzz_delay', 0.0)))
        delay_spinbox(row, self._fz_delay_var).pack(side='left', padx=(6, 0))

    def _build_subfolders(self, grid, col, padx):
        """Subfolders: label + spinbox under Load directory wordlist…, the label's
        left edge on the button's. Only used by Directory fuzzing."""
        row = tk.Frame(grid, bg=C['bg'])
        row.grid(row=3, column=col, sticky='w', padx=padx, pady=(6, 0))
        self._fz_depth_lbl = tk.Label(row, text='Subfolders:', bg=C['bg'],
                                      font=C['font_b'], anchor='w')
        self._fz_depth_lbl.pack(side='left')
        self._fz_depth_var = tk.StringVar(
            value=str(fuzz_depth_value(self.settings.get('fuzz_depth', 1))))
        self._fz_depth = tk.Spinbox(row, textvariable=self._fz_depth_var, from_=1,
                                    to=FUZZ_MAX_DEPTH, increment=1, width=5,
                                    bg=C['window'], fg=C['black'], relief='sunken',
                                    bd=2, font=C['font'])
        self._fz_depth.pack(side='left', padx=(6, 0))
        attach_tooltip(self._fz_depth,
                       'Levels to combine the directory wordlist into: 2 tests '
                       '/fuzz1 and every /fuzz1/fuzz2. Each level multiplies the '
                       'requests by the size of the wordlist.')

    def _wordlist_column(self, grid, col, caption, load_text, saved, default, tip,
                         load_cmd, padx):
        """One wordlist column: caption, box (scrollbars included) and its Load
        button under it, left-aligned with the box. Returns (box, button)."""
        tk.Label(grid, text=caption, bg=C['bg'], font=C['font_b'], anchor='w'
                 ).grid(row=0, column=col, sticky='w', padx=padx)
        # Explicit small width/height so the Text's natural size can't force the
        # fixed-size dialog; the grid cell gives it the column's share.
        tw = tk.Frame(grid, bg=C['bg'])
        tw.grid(row=1, column=col, sticky='nsew', padx=padx, pady=(2, 0))
        box = dual_scrollbars(EditText95(tw, width=10, height=8))
        attach_tooltip(box, tip)
        box.set_content((saved or '').strip() or default)
        btn = Btn(grid, text=load_text, command=load_cmd)
        btn.grid(row=2, column=col, sticky='ew', padx=padx, pady=(4, 0))  # box's width
        return box, btn

    def _build_targets(self, page):
        """The Fuzz: Subdomain / Directory checkboxes (at least one stays ticked)
        and, at the extreme right of the same line, the 'Auth scan: ON/OFF'
        toggle."""
        row = tk.Frame(page, bg=C['bg'])
        row.pack(side='top', fill='x')
        # 'Auth scan: ON/OFF' pinned to the extreme RIGHT of the line; Fuzz: …
        # stays on the left.
        self._auth_scan_check(row, 'fuzz_auth_scan').pack(side='right')
        tk.Label(row, text='Fuzz:', bg=C['bg'], font=C['font_b'], anchor='w'
                 ).pack(side='left')
        targets = fuzz_targets_value(self.settings.get('fuzz_targets'))
        self._fz_target_vars = {}
        tips = {'subdomain': 'Brute-force subdomains: FUZZ.example.com.',
                'directory': 'Brute-force paths: example.com/FUZZ (on every '
                             'subdomain found too, when Subdomain is ticked).'}
        for key, label in FUZZ_TARGETS:
            var = tk.BooleanVar(value=key in targets)
            self._fz_target_vars[key] = var
            cb = tk.Checkbutton(row, text=label, variable=var, bg=C['bg'],
                                activebackground=C['bg'], selectcolor=C['window'],
                                highlightthickness=0, takefocus=0, font=C['font'],
                                command=lambda k=key: self._toggle_target(k))
            cb.pack(side='left', padx=(6, 0))
            attach_tooltip(cb, tips[key])

    def _toggle_target(self, key):
        """Keep at least one target ticked, then refresh the boxes."""
        if not any(v.get() for v in self._fz_target_vars.values()):
            self._fz_target_vars[key].set(True)
        self._sync_targets()

    def _fz_targets(self) -> tuple:
        return fuzz_targets_value(
            [k for k, v in self._fz_target_vars.items() if v.get()])

    def _sync_targets(self):
        """Grey out the wordlist (and its Load button) of an unticked target, and
        Subfolders when Directory is off."""
        targets = self._fz_targets()
        for key, box, btn in (('subdomain', self._fz_sub_txt, self._fz_sub_load),
                              ('directory', self._fz_txt, self._fz_dir_load)):
            on = key in targets
            box.config(state='normal' if on else 'disabled',
                       fg=C['black'] if on else C['disabled_fg'])
            btn.config(state='normal' if on else 'disabled')
        on = 'directory' in targets
        self._fz_depth.config(state='normal' if on else 'disabled')
        self._fz_depth_lbl.config(fg=C['black'] if on else C['disabled_fg'])

    def _build_combinations(self, page):
        """The Mode checkboxes and the multi-select Extensions dropdown, packed
        first at the page's foot so the wordlist boxes take what's left. (Delay and
        Subfolders share the line under the two wordlists.)"""
        grid = tk.Frame(page, bg=C['bg'])
        grid.pack(side='bottom', fill='x', pady=(8, 0))
        tk.Label(grid, text='Mode:', bg=C['bg'], font=C['font_b'], anchor='w',
                 width=14).grid(row=0, column=0, sticky='w', pady=4)
        self._fz_mode_var = tk.StringVar(
            value=fuzz_mode_value(self.settings.get('fuzz_mode')))
        modes = tk.Frame(grid, bg=C['bg'])
        modes.grid(row=0, column=1, sticky='w', padx=(2, 0), pady=4)
        for cb in exclusive_checks(modes, self._fz_mode_var, FUZZ_MODES):
            cb.config(padx=0)
            attach_tooltip(cb, 'Full-sweep tries every subfolder combination. Skip 404 '
                               'goes deeper only under paths that did not answer 404: '
                               'far fewer requests, but it misses /a/b when /a is 404.')
        tk.Label(grid, text='Extensions:', bg=C['bg'], font=C['font_b'], anchor='w',
                 width=14).grid(row=1, column=0, sticky='w', pady=4)
        self._fz_exts = set(fuzz_exts_value(self.settings.get('fuzz_extensions')))
        self._fz_ext_btn = scroll_menu(grid, self._fz_ext_label(),
                                       self._fz_ext_rows, width=22, keep_scroll=True)
        self._fz_ext_btn.grid(row=1, column=1, sticky='w', padx=(6, 0), pady=4)
        attach_tooltip(self._fz_ext_btn, 'Extensions tried on every path above, as '
                                         'well as the bare path. None keeps the '
                                         'file extensions chosen by the scan mode.')

    def _fz_ext_label(self) -> str:
        """The Extensions button's text: what is selected, in a fixed width."""
        n = len(self._fz_exts)
        if n == len(FUZZ_EXTENSIONS):
            return 'All'
        if n == 0:
            return 'None'
        return ', '.join(fuzz_exts_value(self._fz_exts)) if n <= 2 else f'{n} selected'

    def _fz_ext_rows(self):
        """The Extensions menu rows: Select all, then each extension A–Z."""
        rows = mark_rows([('all', 'Select all')],
                         lambda _v: len(self._fz_exts) == len(FUZZ_EXTENSIONS),
                         self._fz_toggle_all)
        rows.append((divider(), None))
        options = [(e, e) for e in sorted(FUZZ_EXTENSIONS)]
        return rows + mark_rows(options, lambda e: e in self._fz_exts,
                                self._fz_toggle_ext)

    def _fz_toggle_all(self, _value=None):
        """Select every extension, or clear them when they already all are."""
        everything = set(FUZZ_EXTENSIONS)
        self._fz_exts = set() if self._fz_exts == everything else everything
        self._fz_ext_changed()

    def _fz_toggle_ext(self, ext):
        self._fz_exts ^= {ext}
        self._fz_ext_changed()

    def _fz_ext_changed(self):
        """Show the new selection and reopen, so several can be ticked in a row."""
        _menu_btn_settext(self._fz_ext_btn, self._fz_ext_label())
        self._fz_ext_btn.open_menu()

    def _build_left_buttons(self, bar):
        """On the Safety tab only: Load List… at the bottom left and Reset to its
        right (the Wordlist tab has a Load button under each box instead)."""
        self._load_btn = Btn(bar, text='Load List…', command=self._load_safety_list)
        self._reset_btn = Btn(bar, text='Reset', command=self._reset_safety_list)

    def _on_safety_tab(self) -> bool:
        return self._nb.select() == str(self._safety_page)

    def _sync_load_button(self, _e=None):
        if self._on_safety_tab():
            self._load_btn.pack(side='left', padx=4)
            self._reset_btn.pack(side='left', padx=(0, 4), after=self._load_btn)
        else:
            self._load_btn.pack_forget()
            self._reset_btn.pack_forget()

    def _load_into(self, box, title):
        """Replace `box` with the contents of a file the user picks."""
        fn = self.run_child_dialog(
            filedialog.askopenfilename, title=title,
            filetypes=[('Wordlists', '*.txt *.lst *.dict *.wordlist'),
                       ('All files', '*.*')])
        if not fn:
            return
        try:
            with open(fn, 'r', encoding='utf-8', errors='ignore') as f:
                data = f.read()
        except Exception as e:
            self.run_child_dialog(messagebox.showerror, 'Load error', str(e))
            return
        box.set_content(data.rstrip('\n'))

    def _load_safety_list(self):
        self._load_into(self._safety_box, 'Load safety list')

    def _load_sub_wordlist(self):
        self._load_into(self._fz_sub_txt, 'Load subdomain wordlist')

    def _load_dir_wordlist(self):
        self._load_into(self._fz_txt, 'Load directory wordlist')

    @staticmethod
    def _list_text(box, parse) -> str:
        """A wordlist box's text — '' when it is blank or parses the same as the
        built-in default, so an unset list keeps following the default."""
        text = box.get('1.0', 'end').rstrip('\n')
        return '' if not text.strip() or parse(text) == parse('') else text

    def _gather(self) -> dict:
        """The targets, both wordlists, the subfolder depth, the extensions and the
        safety list."""
        return {'fuzz_wordlist': self._list_text(self._fz_txt, fuzz_words_from_text),
                'fuzz_sub_wordlist': self._list_text(self._fz_sub_txt,
                                                     fuzz_subdomains_from_text),
                'fuzz_targets': list(self._fz_targets()),
                'fuzz_depth': fuzz_depth_value(self._fz_depth_var.get()),
                'fuzz_mode': fuzz_mode_value(self._fz_mode_var.get()),
                'fuzz_extensions': list(fuzz_exts_value(self._fz_exts)),
                'fuzz_safety_type': self._safety_kind,
                'fuzz_safety_enabled': bool(self._wl_enabled.get()),
                'fuzz_delay': delay_value(self._fz_delay_var.get()),
                'fuzz_auth_scan': bool(self._auth_scan_var.get()),
                'fuzz_safety_list': self._gather_safety_list()}


class TechScanDialog(_SettingsPopup):
    """Manage tech-scan (Scan Settings ▸ Manage): the Passive / Active probe groups,
    the per-request delay, and every request the ACTIVE Tech Scan sends — the probe
    paths it requests, the ports it connects to, and the one benign string its WAF
    probe triggers with. The Tech Scan only fingerprints, it never exploits. An
    unchanged box stores nothing, so it keeps following the built-in defaults."""
    _TITLE = 'Manage Tech-Scan'
    _SIZE = (480, 520)

    def _build_body(self, body):
        """A header (Delay, top-right), the Passive/Active group toggles, then the
        active requests: probe paths (expands), ports, and the WAF trigger string."""
        page = tk.Frame(body, bg=C['bg'], padx=6, pady=4)
        page.pack(fill='both', expand=True)

        # ── header: title + Delay spinbox pinned top-right ──
        head = tk.Frame(page, bg=C['bg'])
        head.pack(fill='x')
        tk.Label(head, text='Active requests the Tech Scan sends:', bg=C['bg'],
                 font=C['font_b'], anchor='w').pack(side='left')
        self._tech_delay_var = tk.StringVar(
            value=_fmt_delay(self.settings.get('tech_delay', 0.0)))
        delay_spinbox(head, self._tech_delay_var, width=5).pack(side='right')
        tk.Label(head, text='Delay:', bg=C['bg'], font=C['font_b']).pack(
            side='right', padx=(0, 4))

        # ── Passive / Active probe groups (independent on/off → checkboxes) ──
        grp = tk.Frame(page, bg=C['bg'])
        grp.pack(fill='x', pady=(4, 0))
        tk.Label(grp, text='Probes:', bg=C['bg'], font=C['font_b'], anchor='w',
                 width=8).pack(side='left')
        self._tech_passive = tk.BooleanVar(
            value=bool(self.settings.get('tech_passive', True)))
        self._tech_active = tk.BooleanVar(
            value=bool(self.settings.get('tech_active', True)))
        for var, label, tip in (
                (self._tech_passive, 'Passive',
                 'Read what the server already returns: headers, TLS, DNS, favicon, '
                 'JS/DOM signatures. Sends no probing requests.'),
                (self._tech_active, 'Active',
                 'Send the probe paths, port connects, OPTIONS and the WAF trigger '
                 'below. Needed to find unlinked files and open services.')):
            cb = tk.Checkbutton(grp, text=label, variable=var, bg=C['bg'],
                                activebackground=C['bg'], selectcolor=C['window'],
                                highlightthickness=0, takefocus=0, font=C['font'],
                                command=self._sync_active_enabled)
            cb.pack(side='left', padx=(0, 10))
            attach_tooltip(cb, tip)

        # ── WAF trigger (bottom), ports (above it), paths (fills the rest) ──
        waf = tk.Frame(page, bg=C['bg'])
        waf.pack(side='bottom', fill='x', pady=(8, 0))
        tk.Label(waf, text='WAF trigger payload:', bg=C['bg'],
                 font=C['font_b'], anchor='w').pack(fill='x')
        self._tech_waf_var = tk.StringVar(
            value=self.settings.get('tech_waf_payload') or DEFAULT_WAF_PROBE)
        self._tech_waf_e = Entry95(waf, textvariable=self._tech_waf_var)
        self._tech_waf_e.pack(fill='x', pady=(4, 0))
        attach_tooltip(self._tech_waf_e, 'The single benign string the Tech Scan '
                       'sends once to see whether a WAF blocks it. It fingerprints '
                       'the WAF; it does not exploit anything.')

        ports = tk.Frame(page, bg=C['bg'])
        ports.pack(side='bottom', fill='x', pady=(8, 0))
        tk.Label(ports, text='Ports:', bg=C['bg'],
                 font=C['font_b'], anchor='w').pack(fill='x')
        pw = tk.Frame(ports, bg=C['bg'])
        pw.pack(fill='x', pady=(4, 0))
        self._tech_ports = dual_scrollbars(EditText95(pw, width=40, height=4))
        attach_tooltip(self._tech_ports, 'Ports the Tech Scan TCP-connects to, '
                       "finding open services (3306 mysql, 5432 postgres, …). One "
                       "'port  service' per line; only the number is used.")
        self._tech_ports.set_content(
            self.settings.get('tech_probe_ports') or default_tech_ports_text())

        tk.Label(page, text='Probe paths:', bg=C['bg'],
                 font=C['font_b'], anchor='w').pack(fill='x', pady=(8, 0))
        tw = tk.Frame(page, bg=C['bg'])
        tw.pack(fill='both', expand=True, pady=(6, 0))
        self._tech_txt = dual_scrollbars(EditText95(tw, width=40, height=8))
        attach_tooltip(self._tech_txt, 'Paths the Tech Scan requests to see which '
                                       'exist (/.git/HEAD, /.env, …), one per line; '
                                       "'#' starts a comment. Reading a path reveals "
                                       'a technology; nothing is exploited.')
        self._tech_txt.set_content(
            self.settings.get('tech_probe_paths') or default_tech_paths_text())
        self._sync_active_enabled()

    def _active_widgets(self):
        """The editors that only matter when Active probing is on."""
        return (self._tech_txt, self._tech_ports, self._tech_waf_e)

    def _sync_active_enabled(self):
        """Grey the active-request editors out when Active probing is off — they
        are only sent then. Passive-only still reads headers/TLS/DNS/signatures."""
        state = 'normal' if self._tech_active.get() else 'disabled'
        for w in self._active_widgets():
            try:
                w.config(state=state)
            except tk.TclError:
                pass

    def _build_left_buttons(self, bar):
        """Load list… and Reset at the bottom left (the probe-paths list)."""
        Btn(bar, text='Load list…', command=self._load_tech_paths).pack(
            side='left', padx=4)
        Btn(bar, text='Reset',
            command=lambda: self._tech_txt.set_content(default_tech_paths_text())
            ).pack(side='left', padx=(0, 4))

    def _load_tech_paths(self):
        """Replace the probe-paths box with a file's contents."""
        fn = self.run_child_dialog(
            filedialog.askopenfilename, title='Load tech-scan probe paths',
            filetypes=[('Path lists', '*.txt *.lst *.dict'), ('All files', '*.*')])
        if not fn:
            return
        try:
            with open(fn, 'r', encoding='utf-8', errors='ignore') as f:
                data = f.read()
        except Exception as e:
            self.run_child_dialog(messagebox.showerror, 'Load error', str(e))
            return
        self._tech_txt.set_content(data.rstrip('\n'))

    def _gather(self) -> dict:
        """The probe groups, delay, and the active payloads — each stored as ''
        when it equals the built-in default, so an unchanged box keeps following it."""
        paths = self._tech_txt.get('1.0', 'end').rstrip('\n')
        if (not paths.strip()
                or tech_paths_from_text(paths) == tech_paths_from_text(
                    default_tech_paths_text())):
            paths = ''
        ports = self._tech_ports.get('1.0', 'end').rstrip('\n')
        if (not ports.strip()
                or tech_ports_from_text(ports) == tech_ports_from_text(
                    default_tech_ports_text())):
            ports = ''
        waf = self._tech_waf_var.get().strip()
        if not waf or waf == DEFAULT_WAF_PROBE:
            waf = ''
        return {'tech_probe_paths': paths, 'tech_probe_ports': ports,
                'tech_waf_payload': waf,
                'tech_passive': bool(self._tech_passive.get()),
                'tech_active': bool(self._tech_active.get()),
                'tech_delay': delay_value(self._tech_delay_var.get())}


# ─────────────────────────────────────────────
# Scan Results popup (Browser / Fuzzing / Tech tabs)
# ─────────────────────────────────────────────
# Tab order = the Scan Settings ▸ Type order: (scan type, tab label).
SCAN_RESULT_TABS = (('browser', 'Browser'), ('fuzzing', 'Fuzzing'),
                    ('tech', 'Tech'))
_SCAN_KIND_NAMES = dict(SCAN_RESULT_TABS)


def _fmt_duration(secs):
    """'2h 03m 04s' / '3m 04s' / '4s' for a number of seconds."""
    secs = max(0, int(secs))
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    if h:
        return '%dh %02dm %02ds' % (h, m, s)
    if m:
        return '%dm %02ds' % (m, s)
    return '%ds' % s


def _scan_run_lines(run, now=None):
    """The Status / Started / Duration lines of one scan run record
    ({'state', 'started', 'ended'}, datetimes), or [] without one."""
    if not run:
        return []
    now = now or datetime.now()
    started, ended = run.get('started'), run.get('ended')
    lines = ['Status:     %s' % str(run.get('state') or '?').capitalize()]
    if started:
        lines.append('Started:    %s' % started.strftime('%Y-%m-%d %H:%M:%S'))
        lines.append('Duration:   %s%s' % (_fmt_duration(
            ((ended or now) - started).total_seconds()),
            '' if ended else ' (running)'))
    return lines


def _count_line(counts, order=None):
    """'page 3 · script 2' from {key: n}, in `order` (else by count)."""
    keys = [k for k in (order or sorted(counts, key=lambda k: -counts[k]))
            if counts.get(k)]
    return ' · '.join('%s %d' % (k, counts[k]) for k in keys) or '—'


def scan_summary_text(kind, host, nodes, run=None, now=None):
    """A Browser / Fuzzing scan's summary for one host: how the last run went
    (`run`, see _scan_run_lines) and what it found among `nodes` (that host's
    SiteNodes tagged scan_kind == `kind`). The nodes themselves are browsed in
    the Site Structure, so this only counts them."""
    name = _SCAN_KIND_NAMES.get(kind, kind)
    mine = [n for n in nodes if getattr(n, 'scan_kind', '') == kind]
    head = ['%s scan — %s' % (name, host or '?'), '']
    if not mine and not run:
        return '\n'.join(head + [
            'No %s scan yet for this host.' % name.lower(), '',
            'Choose Scan Settings ▸ Type ▸ %s, then click SCAN TARGET.' % name])
    lines = head + _scan_run_lines(run, now)
    if len(lines) > len(head):
        lines.append('')
    misses = [n for n in mine if getattr(n, 'probe_miss', False)]
    found = [n for n in mine if not getattr(n, 'probe_miss', False)]
    by_type, by_status = {}, {}
    for n in found:
        t = n.node_type or 'page'
        by_type[t] = by_type.get(t, 0) + 1
        k = GraphPanel._status_key(n.resp_status)
        by_status[k] = by_status.get(k, 0) + 1
    labels = dict(GraphPanel._STATUS_FILTERS)
    status = {labels[k].split(' ')[0] if k != 'none' else 'no response': v
              for k, v in by_status.items()}
    errors = sum(getattr(n, 'probe_state', 'ok') == 'error' for n in found)
    unsent = sum(getattr(n, 'probe_state', 'ok') == 'unsent' for n in found)
    forms = sum(len(n.forms or []) for n in found)
    gets = sum(len(n.get_params or {}) for n in found)
    posts = sum(len(n.post_params or {}) for n in found)
    lines += [
        'Nodes found: %d   (browse them in the Site Structure)' % len(found),
        '  By type:    %s' % _count_line(
            by_type, ('page', 'file', 'redirect', 'script', 'endpoint',
                      'shell', 'dir')),
        '  By status:  %s' % _count_line(
            status, ('1xx', '2xx', '3xx', '404', '4xx', '5xx',
                     'no response')),
    ]
    if errors:
        lines.append('  Errors:     %d' % errors)
    if unsent:
        lines.append('  Not requested (seeded only): %d' % unsent)
    if misses:
        lines.append('  404 probes: %d (hidden by default: Options ▸ Filter ▸ '
                     'By status code ▸ 404 Not Found)' % len(misses))
    lines += ['',
              'Forms:      %d' % forms,
              'Parameters: %d (GET %d · POST %d)' % (gets + posts, gets, posts)]
    return '\n'.join(lines)


def tech_result_text(host, fp_text, run=None, now=None):
    """The Tech tab for one host: the run's status lines, then the detected
    technologies (`fp_text`, the fingerprint), or how to get them."""
    head = ['Tech scan — %s' % (host or '?'), '']
    if not (fp_text or '').strip() and not run:
        return '\n'.join(head + [
            'No tech scan yet for this host.', '',
            'Choose Scan Settings ▸ Type ▸ Tech, then click SCAN TARGET.'])
    lines = head + _scan_run_lines(run, now)
    if len(lines) > len(head):
        lines.append('')
    return '\n'.join(lines + [(fp_text or '').strip() or '(no result yet)'])


# ── Scan Results colour scheme ───────────────────────────────────────────────
# The tabs' text (scan_summary_text / tech_result_text / the fingerprint) is
# coloured line by line in the active style's colours: the title and the
# '── Section ──' headers like keywords, 'Label:' like header names, numbers
# and bullets like code, run states and status-code classes in the log colours
# (green good, amber attention, red errors) and hints/placeholders dimmed.
SCAN_RESULT_ROLES = ('title', 'section', 'label', 'number', 'bullet', 'url',
                     'ok', 'warn', 'err', 'dim')

_SR_SECTION = re.compile(r'^\s*──.*──\s*$')
_SR_LABEL = re.compile(r'^(\s*)(?:(•)\s*)?([A-Za-z][\w .()/+-]{0,40}?):(?=\s|$)')
_SR_NUMBER = re.compile(r'(?<![\w.])\d+(?:\.\d+)?(?:ms|[hms])?(?![\w.])')
_SR_CODE = re.compile(r'(?<![\w.])(1xx|2xx|3xx|404|4xx|5xx|no response)(?=\s+\d)')
_SR_URL = re.compile(r'https?://\S+')
_SR_PAREN_HINT = re.compile(r'\((?:browse them|hidden by default|running)[^)]*\)')
_SR_STATE = {'complete': 'ok', 'running': 'warn', 'stopped': 'warn',
             'failed': 'err'}
_SR_CODE_ROLE = {'1xx': 'number', '2xx': 'ok', '3xx': 'url', '404': 'warn',
                 '4xx': 'warn', '5xx': 'err', 'no response': 'dim'}
_SR_DIM_START = ('No ', 'Choose Scan Settings', 'Set a target', '(')
_SR_ERR_LABELS = ('errors', 'missing')
_SR_WARN_LABELS = ('not requested (seeded only)', '404 probes')


def scan_result_spans(text):
    """Colour spans for a Scan Results tab's text: [(role, line, start, end)]
    with 1-based lines and character columns (Tk text indices), roles from
    SCAN_RESULT_ROLES. Later spans win where they overlap (they are applied in
    order)."""
    out = []
    first = True
    for ln, line in enumerate((text or '').split('\n'), 1):
        body = line.strip()
        if not body:
            continue
        if first:
            out.append(('title', ln, 0, len(line)))
            first = False
            continue
        if _SR_SECTION.match(line):
            out.append(('section', ln, 0, len(line)))
            continue
        if body.startswith(_SR_DIM_START):
            role = 'err' if 'error' in body.lower() else 'dim'
            out.append((role, ln, 0, len(line)))
            continue
        val_start = 0
        m = _SR_LABEL.match(line)
        label = ''
        if m:
            if m.group(2):
                out.append(('bullet', ln, m.start(2), m.end(2)))
            label = m.group(3).strip().lower()
            out.append(('label', ln, m.start(3), m.end(3) + 1))
            val_start = m.end(3) + 1
        else:
            b = line.find('•')
            if b >= 0 and not line[:b].strip():
                out.append(('bullet', ln, b, b + 1))
                val_start = b + 1
        value = line[val_start:]
        vs = value.strip().lower()
        if label == 'status' and vs.split(' ')[0] in _SR_STATE:
            out.append((_SR_STATE[vs.split(' ')[0]], ln, val_start, len(line)))
            continue
        if label in _SR_ERR_LABELS or 'error' in vs:
            out.append(('err', ln, val_start, len(line)))
            continue
        for n in _SR_NUMBER.finditer(value):
            out.append(('number', ln, val_start + n.start(), val_start + n.end()))
        for c in _SR_CODE.finditer(value):
            out.append((_SR_CODE_ROLE[c.group(1)], ln,
                        val_start + c.start(), val_start + c.end()))
        for u in _SR_URL.finditer(value):
            out.append(('url', ln, val_start + u.start(), val_start + u.end()))
        if label in _SR_WARN_LABELS:
            out.append(('warn', ln, val_start, len(line)))
        for h in _SR_PAREN_HINT.finditer(value):
            role = 'warn' if h.group(0).startswith('(running') else 'dim'
            out.append((role, ln, val_start + h.start(), val_start + h.end()))
    return out


def scan_result_colors(palette=None):
    """{role: (foreground, bold?)} from the active style: syntax colours for
    the structure, the log colours for states."""
    p = palette or C
    syn = {t: cfg['foreground'] for t, cfg in SYNTAX_COLORS.items()}
    fg = p.get('black', '#000000')
    return {'title': (syn.get('tag', fg), True),
            'section': (syn.get('keyword', fg), True),
            'label': (syn.get('header_name', fg), False),
            'number': (syn.get('number', fg), False),
            'bullet': (syn.get('punct', fg), False),
            'url': (syn.get('url', fg), False),
            'ok': (p.get('log_ok', fg), False),
            'warn': (p.get('log_warn', fg), False),
            'err': (p.get('log_err', fg), False),
            'dim': (p.get('log_ts', fg), False)}


def scan_result_tag_setup(txt):
    """Configure the 'sr_<role>' tags on Text `txt` in the active style."""
    from tkinter import font as _tkfont
    try:
        base = _tkfont.Font(font=txt.cget('font')).actual()
    except Exception:
        base = None
    for role, (colour, bold) in scan_result_colors().items():
        kw = {'foreground': colour}
        if bold and base:
            kw['font'] = (base['family'], base['size'], 'bold')
        txt.tag_configure('sr_' + role, **kw)
    # Later roles win where spans overlap (states over numbers, …).
    for role in SCAN_RESULT_ROLES:
        txt.tag_raise('sr_' + role)


def scan_result_colorize(txt, text=None):
    """(Re)apply the Scan Results colours to Text `txt` (its own text unless
    `text` is the text it holds)."""
    if text is None:
        text = txt.get('1.0', 'end-1c')
    scan_result_tag_setup(txt)
    for role in SCAN_RESULT_ROLES:
        txt.tag_remove('sr_' + role, '1.0', 'end')
    for role, ln, a, b in scan_result_spans(text):
        txt.tag_add('sr_' + role, '%d.%d' % (ln, a), '%d.%d' % (ln, b))


class ScanResultsDialog(ModalToplevel):
    """Scan Results: one tab per scan type (Browser / Fuzzing / Tech) for the
    host chosen in the Domain ▾ dropdown, which sits on the tab strip's line at
    the top-right (the Node Inspector's layout). Browser and Fuzzing show a
    summary — their nodes are in the Site Structure — and Tech the detected
    technologies. The caller supplies the content: `get_hosts()` → [host, …],
    `get_text(kind, host)` → the tab's text. The popup refreshes itself every
    couple of seconds, so a running scan's counts keep moving."""

    _REFRESH_MS = 2000

    def __init__(self, parent, get_hosts, get_text, host='', tab='browser'):
        super().__init__(parent)
        self.get_hosts, self.get_text = get_hosts, get_text
        self.host = host
        self.title('Scan Results')
        self.configure(bg=C['bg'])

        container = tk.Frame(self, bg=C['bg'])
        container.pack(fill='both', expand=True, padx=6, pady=6)
        self.nb = ttk.Notebook(container)
        self.nb.pack(fill='both', expand=True)
        self.texts = {}
        self._tabs = {}
        for kind, label in SCAN_RESULT_TABS:
            f = tk.Frame(self.nb, bg=C['bg'])
            self.nb.add(f, text=label)
            self._tabs[kind] = f
            txt = dual_scrollbars(Text95(f, height=18))
            # Colour scheme: re-applied in the new colours on a style switch.
            txt._on_style = (lambda t=txt: scan_result_colorize(t))
            self.texts[kind] = txt
        # Domain ▾ on the tab strip's line, top-right (as the inspector's
        # Options ▾).
        bar = tk.Frame(container, bg=C['bg'])
        bar.place(relx=1.0, rely=0.0, anchor='ne', x=-2, y=0)
        self.host_btn = scroll_menu(bar, 'Domain', self._host_items,
                                    width=SUBDOMAIN_BTN_W)
        self.host_btn.pack(side='left')
        self.select_tab(tab)
        self.refresh()

        self.update_idletasks()
        px = parent.winfo_rootx() + parent.winfo_width() // 2 - 380
        py = parent.winfo_rooty() + parent.winfo_height() // 2 - 280
        self.geometry(f'760x560+{max(px, 0)}+{max(py, 0)}')
        self._tick = self.after(self._REFRESH_MS, self._auto_refresh)

    def _auto_refresh(self):
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        self.refresh()
        self._tick = self.after(self._REFRESH_MS, self._auto_refresh)

    def _host_items(self):
        return mark_rows([(h, h) for h in self.get_hosts()],
                         lambda h: h == self.host, self.select_host,
                         on='●', off='○')

    def select_tab(self, kind):
        if kind in self._tabs:
            self.nb.select(self._tabs[kind])

    def current_tab(self):
        sel = self.nb.select()
        return next((k for k, f in self._tabs.items() if str(f) == sel),
                    'browser')

    def select_host(self, host):
        """Show `host`'s results in every tab."""
        self.host = host
        self.refresh()

    def set_host_label(self, host):
        """The Domain ▾ button shows the chosen host, truncated with an
        ellipsis when wider than the button."""
        disp = host or 'Domain'
        maxlen = SUBDOMAIN_BTN_W - 3            # leave room for the ▾
        if len(disp) > maxlen:
            disp = disp[:maxlen - 2].rstrip() + ' …'
        _menu_btn_settext(self.host_btn, disp)

    def refresh(self):
        """Re-read every tab for the current host (keeping each scroll spot)."""
        hosts = self.get_hosts()
        if hosts and self.host not in hosts:
            self.host = hosts[0]
        self.host_btn.config(state='normal' if hosts else 'disabled')
        self.set_host_label(self.host)
        for kind, txt in self.texts.items():
            text = self.get_text(kind, self.host)
            if txt.get('1.0', 'end-1c') == text:
                continue
            top = txt.yview()[0]
            txt.set_content(text)
            scan_result_colorize(txt, text)
            txt.yview_moveto(top)


# ─────────────────────────────────────────────
# Helper: a request-editor + response pane reused by Repeater & Fuzzer
# ─────────────────────────────────────────────


def _when_shown(widget, place):
    """Return `request(arg)`: run `place(arg)` as soon as `widget` is ON SCREEN
    with a real size — now if it already is, otherwise on its next <Configure> /
    <Map> (a hidden notebook tab, or the main window still hidden behind the
    startup splash). `place` returns True once it placed the sash(es); until then
    the request stays pending. Replaces the old one-shot `after(200, …)`, which
    silently did nothing when the pane wasn't visible yet and left the bars (and
    the grip) wherever Tk's natural sizes put them."""
    st = {'arg': None, 'pending': False, 'busy': False}

    def _try(_e=None):
        if not st['pending'] or st['busy']:
            return
        st['busy'] = True               # update_idletasks can re-fire <Configure>
        try:
            if not widget.winfo_viewable():
                return
            widget.update_idletasks()
            if place(st['arg']):
                st['pending'] = False
        except Exception:
            pass
        finally:
            st['busy'] = False

    widget.bind('<Configure>', _try, add='+')
    widget.bind('<Map>', _try, add='+')
    try:   # a child of a withdrawn/hidden toplevel gets no event of its own
        widget.winfo_toplevel().bind('<Map>', _try, add='+')
    except tk.TclError:
        pass

    def request(arg=None):
        st['arg'], st['pending'] = arg, True
        _try()
    return request


def _paned(parent, orient):
    """A Chicago-95-styled `tk.PanedWindow`. Unlike `ttk.PanedWindow`, the classic
    widget enforces each pane's `minsize` NATIVELY and LIVE during the drag — the
    sash simply stops, it never lets a pane shrink past its minimum. Add panes with
    `add(child, minsize=N, stretch='always')`; place the initial sash with
    `sash_place(0, x, y)` (the free coordinate is ignored)."""
    return tk.PanedWindow(parent, orient=orient, bg=C['bg'], bd=0,
                          sashrelief='raised', sashwidth=6, sashpad=0,
                          opaqueresize=True)


def _build_req_resp_fixed(parent, req_label='Request — line + headers:',
                          resp_label='Response:', body_label='Body:',
                          resp_body_label='Response body:',
                          req_editable=True, resp_editable=False, media=False,
                          resp_corner=None):
    """Request/response editor showing all four boxes at once, joined by a CROSS
    of sashes. The vertical bar is ONE continuous, full-height sash (the outer
    PanedWindow) splitting the Request column from the Response column; inside each
    column a HORIZONTAL sash splits its headers box from its body box, and the two
    columns' horizontal sashes move in lockstep, so they read as one horizontal
    bar. A small square grip where the bars cross drags BOTH at once. The two header
    labels sit in a strip ABOVE the bar, so it never crosses them; the body labels
    sit inside the lower panes, the one spot the bar crosses a label line.
    `resp_editable` makes the response boxes editable too (the proxy edits
    intercepted responses); every box gets syntax colouring; `media` adds the inline
    media viewer over the response body; `resp_corner(label_row)` optionally builds
    a widget pinned to the top-right of the Response-Headers label row (e.g. the
    Repeater's Options ▾). Returns (container, req_text, body_text, resp_text,
    resp_body_text)."""
    _CMIN = 120     # a column never narrower than this before the vertical sash stops
    _RMIN = 70      # a row never shorter than this before the horizontal sash stops
    cont = tk.Frame(parent, bg=C['bg'])

    # The two HEADER labels live in a strip ABOVE the panes, so the one continuous
    # vertical bar below them never crosses them. (The BODY labels sit inside the
    # lower panes; the bar does cross their line — the single spot it is allowed.)
    toplab = tk.Frame(cont, bg=C['bg'])
    toplab.pack(fill='x')
    toplab.columnconfigure(0, weight=0)        # col 0 tracks the left column's width
    toplab.columnconfigure(1, weight=1)
    _qlab = tk.Label(toplab, text=req_label, bg=C['bg'], font=C['font_b'])
    _qlab.grid(row=0, column=0, sticky='w')
    _rlab = tk.Frame(toplab, bg=C['bg'])
    _rlab.grid(row=0, column=1, sticky='ew', padx=(6, 0))
    tk.Label(_rlab, text=resp_label, bg=C['bg'],
             font=C['font_b']).pack(side='left')
    if resp_corner is not None:
        resp_corner(_rlab).pack(side='right')

    # ONE horizontal PanedWindow = the single, full-height VERTICAL bar. Each pane
    # is a column (headers over body) joined by its own horizontal sash.
    vsplit = _paned(cont, 'horizontal')
    vsplit.pack(fill='both', expand=True, pady=(2, 0))
    state = {'hfrac': 0.6,                      # the horizontal sash position, 0..1
             'cmin': _CMIN}                     # current column minimum (see below)

    def _box(pane, editable, height, label=None):
        """A text box filling `pane` (with its scrollbars); `label` adds a caption
        row above it (used for the body boxes)."""
        frame = tk.Frame(pane, bg=C['bg'])
        frame.columnconfigure(0, weight=1)
        row = 0
        if label is not None:
            tk.Label(frame, text=label, bg=C['bg'],
                     font=C['font_b']).grid(row=0, column=0, sticky='w')
            row = 1
        frame.rowconfigure(row, weight=1)
        wrap = tk.Frame(frame, bg=C['bg'])
        wrap.grid(row=row, column=0, sticky='nsew', pady=(2, 0) if label else 0)
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        txt = (EditText95 if editable else Text95)(wrap, height=height, width=10)
        # Both scrollbars: the box wraps='none', so long header lines / body rows
        # scroll horizontally instead of being clipped.
        vsb = tk.Scrollbar(wrap, orient='vertical', command=txt.yview)
        hsb = tk.Scrollbar(wrap, orient='horizontal')
        txt.config(yscrollcommand=vsb.set)
        stable_hscroll(txt, hsb)
        txt.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        return frame, txt

    def _column(editable, body_label):
        """A column: headers box over a (labelled) body box, joined by a horizontal
        sash. Returns (column_paned, headers_txt, body_txt)."""
        col = _paned(vsplit, 'vertical')       # the HORIZONTAL sash (headers/body)
        hf, htxt = _box(col, editable, 10)
        bf, btxt = _box(col, editable, 6, label=body_label)
        col.add(hf, minsize=_RMIN, stretch='always')
        col.add(bf, minsize=_RMIN, stretch='always')
        return col, htxt, btxt

    leftcol, req_txt, body_txt = _column(req_editable, body_label)
    rightcol, resp_txt, resp_body_txt = _column(resp_editable, resp_body_label)
    vsplit.add(leftcol, minsize=_CMIN, stretch='always')
    vsplit.add(rightcol, minsize=_CMIN, stretch='always')

    # The label row shares the bar's position: the Request label sits over the
    # left column, the Response label (+ the optional corner widget, e.g. the
    # Repeater's Options ▾) over the right one. A column narrower than its label
    # row would squash the Options button, so the vertical bar stops where the
    # label "touches" it — and the SAME limit applies on the left, so the bar's
    # travel is symmetric. Recomputed on font/style changes (the strip's natural
    # width changes then).
    def _apply_col_min(_e=None):
        try:
            need = max(_CMIN, _qlab.winfo_reqwidth(), _rlab.winfo_reqwidth())
        except tk.TclError:
            return
        if need != state['cmin']:
            state['cmin'] = need
            try:
                vsplit.paneconfigure(leftcol, minsize=need)
                vsplit.paneconfigure(rightcol, minsize=need)
            except tk.TclError:
                pass

    _apply_col_min()
    toplab.bind('<Configure>', _apply_col_min, add='+')

    attach_syntax(req_txt, 'head')
    attach_syntax(resp_txt, 'head')
    attach_syntax(body_txt, 'body', head=req_txt)
    attach_syntax(resp_body_txt, 'body', head=resp_txt)
    if media:
        attach_media_view(resp_body_txt, resp_txt)

    # ── keep the two columns' horizontal sashes in lockstep, and the header-label
    #    strip as wide as the left column, as the single vertical bar is dragged ──
    def _sync_toplab():
        try:
            x = vsplit.sash_coord(0)[0]
            if x > 0:
                toplab.columnconfigure(0, minsize=x)
        except (tk.TclError, IndexError):
            pass

    def _sync_hsash(src):
        """A drag moved `src`'s horizontal sash; copy it to the other column."""
        try:
            h, y = src.winfo_height(), src.sash_coord(0)[1]
        except (tk.TclError, IndexError):
            return
        if h > 1:
            state['hfrac'] = y / h
        other = rightcol if src is leftcol else leftcol
        try:
            oh = other.winfo_height()
            if oh > 1:
                other.sash_place(0, 1, max(_RMIN, min(oh - _RMIN,
                                                      int(state['hfrac'] * oh))))
        except tk.TclError:
            pass
        _place_grip()

    for col in (leftcol, rightcol):
        col.bind('<B1-Motion>', lambda e: _sync_hsash(e.widget), add='+')
        col.bind('<ButtonRelease-1>', lambda e: _sync_hsash(e.widget), add='+')
        col.bind('<Configure>', lambda _e: _resync_later(), add='+')
    for seq in ('<B1-Motion>', '<ButtonRelease-1>'):
        vsplit.bind(seq, lambda _e: (_sync_toplab(), _place_grip()), add='+')
    # On a resize, the sash moves only when the PanedWindow re-lays out — AFTER
    # its <Configure> — so reading sash_coord there gets the OLD position (the
    # Response label strip and the grip were left behind). Sync once idle.
    _resync = {'job': None}

    def _resync_later():
        if _resync['job'] is not None:
            return

        def run():
            _resync['job'] = None
            _sync_toplab()
            _place_grip()
        try:
            _resync['job'] = vsplit.after_idle(run)
        except tk.TclError:
            pass
    vsplit.bind('<Configure>', lambda _e: _resync_later(), add='+')

    # ── centre grip: a small square on the single vertical bar, where it meets the
    #    (lockstep) horizontal sash; dragging it moves BOTH sashes at once. ──
    _SASH, _GRIP = 6, 12
    grip = tk.Frame(cont, bg=C['btn'], bd=1, relief='raised', cursor='fleur',
                    width=_GRIP, height=_GRIP)

    def _place_grip():
        try:
            if not (leftcol.winfo_ismapped() and vsplit.winfo_ismapped()):
                return
            cx = vsplit.winfo_rootx() + vsplit.sash_coord(0)[0] + _SASH // 2 \
                - cont.winfo_rootx()
            cy = leftcol.winfo_rooty() + leftcol.sash_coord(0)[1] + _SASH // 2 \
                - cont.winfo_rooty()
            grip.place(x=cx - _GRIP // 2, y=cy - _GRIP // 2)
            grip.lift()
        except (tk.TclError, IndexError):
            pass

    def _grip_drag(ev):
        try:
            w = vsplit.winfo_width()
            if w > 1:
                cmin = state['cmin']
                x = max(cmin, min(w - cmin - _SASH,
                                  ev.x_root - vsplit.winfo_rootx()))
                vsplit.sash_place(0, x, 1)
            for col in (leftcol, rightcol):
                h = col.winfo_height()
                if h <= 1:
                    continue
                y = max(_RMIN, min(h - _RMIN, ev.y_root - col.winfo_rooty()))
                col.sash_place(0, 1, y)
                state['hfrac'] = y / h
            _sync_toplab()
            _place_grip()
        except tk.TclError:
            pass

    grip.bind('<B1-Motion>', _grip_drag)

    def _centre(hfrac):
        """Put the vertical bar at the middle of the width and both horizontal
        sashes at `hfrac` of their column height. True once placed (every pane
        has a real size)."""
        _apply_col_min()
        w = vsplit.winfo_width()
        hs = [col.winfo_height() for col in (leftcol, rightcol)]
        if w <= 2 * _CMIN or min(hs) <= 2 * _RMIN:
            return False
        vsplit.sash_place(0, (w - _SASH) // 2, 1)
        for col, h in zip((leftcol, rightcol), hs):
            col.sash_place(0, 1, int((h - _SASH) * hfrac))
        state['hfrac'] = hfrac
        vsplit.update_idletasks()
        _sync_toplab()
        _place_grip()
        return True

    _centre_req = _when_shown(vsplit, _centre)
    # No saved positions: every first render AND Options ▾ ▸ Reset view put both
    # bars (and the grip where they cross) exactly in the middle.
    cont._reset_view = lambda: _centre_req(0.5)
    _centre_req(0.5)
    reset_view_on_resize(cont)    # a window resize re-centres bars + grip
    return cont, req_txt, body_txt, resp_txt, resp_body_txt


def _build_hdr_body_split(parent, header_label='Headers', body_label='Body',
                          editable=False, orient='horizontal', labels_above=False,
                          media=False):
    """A HEADERS box + a BODY box joined by one draggable sash. orient='horizontal'
    → side by side (a vertical sash); 'vertical' → header over body (a horizontal
    sash). `labels_above` puts the two labels in a row ABOVE the panes so the sash
    spans only the textboxes' height (else each label sits inside its own pane).
    `editable` uses EditText95 (else read-only Text95). Both boxes get syntax
    colouring; `media` adds the inline media viewer over the body. Returns
    (container, header_txt, body_txt)."""
    cont = tk.Frame(parent, bg=C['bg'])
    lab = None
    if labels_above:
        # The labels live in a row ABOVE the panes (so the sash never crosses the
        # label zone). Column 0's minsize tracks the left pane's width, so the two
        # labels stay above their textboxes as the sash is dragged.
        lab = tk.Frame(cont, bg=C['bg'])
        lab.pack(fill='x')
        lab.columnconfigure(0, weight=0)
        lab.columnconfigure(1, weight=1)
        tk.Label(lab, text=header_label, bg=C['bg'],
                 font=C['font_b']).grid(row=0, column=0, sticky='w')
        tk.Label(lab, text=body_label, bg=C['bg'],
                 font=C['font_b']).grid(row=0, column=1, sticky='w', padx=(4, 0))
    split = _paned(cont, orient)
    split.pack(fill='both', expand=True, pady=((2, 0) if labels_above else 0))

    def cell(label, height):
        f = tk.Frame(split, bg=C['bg'])
        f.rowconfigure(1, weight=1)
        f.columnconfigure(0, weight=1)
        if not labels_above:
            tk.Label(f, text=label, bg=C['bg'],
                     font=C['font_b']).grid(row=0, column=0, sticky='w')
        w = tk.Frame(f, bg=C['bg'])
        w.grid(row=1, column=0, sticky='nsew', pady=(0 if labels_above else 2, 0))
        w.rowconfigure(0, weight=1)
        w.columnconfigure(0, weight=1)
        txt = (EditText95 if editable else Text95)(w, height=height, width=10)
        # Both scrollbars: the box wraps='none', so long header lines / body rows
        # scroll horizontally instead of being clipped.
        vsb = tk.Scrollbar(w, orient='vertical', command=txt.yview)
        hsb = tk.Scrollbar(w, orient='horizontal')
        txt.config(yscrollcommand=vsb.set)
        stable_hscroll(txt, hsb)
        txt.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        return f, txt

    hf, header_txt = cell(header_label, 8)
    bf, body_txt = cell(body_label, 8)
    attach_syntax(header_txt, 'head')
    attach_syntax(body_txt, 'body', head=header_txt)
    if media:
        attach_media_view(body_txt, header_txt)
    # Min size per pane (native, live-enforced): wider for a side-by-side
    # Headers|Body split, shorter for a header-over-body one.
    _min = 120 if orient == 'horizontal' else 70
    split.add(hf, minsize=_min, stretch='always')
    split.add(bf, minsize=_min, stretch='always')

    if labels_above and orient == 'horizontal':
        def _sync_labels(_e=None):
            """Keep the header label as wide as the left pane so both labels stay
            above their textboxes while the sash is dragged."""
            try:
                w = hf.winfo_width()
            except Exception:
                return
            if w > 1:
                lab.columnconfigure(0, minsize=w)
        hf.bind('<Configure>', _sync_labels, add='+')

    def _place_sash(frac):
        """Sash at `frac` of the split; True once placed (the split has a size)."""
        size = (split.winfo_width() if orient == 'horizontal'
                else split.winfo_height())
        if size <= 2 * _min:
            return False
        pos = int((size - 6) * frac)            # 6 = the sash width (_paned)
        if orient == 'horizontal':
            split.sash_place(0, pos, 1)
        else:
            split.sash_place(0, 1, pos)
        return True

    _place_req = _when_shown(split, _place_sash)
    # No saved positions: the first render and Options ▾ ▸ Reset view both centre.
    cont._reset_view = lambda: _place_req(0.5)
    _place_req(0.5)
    reset_view_on_resize(cont)    # a window resize re-centres the bar
    return cont, header_txt, body_txt


def _reset_view_conts(conts):
    """Re-centre every sash builder container's bars (the `_reset_view` the
    `_build_*` helpers attach). Shared by the Repeater / Fuzzer / Proxy / History
    'Reset view' Options ▾ rows."""
    for c in conts or ():
        fn = getattr(c, '_reset_view', None)
        if fn is not None:
            fn()


def _set_split(head_widget, body_widget, raw):
    """Show a raw HTTP message split across a status/headers widget and a body
    widget (used for both the request and the response panes)."""
    head, body = split_req_body(raw)
    head_widget.set_content(head)
    body_widget.set_content(body)


def _get_combined(head_widget, body_widget):
    """Recombine a status/headers widget + body widget into one raw HTTP
    message (inverse of _set_split)."""
    return combine_req_body(head_widget.get('1.0', 'end'),
                            body_widget.get('1.0', 'end'))


# ─────────────────────────────────────────────
# Repeater — edit the captured request and re-send it.
# ─────────────────────────────────────────────
class RepeaterDialog(ModalToplevel):
    """The Repeater — ONE reused window that handles both HTTP and WebSocket.

    In HTTP mode it edits a node's captured request, re-sends it, and optionally
    saves the result as a new node via `on_save`. In WS mode it edits the
    WebSocket upgrade (handshake) request headers, (re)connects through backend's
    ``WSRepeaterSession`` engine, and composes/resends text/binary frames while a
    reader thread logs every frame in a transcript. Sending a WebSocket frame to
    the Repeater switches the SAME window into WS mode (the owner's "only one
    repeater"): the single-instance opener (`open_repeater` / `open_ws_repeater`)
    reuses this window and calls `load_http` / `load_ws`, which swap the body in
    place (confirming first when the current contents are unsaved).

    WS threading: ``connect()`` runs on a worker thread; a reader thread pumps
    ``session.recv()`` and marshals each frame onto the Tk thread through a queue
    drained by a periodic after() scheduled on the main thread (never
    widget.after() from the worker). A generation counter drops frames/results
    from a superseded session; leaving WS mode tears the session + drain down."""

    _OPCODE_NAME = {0x1: 'text', 0x2: 'binary', 0x8: 'close',
                    0x9: 'ping', 0xA: 'pong', 0x0: 'continuation'}

    def __init__(self, parent, node: 'SiteNode' = None, on_save=None, *, ws=None):
        """Build the Repeater shell and load an initial mode: HTTP for `node`
        (with `on_save`), or WS when `ws` is a dict of load_ws kwargs. Non-blocking
        (``modal=False``) so other windows stay usable; resizable, geometry
        remembered."""
        super().__init__(parent, modal=False)
        self.configure(bg=C['bg'])
        self._mode = None
        self._content = None
        self.on_save = on_save
        self.node = None
        # App hooks for the WS-mode Options menu (set by the single-instance
        # opener from the live app): launch the proxied browser at a url, and add
        # a node to the graph. None when unavailable (headless/tests).
        self.on_open_browser = None
        self.on_graph_add = None
        # HTTP-mode state.
        self.follow_redirects_var = tk.BooleanVar(value=False)
        # When on, Send renders the request in a headless browser (running its
        # JavaScript) instead of a raw HTTP send — see _send_http_jsrender.
        self.js_render_var = tk.BooleanVar(value=False)
        self._has_response = False
        # WS-mode state (inert until WS mode is entered).
        self._ui_q = queue.Queue()
        self._drain_id = None
        self._ws_active = False
        self._closing = False
        self._session = None
        self._reader = None
        self._gen = 0
        self._connecting = False
        self._timeout = 15.0
        self._ws_msg_baseline = ''     # message/handshake as loaded (dirty baseline)
        self._ws_hs_baseline = ''
        self.title('Repeater')
        self.update_idletasks()
        try:
            px = parent.winfo_rootx() + parent.winfo_width() // 2 - 480
            py = parent.winfo_rooty() + parent.winfo_height() // 2 - 360
            self.geometry(f'960x720+{max(px, 0)}+{max(py, 0)}')
        except tk.TclError:
            self.geometry('960x720')
        # Floor that fits both bodies (WS is the smaller of the two).
        self.minsize(560, 440)
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        if ws is not None:
            self.load_ws(**ws)
        elif node is not None:
            self.load_http(node, on_save=on_save)

    # ── mode switching ────────────────────────────────────────────────
    def load_http(self, node, on_save=None):
        """(Re)load the window in HTTP mode for `node`. Confirms first if the
        current contents are unsaved. Returns self."""
        if not self._confirm_switch():
            self._lift()
            return self
        self._enter_mode('http')
        self.node = node
        if on_save is not None:
            self.on_save = on_save
        self._build_http_body(self._content)
        self.title(f'Repeater — {(node.req_url or node.url)[:80]}')
        self._reset()
        for box in (self.req_txt, self.body_txt):
            try:
                box.edit_modified(False)       # populated → not "dirty" yet
            except tk.TclError:
                pass
        self._lift()
        return self

    def load_ws(self, url='', headers=None, message='', timeout=15.0):
        """(Re)load the window in WebSocket mode for `url` + handshake `headers`,
        optionally pre-loading `message` into the composer. Confirms first if the
        current contents are unsaved. Returns self."""
        if not self._confirm_switch():
            self._lift()
            return self
        self._enter_mode('ws')
        self._timeout = float(timeout)
        self._session = None
        self._reader = None
        self._gen = 0
        self._connecting = False
        self._build_ws_body(self._content, url, headers or {})
        if message:
            self.msg_txt.insert('1.0', message)
        try:
            self.hs_txt.edit_modified(False)
        except tk.TclError:
            pass
        self.title('Repeater — WS' + (f' — {url[:70]}' if url else ''))
        # Stash exactly what was loaded, so a prefilled-but-unedited message /
        # handshake doesn't count as dirty (only genuine user edits do).
        self._ws_msg_baseline = self.msg_txt.get('1.0', 'end-1c')
        self._ws_hs_baseline = self.hs_txt.get('1.0', 'end-1c')
        self._ws_active = True
        self._drain_id = self.after(50, self._drain_ui)
        self._lift()
        return self

    def _enter_mode(self, mode):
        """Tear down the previous mode and install a fresh content frame."""
        hub = getattr(self, 'search_bar', None)
        if hub is not None:                   # its boxes go with the old mode
            hub.close()
            self.search_bar = None
        if self._mode == 'ws':
            self._teardown_ws_mode()
        if self._content is not None:
            try:
                self._content.destroy()
            except tk.TclError:
                pass
        self._content = tk.Frame(self, bg=C['bg'])
        self._content.pack(fill='both', expand=True)
        self._mode = mode

    def _confirm_switch(self):
        """Allow a content switch — silently when the current body is clean / the
        window is empty, or after a confirm when it has unsaved edits (so a
        mid-compose payload or a live WS session isn't dropped unasked)."""
        if self._mode is None or not self._is_dirty():
            return True
        return messagebox.askyesno(
            'Replace Repeater contents',
            'The Repeater has unsaved changes. Replace its contents?',
            parent=self)

    def _is_dirty(self):
        """Whether the current mode has unsaved work worth confirming before a
        switch: genuinely edited HTTP request boxes, or a WS session that's
        open/connecting or whose message/handshake was edited away from what was
        loaded. A prefilled-but-unedited message/handshake is NOT dirty — it's
        compared against the baseline captured at load time."""
        try:
            if self._mode == 'http':
                return bool(self.req_txt.edit_modified()
                            or self.body_txt.edit_modified())
            if self._mode == 'ws':
                if self._session is not None or self._connecting:
                    return True      # a live/connecting session always counts
                if (self.msg_txt.get('1.0', 'end-1c')
                        != getattr(self, '_ws_msg_baseline', '')):
                    return True
                return (self.hs_txt.get('1.0', 'end-1c')
                        != getattr(self, '_ws_hs_baseline', ''))
        except tk.TclError:
            return False
        return False

    def _lift(self):
        """Bring the (reused) window to the front and give it keyboard focus.

        Uses focus_set(), NOT focus_force(): focus_force() on a not-yet-viewable
        window (this runs on construction and on every reuse) can hard-crash the
        interpreter (a Tk/Tcl segfault), and lift() + focus_set() is enough to
        surface and focus a reused window."""
        try:
            self.deiconify()
            self.lift()
            self.focus_set()
        except tk.TclError:
            pass

    # ══ HTTP mode ═════════════════════════════════════════════════════
    def _build_http_body(self, parent):
        """Build the HTTP request/response editor into `parent`."""
        wrap = tk.Frame(parent, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=8)

        # Bottom action bar is packed BEFORE the boxes (side='bottom') so it
        # reserves its height first: a vertical resize is absorbed by the boxes +
        # their sash, never by the fixed-size buttons (which would otherwise clip).
        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(side='bottom', fill='x', pady=(6, 0))
        self.send_btn = Btn(bar, text='  Send  ', command=self._send_http,
                            bg=C['go_bg'], fg=C['action_fg'])
        self.send_btn.pack(side='left')
        Btn(bar, text='Reset to original',
            command=self._reset).pack(side='left', padx=(6, 0))
        self.save_btn = Btn(bar, text='Save in Site Structure',
                            command=self._save_as_node, state='disabled')
        self.save_btn.pack(side='left', padx=(6, 0))
        # Bottom-right: how long the last response took (blank until a send).
        self.time_lbl = tk.Label(bar, text='', bg=C['bg'], fg=C['black'],
                                 font=C['font'], anchor='e')
        self.time_lbl.pack(side='right')
        attach_tooltip(self.time_lbl, 'How long the last response took, from '
                                      'sending the request to receiving the whole '
                                      'body. Useful for time-based blind injection.')
        # Just left of Time: the last response body's length (blank until a send).
        self.len_lbl = tk.Label(bar, text='', bg=C['bg'], fg=C['black'],
                                font=C['font'], anchor='e')
        self.len_lbl.pack(side='right', padx=(0, 12))
        attach_tooltip(self.len_lbl, 'Length of the last response body, in bytes '
                                     '(after any Content-Encoding is decoded). '
                                     'Useful to spot responses that differ.')

        # Same layout as the Proxy: Request/Response Headers on top, Request/
        # Response Bodies below, joined by one horizontal sash. Fills the middle,
        # so only the boxes + sash change size on resize. The Options ▾ (Encode/
        # Decode · Sign · Crack + View toggles) sits at the top-right of the
        # Response-Headers label row, so its gap to the box matches the label's.
        def _opts_corner(label_row):
            # body_sides=() drops the 'Save request body' row; Reset to original
            # (Manage) and Save in Site Structure (Save) are added via extra_items.
            self._codec_btn = build_codec_menus(
                label_row, lambda: [self.req_txt, self.body_txt,
                                    self.resp_txt, self.resp_body_txt],
                show_media=True, do_pack=False, body_sides=(),
                reset_view=self._reset_view, extra_items=self._opts_extra)
            return self._codec_btn
        (edc, self.req_txt, self.body_txt,
         self.resp_txt, self.resp_body_txt) = _build_req_resp_fixed(
            wrap, req_label='Request Headers', resp_label='Response Headers',
            body_label='Request Body', resp_body_label='Response Body',
            req_editable=True, resp_editable=False, media=True,
            resp_corner=_opts_corner)
        edc.pack(fill='both', expand=True)
        self._view_conts = [edc]      # Options ▾ ▸ Reset view re-centres these
        attach_tooltip(self.req_txt, 'The request line and headers sent when you '
                                     'press Send; edit them before sending.')
        attach_tooltip(self.body_txt, 'The request body sent on Send; left '
                                      'unedited, the original bytes go out '
                                      'unchanged.')

        # Options ▾ ▸ Search — this Repeater's own request and response boxes.
        old_hub = getattr(self, 'search_bar', None)
        if old_hub is not None:
            old_hub.close()
        # Search: the clicked box; Search all: all four.
        self.search_bar = SearchHub(self, groups=[
            lambda: [self.req_txt, self.body_txt,
                     self.resp_txt, self.resp_body_txt]])
        # Right-click within the body opens the Options menu (bound on the content
        # frame so it dies with this mode's body on a switch).
        bind_rightclick_menu(parent, self._codec_btn.open_menu)

    # ── node builder for "Save as New Node" ──
    def _build_saved_node(self, raw_req, raw_resp, base_url):
        """Parse a raw request/response pair into a new edited SiteNode.
        Returns None on parse failure."""
        parsed_req = parse_raw_request(raw_req, base_url)
        if not parsed_req:
            messagebox.showerror('Save error', 'Could not parse request line.')
            return None
        method, url, req_headers, req_body = parsed_req
        parsed_resp = parse_raw_response(raw_resp)
        if parsed_resp:
            status, reason, resp_headers, resp_body = parsed_resp
        else:
            status, reason, resp_headers, resp_body = None, '', {}, raw_resp
        new = SiteNode(url=url, node_type=self.node.node_type,
                       parent_url=self.node.url)
        new.req_method   = method
        new.req_url      = url
        new.req_headers  = dict(req_headers)
        new.req_body     = req_body or ''
        new.headers      = dict(req_headers)
        new.title        = (self.node.title or '') + ' (edited)'
        new.status_code  = status
        new.content_type = (resp_headers.get('Content-Type', '')
                            if resp_headers else '') or self.node.content_type
        new.resp_status  = status
        new.resp_reason  = reason
        new.resp_headers = dict(resp_headers) if resp_headers else {}
        new.resp_body    = resp_body
        new.raw_html     = resp_body
        new.text_content = resp_body
        new.scanned      = True
        new.edited       = True
        new.time_ms      = getattr(self, '_last_time_ms', None)
        return new

    # ── actions ──
    def _reset(self):
        """Restore the editor to the node's original request, splitting the
        captured request into the headers editor and the Body box."""
        head, body = split_req_body(InfoPanel._fmt_request(self.node))
        self.req_txt.set_content(head)
        # The body box holds the node's exact bytes (shown decoded / pretty);
        # an unedited Send puts those bytes on the wire unchanged.
        raw, hdrs, _text = node_body(self.node, 'req')
        fill_body(self.body_txt, raw, hdrs, text=body)
        set_media_bytes(self.resp_body_txt, None)
        _set_split(self.resp_txt, self.resp_body_txt, '')
        self._has_response = False
        self.save_btn.config(state='disabled')
        sb = getattr(self, 'search_bar', None)
        if sb is not None:
            sb.refresh()

    def _send_http(self):
        """Send the edited request on a background thread and show the response.
        With the JS-render toggle on, render it in a headless browser instead."""
        if self.js_render_var.get():
            return self._send_http_jsrender()
        # Head from the editor; the body goes out as exact bytes (wire_body:
        # unedited → the original bytes, never the pretty / decoded display).
        # Read the boxes here (UI thread); mapping an edited pretty body back to
        # its bytes can take ~1 s on a big body, so it runs in the worker.
        head_text = self.req_txt.get('1.0', 'end')
        snap = body_snapshot(self.body_txt)
        wizard_react('magic')          # Repeater send → Wizard casts
        set_media_bytes(self.resp_body_txt, None)
        _set_split(self.resp_txt, self.resp_body_txt, '')
        self.send_btn.config(state='disabled')
        self.save_btn.config(state='disabled')
        self.time_lbl.config(text='')
        self.len_lbl.config(text='')

        base = self.node.req_url or self.node.url
        csrf = None     # Repeater sends the request exactly as composed.
        follow = bool(self.follow_redirects_var.get())   # read on the UI thread

        inbox = UiInbox.of(self)    # results go back to the UI thread through it

        def run():
            """Worker: send the raw request; the pane update runs on the UI
            thread via the inbox (no Tk call here — the dialog may be gone)."""
            raw = combine_req_body(head_text, source_from_snapshot(snap))
            parsed = parse_raw_request(raw, base)
            wire = wire_from_snapshot(snap, parsed[2] if parsed else {})
            # snap[0] is the body box's fill state; its 'binary' flag guards the
            # CRLF fix-up so a byte-faithful body is never line-ending-mangled.
            body_binary = bool(snap[0] and snap[0].get('binary'))
            r, text = send_raw_request(raw, base, csrf=csrf, body=wire,
                                       body_binary=body_binary,
                                       follow_redirects=follow)
            got = r is not None
            def update():
                """Apply the response to the UI on the main thread."""
                set_media_bytes(self.resp_body_txt,
                                r.content if r is not None else None)
                _set_split(self.resp_txt, self.resp_body_txt, text)
                self.send_btn.config(state='normal')
                ms = fmt_ms(response_time_ms(r))
                self.time_lbl.config(text=f'Time: {ms} ms' if ms else '')
                self.len_lbl.config(
                    text=f'Length: {len(r.content or b"")}' if got else '')
                self._has_response = got
                # Keep the measured latency so a Send-to-Graph node carries it
                # into the Node Inspector's Time field.
                self._last_time_ms = response_time_ms(r) if got else None
                self.save_btn.config(
                    state=('normal' if got and self.on_save else 'disabled'))
                if got:                     # log the send into the proxy history
                    record_history(raw, base, r, text, 'repeater')
                sb = getattr(self, 'search_bar', None)
                if sb is not None:
                    sb.refresh()
            inbox.post(update)

        threading.Thread(target=run, daemon=True).start()

    def _send_http_jsrender(self):
        """JS-render Send: drive a headless browser to the request's URL (running
        the page's JavaScript) and show the result — the final serialized DOM in
        the Response Body pane, and a summary of the JS events (alerts, console
        output, page errors, the final URL) in the Response Headers pane. This is
        a GET navigation: the browser fetches the URL, so a non-GET method / the
        request body are not replayed (a note says so). Client-side effects a raw
        send can't show — DOM XSS, prototype-pollution gadgets firing, redirects
        written by script — appear here. Runs on a worker thread."""
        head_text = self.req_txt.get('1.0', 'end')
        base = self.node.req_url or self.node.url
        parsed = parse_raw_request(combine_req_body(head_text, ''), base)
        if not parsed:
            messagebox.showinfo('JS render',
                                'Could not parse the request line to get a URL.')
            return
        method, url, _hdrs, _body = parsed
        note = '' if method == 'GET' else (
            '(JS render performs a GET navigation; the %s method and request '
            'body are not replayed.)\n' % method)
        wizard_react('magic')
        set_media_bytes(self.resp_body_txt, None)
        _set_split(self.resp_txt, self.resp_body_txt, '')
        self.send_btn.config(state='disabled')
        self.save_btn.config(state='disabled')
        self.time_lbl.config(text='')
        self.len_lbl.config(text='')
        inbox = UiInbox.of(self)

        def run():
            t0 = time.time()
            try:
                res = dom_capture(url, settle_ms=800)
                err = None
            except Exception as e:
                res, err = None, e
            elapsed = int((time.time() - t0) * 1000)

            def update():
                self.send_btn.config(state='normal')
                if err is not None:
                    _set_split(self.resp_txt, self.resp_body_txt,
                               'JS RENDER FAILED\n%s\n\n%s' % (note, err))
                    self._has_response = False
                    return
                lines = ['JS RENDER (headless browser)']
                if note:
                    lines.append(note.rstrip())
                lines.append('Final URL: %s' % res.get('final_url') or url)
                if res.get('title'):
                    lines.append('Title: %s' % res['title'])
                alerts = res.get('alerts') or []
                lines.append('Alerts: %d' % len(alerts))
                for a in alerts:
                    lines.append('  → %s' % a)
                errs = res.get('errors') or []
                if errs:
                    lines.append('Errors: %d' % len(errs))
                    for e in errs[:20]:
                        lines.append('  ! %s' % e)
                con = res.get('console') or []
                if con:
                    lines.append('Console: %d' % len(con))
                    for c in con[:20]:
                        lines.append('  %s' % c)
                dom = res.get('dom') or ''
                raw = '\n'.join(lines) + '\n\n' + dom
                _set_split(self.resp_txt, self.resp_body_txt, raw)
                self.time_lbl.config(text='Time: %d ms' % elapsed)
                self.len_lbl.config(text='Length: %d' % len(dom.encode(
                    'utf-8', 'replace')))
                self._has_response = True
                self._last_time_ms = elapsed
                self.save_btn.config(
                    state=('normal' if self.on_save else 'disabled'))
                sb = getattr(self, 'search_bar', None)
                if sb is not None:
                    sb.refresh()
            inbox.post(update)

        threading.Thread(target=run, daemon=True).start()

    def _reset_view(self):
        """Options ▾ ▸ Reset view — re-centre the request/response resize bars."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    def _opts_extra(self):
        """Repeater-specific Options ▾ rows appended to the toolkit: a Manage
        section (Follow redirects + Reset to original) and Save in Site Structure,
        sharing the Save section with the response-body save row (when captured)."""
        rows = [(divider('Manage'), None)]
        rows += mark_rows([('follow', 'Follow redirects')],
                          lambda _k: self.follow_redirects_var.get(),
                          lambda _k: self._toggle_follow())
        rows += mark_rows([('jsrender', 'JS render (headless browser)')],
                          lambda _k: self.js_render_var.get(),
                          lambda _k: self._toggle_js_render())
        rows += [('Reset to original', self._reset),
                 (divider('Save'), None),
                 ('Save in Site Structure', self._save_as_node)]
        body = body_save_rows([self.resp_body_txt], sides=('response',))
        if body:
            rows += body[1:]      # drop its own 'Save' divider — share this one
        return rows + self.search_bar.rows()

    def _toggle_follow(self):
        """Flip the Follow-redirects toggle and reopen the menu (mark refreshes)."""
        self.follow_redirects_var.set(not self.follow_redirects_var.get())
        self._codec_btn.open_menu()

    def _toggle_js_render(self):
        """Flip the JS-render toggle and reopen the menu (mark refreshes). When
        on, Send drives a headless browser (running the page's JavaScript) rather
        than a raw HTTP send — so client-side effects (DOM XSS, prototype
        pollution, script-written redirects) show up. Falls back to plain HTTP
        when the toggle is off, exactly as before."""
        self.js_render_var.set(not self.js_render_var.get())
        self._codec_btn.open_menu()

    def _save_as_node(self):
        """Save the current request/response as a new edited node."""
        if not self.on_save:
            return
        if not self._has_response:
            messagebox.showinfo('No response',
                                'Send the request first to capture a response.')
            return
        # Unformatted text (body_source_text), never the pretty display.
        new = self._build_saved_node(
            combine_req_body(self.req_txt.get('1.0', 'end'),
                             body_source_text(self.body_txt)).rstrip(),
            combine_req_body(self.resp_txt.get('1.0', 'end'),
                             body_source_text(self.resp_body_txt)).rstrip(),
            self.node.req_url or self.node.url)
        if new is not None:
            self.on_save(new)
            self.save_btn.config(state='disabled')

    # ══ WebSocket mode ════════════════════════════════════════════════
    def _build_ws_body(self, parent, url, headers):
        """Build the WebSocket handshake/compose/transcript UI into `parent`."""
        wrap = tk.Frame(parent, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=8)

        # Target URL + Connect/Reconnect, with a status line beneath.
        top = tk.Frame(wrap, bg=C['bg'])
        top.pack(fill='x')
        tk.Label(top, text='Target:', bg=C['bg'], fg=C['black'],
                 font=C['font_b']).pack(side='left')
        self.url_var = tk.StringVar(value=url)
        self.url_ent = Entry95(top, textvariable=self.url_var)
        self.url_ent.pack(side='left', fill='x', expand=True, padx=(6, 6))
        attach_tooltip(self.url_ent,
                       'WebSocket endpoint to open, e.g. ws://host/chat or '
                       'wss://host/chat.')
        self.connect_btn = Btn(top, text='Connect', command=self._connect,
                               bg=C['go_bg'], fg=C['action_fg'])
        self.connect_btn.pack(side='left')
        attach_tooltip(self.connect_btn,
                       'Open the WebSocket using the handshake headers below. '
                       'Reconnects with the current edits when already open.')
        # Options ▾ to the RIGHT of Connect — the standard Repeater toolkit
        # (Encode/Decode · Sign · Crack) over the composer + handshake, plus WS
        # actions (Open in browser / Save in Site Structure / Binary toggle / Send).
        self._ws_codec_btn = build_codec_menus(
            top, lambda: [self.msg_txt, self.hs_txt],
            show_media=False, crlf=False, body_sides=(), do_pack=False,
            reset_view=None, extra_items=self._ws_opts_extra)
        self._ws_codec_btn.pack(side='left', padx=(6, 0))

        self.status_lbl = tk.Label(wrap, text='Not connected.', bg=C['bg'],
                                   fg=C['black'], font=C['font'], anchor='w')
        self.status_lbl.pack(fill='x', pady=(4, 6))

        # Handshake request headers (editable) — add/change headers like
        # X-Forwarded-For before connecting. Syntax-coloured as an HTTP request
        # header block (same ZAP-style look as the HTTP Repeater's request box).
        tk.Label(wrap, text='Handshake request headers:', bg=C['bg'],
                 fg=C['black'], font=C['font_b'], anchor='w').pack(fill='x')
        hf = tk.Frame(wrap, bg=C['bg'])
        hf.pack(fill='x', pady=(2, 6))
        self.hs_txt = dual_scrollbars(
            EditText95(hf, width=20, height=6, wrap='none'))
        attach_syntax(self.hs_txt, role='head')      # paints on set_content below
        self.hs_txt.set_content(self._headers_to_text(headers))
        attach_tooltip(self.hs_txt,
                       'One "Name: value" per line. These are sent as the WebSocket '
                       'upgrade request headers; edit them (e.g. add '
                       'X-Forwarded-For: 1.1.1.1), then Connect / Reconnect.')

        # Compose row + message editor packed to the bottom; the transcript fills
        # the remaining middle so a resize grows the log, not the fixed editors.
        # The Binary (hex) toggle now lives in the Options ▾ menu; the inline Send
        # button stays (redundant with the menu's Send, as the owner asked).
        self._binary_var = tk.BooleanVar(value=False)
        tbar = tk.Frame(wrap, bg=C['bg'])
        tbar.pack(side='bottom', fill='x', pady=(6, 0))
        tk.Label(tbar, text='Message:', bg=C['bg'], fg=C['black'],
                 font=C['font_b']).pack(side='left')
        self.send_btn = Btn(tbar, text='  Send  ', command=self._send_ws,
                            bg=C['go_bg'], fg=C['action_fg'], state='disabled')
        self.send_btn.pack(side='right')
        attach_tooltip(self.send_btn,
                       'Send the composed frame over the open connection. '
                       'Toggle Binary (hex) in the Options ▾ menu for a binary frame.')

        mf = tk.Frame(wrap, bg=C['bg'])
        mf.pack(side='bottom', fill='x', pady=(2, 0))
        self.msg_txt = dual_scrollbars(
            EditText95(mf, width=20, height=4, wrap='none'))
        attach_tooltip(self.msg_txt,
                       'Frame payload to send. Text frame: typed as-is. Binary '
                       'frame (Options ▾ ▸ Binary (hex)): whitespace-separated hex '
                       'bytes, e.g. "48 65 6c 6c 6f".')

        tk.Label(wrap, text='Transcript:', bg=C['bg'], fg=C['black'],
                 font=C['font_b'], anchor='w').pack(side='bottom', fill='x',
                                                    pady=(6, 0))
        lf = tk.Frame(wrap, bg=C['bg'])
        lf.pack(fill='both', expand=True)
        self.transcript = dual_scrollbars(
            Text95(lf, height=8, wrap='none'))
        # Transcript colour-coding, from the app's style palette (no new colours):
        # → sent (green), ← received (link/accent), system (muted), error (red).
        self.transcript.tag_configure('sent', foreground=C['go_bg'])
        self.transcript.tag_configure('recv', foreground=C.get('link', C['title_bg']))
        self.transcript.tag_configure('sys', foreground=C['bg_dark'])
        self.transcript.tag_configure('err', foreground=C['err'])
        # Right-click anywhere in WS mode opens the same Options ▾ menu.
        bind_rightclick_menu(parent, self._ws_codec_btn.open_menu)

    # ── WS Options ▾ extras ──
    def _ws_opts_extra(self):
        """WS-specific Options rows appended after the shared toolkit (Encode/
        Decode · Sign · Crack): the Connection action (Open in browser), a Save
        section (Save in Site Structure), the Binary (hex) frame toggle (moved here
        from the inline bar), and a Send row mirroring the inline Send button."""
        rows = [(divider('Connection'), None),
                ('Open in browser', self._ws_open_browser),
                (divider('Save'), None),
                ('Save in Site Structure', self._ws_send_to_graph),
                (divider('Frame'), None)]
        rows += mark_rows([('bin', 'Binary (hex)')],
                          lambda _k: bool(self._binary_var.get()),
                          lambda _k: self._toggle_ws_binary())
        rows += [('Send', self._send_ws)]
        return rows

    def _toggle_ws_binary(self):
        """Flip the Binary (hex) frame toggle and reopen the menu so the mark
        refreshes (mirrors the HTTP Repeater's Follow-redirects toggle)."""
        self._binary_var.set(not self._binary_var.get())
        self._ws_codec_btn.open_menu()

    def _ws_open_browser(self):
        """Open this WebSocket's ORIGIN HTML page in the proxied browser (not the
        wss endpoint) — derived from the handshake via `ws_origin_page`."""
        hook = getattr(self, 'on_open_browser', None)
        if not callable(hook):
            messagebox.showinfo('Open in browser',
                                'Browser launch is not available here.', parent=self)
            return
        url = self.url_var.get().strip()
        headers = self._parse_headers(self.hs_txt.get('1.0', 'end-1c'))
        page = ws_origin_page(url, headers)
        if not page:
            messagebox.showinfo('Open in browser',
                                'Enter a ws:// or wss:// target first.', parent=self)
            return
        hook(page)

    def _ws_send_to_graph(self):
        """Save this WebSocket CONNECTION as a graph node (url wss://host/path +
        the handshake) via the app's graph-add — the same capability the HTTP
        Repeater's Save in Site Structure uses. Useful for a connection crafted/
        reconnected here (e.g. with X-Forwarded-For)."""
        hook = getattr(self, 'on_graph_add', None)
        if not callable(hook):
            messagebox.showinfo('Save in Site Structure',
                                'The graph is not available here.', parent=self)
            return
        url = self.url_var.get().strip()
        if not url:
            messagebox.showinfo('Save in Site Structure',
                                'Enter a ws:// or wss:// target first.', parent=self)
            return
        headers = self._parse_headers(self.hs_txt.get('1.0', 'end-1c'))
        node = self._ws_connection_node(url, headers)
        hook(node)
        self._set_status(f'Saved WS connection to graph: {url[:60]}', 'ok')

    @staticmethod
    def _ws_connection_node(url, headers):
        """Build a SiteNode representing a WebSocket connection: identity url is
        the wss endpoint; the GET upgrade request carries the handshake headers;
        the response is the 101. Marked edited so it lands as a graph node."""
        n = SiteNode(url=url)
        n.req_method = 'GET'
        n.req_url = url
        n.req_headers = dict(headers)
        n.headers = dict(headers)
        n.status_code = 101
        n.resp_status = 101
        n.resp_reason = 'Switching Protocols'
        n.title = 'WebSocket ' + url
        n.content_type = ''
        n.edited = True
        n.scanned = True
        return n

    # ── header text <-> dict ──
    @staticmethod
    def _headers_to_text(headers):
        """Render a handshake-headers dict as one 'Name: value' line each."""
        if not headers:
            return ''
        return '\n'.join(f'{k}: {v}' for k, v in headers.items())

    @staticmethod
    def _parse_headers(text):
        """Parse 'Name: value' lines into a dict. Blank lines and lines starting
        with '#' are ignored; a line without ':' is skipped."""
        out = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith('#') or ':' not in line:
                continue
            name, _, value = line.partition(':')
            name = name.strip()
            if name:
                out[name] = value.strip()
        return out

    # ── Tk-thread marshalling ──
    def _ui(self, fn):
        """Queue `fn` for the Tk main thread (from worker/reader threads). A no-op
        once the window is closing or WS mode has been left."""
        if self._closing or not self._ws_active:
            return
        self._ui_q.put(fn)

    def _drain_ui(self):
        """Run queued UI callbacks on the Tk main thread, then reschedule while WS
        mode is active."""
        try:
            while True:
                fn = self._ui_q.get_nowait()
                try:
                    fn()
                except Exception:              # noqa: BLE001
                    pass
        except queue.Empty:
            pass
        if self._ws_active and not self._closing and self.winfo_exists():
            self._drain_id = self.after(50, self._drain_ui)

    # ── connect / reconnect ──
    def _connect(self):
        """(Re)open the WebSocket on a worker thread using the edited handshake."""
        if self._connecting:
            return
        url = self.url_var.get().strip()
        if not url:
            self._set_status('Enter a target ws:// or wss:// URL.', 'warn')
            return
        Session = globals().get('WSRepeaterSession')
        if Session is None:
            self._set_status('WS Repeater engine (wsrepeater.py) unavailable.',
                             'err')
            return
        headers = self._parse_headers(self.hs_txt.get('1.0', 'end-1c'))
        self._teardown_session()          # drops any current session (bumps gen)
        gen = self._gen
        self._connecting = True
        self._set_connected_ui(False)
        self._set_status('Connecting…', 'warn')
        timeout = self._timeout

        def work():
            try:
                session = Session(url, headers=headers, timeout=timeout)
                r = session.connect()
            except Exception as exc:          # noqa: BLE001
                self._ui(lambda exc=exc: self._on_connect_result(gen, None, None,
                                                                 exc))
                return
            self._ui(lambda: self._on_connect_result(gen, session, r, None))

        threading.Thread(target=work, daemon=True,
                         name='ws-repeater-connect').start()

    def _on_connect_result(self, gen, session, r, exc):
        """Handle the connect worker's outcome on the Tk thread."""
        if gen != self._gen:                 # superseded by a newer connect/close
            if session is not None:
                self._close_in_background(session)
            return
        self._connecting = False
        if exc is not None:
            self._set_status(f'Error: {exc}', 'err')
            self._log('sys', f'connect error: {exc}', 'err')
            return
        ok = bool(getattr(r, 'ok', False))
        if not ok:
            status = getattr(r, 'status', None)
            error = getattr(r, 'error', '') or ''
            reason = getattr(r, 'reason', '') or ''
            if status:                         # HTTP reject/ban (e.g. 403)
                msg = f'Rejected (HTTP {status})'
                if reason:
                    msg += f' — {reason}'
            elif error:                        # transport/handshake failure
                msg = f'Error: {error}'
            else:
                msg = 'Rejected' + (f' — {reason}' if reason else '')
            self._set_status(msg, 'err')
            self._log('sys', msg, 'err')
            if session is not None:
                self._close_in_background(session)
            return
        self._session = session
        reason = getattr(r, 'reason', '') or ''
        self._set_status('Connected (101)' + (f' — {reason}' if reason else ''),
                         'ok')
        self._log('sys', 'connected', 'sys')
        self._set_connected_ui(True)
        self._start_reader(gen)

    # ── reader thread ──
    def _start_reader(self, gen):
        """Pump session.recv() on a reader thread, marshalling frames to the UI."""
        session = self._session

        def read():
            while gen == self._gen:
                try:
                    frame = session.recv(timeout=1.0)
                except Exception as exc:       # noqa: BLE001
                    self._ui(lambda exc=exc: self._on_reader_stop(
                        gen, f'read error: {exc}', 'err'))
                    return
                if gen != self._gen:
                    return
                if frame is None:
                    continue                   # idle: no frame within the timeout
                if self._is_close(frame):
                    self._ui(lambda: self._on_reader_stop(gen, 'closed by peer',
                                                          'sys'))
                    return
                self._ui(lambda f=frame: self._log_frame('←', 'recv', f))

        t = threading.Thread(target=read, daemon=True, name='ws-repeater-reader')
        self._reader = t
        t.start()

    @staticmethod
    def _is_close(frame):
        """Whether a recv() result signals the connection closing: the module
        sentinel WS_CLOSED (by identity), any other non-frame, or a close-opcode
        frame (defensively)."""
        sentinel = globals().get('WS_CLOSED')
        if sentinel is not None and frame is sentinel:
            return True
        if not isinstance(frame, dict):
            return True
        return frame.get('opcode') == 0x8

    def _on_reader_stop(self, gen, msg, tag):
        """Reader ended (peer close or read error): update UI + close the socket
        if still current (recv() only marks closed, so without this it leaks)."""
        if gen != self._gen:
            return
        self._log('sys', msg, tag)
        self._set_status(msg[:1].upper() + msg[1:], 'err' if tag == 'err'
                         else 'warn')
        self._set_connected_ui(False)
        session, self._session = self._session, None
        if session is not None:
            self._close_in_background(session)

    # ── send ──
    def _send_ws(self):
        """Encode the message editor's contents and send one frame."""
        session = self._session
        if not (session is not None and self._session_open(session)):
            self._set_status('Not connected.', 'warn')
            return
        raw = self.msg_txt.get('1.0', 'end-1c')
        binary = bool(self._binary_var.get())
        if binary:
            try:
                data = hex_to_bytes(raw)
            except ValueError as e:
                messagebox.showerror('Send frame', f'Bad hex payload:\n{e}',
                                     parent=self)
                return
            payload_bytes = data
        else:
            data = raw                          # engine encodes text frames
            payload_bytes = raw.encode('utf-8', 'replace')
        try:
            sent = session.send(data, opcode='binary' if binary else 'text')
        except Exception as e:                  # noqa: BLE001
            self._set_status(f'Send failed: {e}', 'err')
            self._log('sys', f'send error: {e}', 'err')
            return
        if sent is False:                       # engine: False = not open / failed
            self._set_status('Send failed (connection not open).', 'err')
            self._log('sys', 'send failed (not open)', 'err')
            self._set_connected_ui(False)
            return
        self._log_frame('→', 'sent', {
            'opcode': 0x2 if binary else 0x1,
            'opcode_name': 'binary' if binary else 'text',
            'payload': payload_bytes,
            'text': None if binary else raw,
        })

    @staticmethod
    def _session_open(session):
        """Best-effort is_open() check that tolerates engines without it."""
        try:
            return bool(session.is_open())
        except Exception:                        # noqa: BLE001
            return True

    # ── transcript logging ──
    def _log_frame(self, arrow, tag, frame):
        """Append one sent/received frame to the transcript."""
        op = frame.get('opcode')
        name = (frame.get('opcode_name')
                or self._OPCODE_NAME.get(op,
                                         f'0x{op:x}' if op is not None else '?'))
        payload = frame.get('payload') or b''
        if not isinstance(payload, (bytes, bytearray)):
            payload = str(payload).encode('utf-8', 'replace')
        if op == 0x2 or frame.get('is_binary'):
            body = bytes_to_hex(payload)
        else:
            body = frame.get('text')
            if body is None:
                body = payload.decode('utf-8', 'replace')
        self._log(tag, f'{arrow} {name} ({len(payload)}) {body}')

    def _log(self, tag, text, override=None):
        """Append a timestamped line to the read-only transcript (auto-scrolls)."""
        if not self.transcript.winfo_exists():
            return
        ts = time.strftime('%H:%M:%S')
        self.transcript.insert('end', f'[{ts}] ', ('sys',))
        self.transcript.insert('end', text + '\n', (override or tag,))
        self.transcript.see('end')

    # ── status + button state ──
    def _set_status(self, text, kind='info'):
        colour = {'ok': C['ok'], 'warn': C['warn'], 'err': C['err']}.get(
            kind, C['black'])
        try:
            self.status_lbl.config(text=text, fg=colour)
        except tk.TclError:
            pass

    def _set_connected_ui(self, connected):
        try:
            self.send_btn.config(state='normal' if connected else 'disabled')
            self.connect_btn.config(text='Reconnect' if connected else 'Connect')
        except tk.TclError:
            pass

    # ── WS teardown ──
    def _close_in_background(self, session):
        """Close a (possibly superseded) session off the UI thread."""
        threading.Thread(target=lambda: self._safe_close(session),
                         daemon=True, name='ws-repeater-close').start()

    @staticmethod
    def _safe_close(session):
        try:
            session.close()
        except Exception:                        # noqa: BLE001
            pass

    def _teardown_session(self):
        """Invalidate the current reader (via the generation counter) and close
        the current session off the UI thread."""
        self._gen += 1
        self._connecting = False
        session, self._session = self._session, None
        self._reader = None
        if session is not None:
            self._close_in_background(session)

    def _teardown_ws_mode(self):
        """Leave WS mode: stop the drain loop and tear the session down."""
        self._ws_active = False
        if self._drain_id is not None:
            try:
                self.after_cancel(self._drain_id)
            except tk.TclError:
                pass
            self._drain_id = None
        self._teardown_session()

    # ── window close (either mode) ──
    def _on_close(self):
        self._closing = True
        if self._mode == 'ws':
            self._teardown_ws_mode()
        _forget_repeater(self)
        try:
            self.destroy()
        except tk.TclError:
            pass


# Back-compat alias: the HTTP Repeater used to be its own class. Callers that
# construct RequestEditorDialog(parent, node, on_save=...) get the unified
# Repeater in HTTP mode.
RequestEditorDialog = RepeaterDialog


# ─────────────────────────────────────────────
# Fuzzer — replay the request with a list of payloads at marked positions.
# ─────────────────────────────────────────────
class _FuzzGenDialog(ModalToplevel):
    """Small modal that configures ONE payload generator (number range / charset
    brute-force / regex) for a Fuzzer position. Apply runs the matching pure
    generator in tools.py and hands the payload list back via `on_payloads`.
    No fuzzing logic here — it only produces a list of strings."""
    _TITLES = {'number': 'Number range', 'ip': 'IP range',
               'null': 'Null payloads',
               'charset': 'Charset brute-force',
               'regex': 'Regex expand', 'cbc': 'CBC bit-flip attack',
               'cbcsweep': 'CBC blind bit/byte sweep'}

    def __init__(self, parent, kind, on_payloads):
        super().__init__(parent, modal=True, resizable=False)
        self.kind = kind
        self.on_payloads = on_payloads
        self.title('Generate payloads — ' + self._TITLES.get(kind, kind))
        self.configure(bg=C['bg'])
        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=10, pady=10)
        self.vars: dict = {}
        # Every control (dropdowns + entry fields) shares one width — the base
        # dropdown's — so they line up as a single column and nothing deforms.
        FIELD_W = 14
        # Dropdown width: size every scroll-menu button in THIS popup to the
        # longest label any of them can display (+2 for the ▾ and a little
        # padding), uniform across the popup so they line up and nothing is
        # truncated (e.g. 'No IV (first block is C0)', 'Base64 ×2 (double)').
        def _dd_maxlen(*dicts):
            return max((len(v) for d in dicts for v in d.values()), default=0)
        if kind == 'cbc':
            DD_W = _dd_maxlen(self._FMT_LABELS, self._IV_LABELS) + 2
        elif kind == 'cbcsweep':
            DD_W = _dd_maxlen(self._FMT_LABELS, self._SWEEP_LABELS) + 2
        elif kind == 'number':
            DD_W = _dd_maxlen(self._BASE_LABELS) + 2
        elif kind == 'charset':
            DD_W = max((len(k) for k, _ in FUZZ_CHARSETS), default=FIELD_W) + 2
        else:
            DD_W = FIELD_W

        def field_row(lbl):
            fr = tk.Frame(wrap, bg=C['bg'])
            fr.pack(fill='x', pady=2)
            tk.Label(fr, text=lbl, bg=C['bg'], font=C['font'],
                     width=16, anchor='w').pack(side='left')
            return fr

        if kind == 'number':
            self.base_var = tk.StringVar(value='10')
            self.base_btn = scroll_menu(field_row('Base:'), '10 (decimal)',
                                        self._base_items, width=DD_W)
            self.base_btn.pack(side='left')
            spec = [('Start:', 'start', '',
                     'First number in the range. Example: 1'),
                    ('Stop:', 'stop', '',
                     'Last number in the range (inclusive). Example: 100'),
                    ('Step:', 'step', '',
                     'Increment between numbers; blank means 1. Example: 1'),
                    ('Zero-pad width:', 'pad', '',
                     'Zero-pad numbers to this width; blank/0 disables padding. '
                     'Example: 4')]
        elif kind == 'ip':
            # Four octet fields — each a fixed value or an inclusive range
            # (max 0-255); the cartesian product is emitted as a.b.c.d.
            _ip_tip = ('Octet %d: a fixed value (e.g. %s) or an inclusive '
                       'range within 0-255 (e.g. 0-255). Blank means 0.')
            spec = [('Octet 1:', 'o1', '', _ip_tip % (1, 192)),
                    ('Octet 2:', 'o2', '', _ip_tip % (2, 168)),
                    ('Octet 3:', 'o3', '', _ip_tip % (3, 0)),
                    ('Octet 4:', 'o4', '', _ip_tip % (4, '1-254'))]
        elif kind == 'charset':
            self.charset_var = tk.StringVar(value='digits')
            self.charset_btn = scroll_menu(field_row('Character set:'),
                                           'digits', self._charset_items,
                                           width=DD_W)
            self.charset_btn.pack(side='left')
            cf = field_row('…or custom chars:')
            self.custom_var = tk.StringVar()
            _custom_e = Entry95(cf, textvariable=self.custom_var, width=FIELD_W)
            _custom_e.pack(side='left')
            attach_tooltip(_custom_e, 'Custom characters to brute-force; overrides '
                                      'the character set above when set.')
            spec = [('Min length:', 'min', '',
                     'Shortest combination length to generate; blank means 1. '
                     'Example: 1'),
                    ('Max length:', 'max', '',
                     'Longest combination length to generate; blank means 1. '
                     'Example: 2')]
        elif kind == 'null':
            # Null payloads: just how many empty payloads to emit.
            # No dropdowns; one Count field drives fuzz_gen_null.
            spec = [('Count:', 'count', '',
                     'How many empty (null) payloads to generate \u2014 the '
                     'request is repeated this many times unchanged. Example: 5')]
        elif kind == 'regex':
            rf = field_row('Pattern:')
            self.pattern_var = tk.StringVar()
            _pattern_e = Entry95(rf, textvariable=self.pattern_var, width=FIELD_W)
            _pattern_e.pack(side='left')
            attach_tooltip(_pattern_e, 'Regex whose matches are expanded into the '
                                       'payload list. Example: [a-z]{1,2}')
            spec = [('Max results:', 'limit', '',
                     'Maximum number of payloads to expand from the pattern; '
                     'blank means 1000. Example: 1000')]
        elif kind == 'cbc':
            # Targeted CBC bit-flip: craft one ciphertext that forces a chosen
            # change in the decrypted plaintext (fuzz_gen_cbc_bitflip).
            self.fmt_var = tk.StringVar(value='base64')
            self.fmt_btn = scroll_menu(field_row('Seed format:'), 'Base64',
                                       self._fmt_items, width=DD_W)
            self.fmt_btn.pack(side='left')
            self.iv_var = tk.StringVar(value='1')
            self.iv_btn = scroll_menu(field_row('IV handling:'),
                                      'First block is IV', self._iv_items,
                                      width=DD_W)
            self.iv_btn.pack(side='left')
            for lbl, key, dflt, tip in (
                ('Seed (ciphertext):', 'seed', '',
                 'The captured cookie / ciphertext, in the seed format above.'),
                ('Known plaintext:', 'known', '',
                 'What the seed currently decrypts to — the value you are '
                 'editing. Guess it from the app if you must.'),
                ('Find:', 'find', '',
                 'Substring of the known plaintext to change.'),
                ('Replace with:', 'replace', '',
                 'Replacement — must be the SAME length as Find.'),
                ('Block size:', 'bs', '',
                 'Cipher block size in bytes; blank means 16 (AES = 16, '
                 'DES/3DES = 8). Example: 16'),
            ):
                v = tk.StringVar(value=dflt)
                self.vars[key] = v
                w = 34 if key in ('seed', 'known') else FIELD_W
                _cbc_e = Entry95(field_row(lbl), textvariable=v, width=w)
                _cbc_e.pack(side='left')
                attach_tooltip(_cbc_e, tip)
            spec = []
        elif kind == 'cbcsweep':
            # Blind CBC sweep: no known plaintext — mutate the seed exhaustively
            # and let the server flag the winning mutation (fuzz_gen_cbc_sweep).
            self.fmt_var = tk.StringVar(value='base64')
            self.fmt_btn = scroll_menu(field_row('Seed format:'), 'Base64',
                                       self._fmt_items, width=DD_W)
            self.fmt_btn.pack(side='left')
            self.sweep_var = tk.StringVar(value='bit')
            self.sweep_btn = scroll_menu(field_row('Sweep mode:'),
                                         'Bit flip', self._sweepmode_items,
                                         width=DD_W)
            self.sweep_btn.pack(side='left')
            sv = tk.StringVar(value='')
            self.vars['seed'] = sv
            _sw_e = Entry95(field_row('Seed (ciphertext):'),
                            textvariable=sv, width=34)
            _sw_e.pack(side='left')
            attach_tooltip(_sw_e, 'The captured cookie / ciphertext, in the seed '
                                  'format above. Every mutation is emitted as a '
                                  'full re-encoded value.')
            spec = [('Start byte:', 'start', '',
                     'First byte offset of the decoded seed to mutate; blank '
                     'means 0. Example: 0'),
                    ('Stop byte:', 'stop', '',
                     'Stop before this byte offset; blank = to the end. '
                     'Example: 8')]

        for lbl, key, dflt, tip in spec:
            v = tk.StringVar(value=dflt)
            self.vars[key] = v
            _gen_e = Entry95(field_row(lbl), textvariable=v, width=FIELD_W)
            _gen_e.pack(side='left')
            attach_tooltip(_gen_e, tip)

        _bound_txt = ('Crafts one bit-flipped ciphertext.' if kind == 'cbc'
                      else 'Bounded to %d payloads.' % FUZZ_GEN_LIMIT)
        tk.Label(wrap, text=_bound_txt,
                 bg=C['bg'], font=C['font']).pack(anchor='w', pady=(6, 2))
        # Inline status line — errors / "nothing produced" show here instead of
        # a stacked-on-top messagebox (which was buggy over this modal). Empty
        # until something goes wrong; a successful Generate just closes silently.
        self.msg_lbl = tk.Label(wrap, text='', bg=C['bg'], font=C['font'],
                                fg=C['err'], anchor='w', justify='left',
                                wraplength=240)
        self.msg_lbl.pack(anchor='w', fill='x')
        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x', pady=(8, 0))
        Btn(bar, text='  Generate  ', command=self._apply,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='right')
        Btn(bar, text=' Cancel ', command=self.destroy).pack(side='right',
                                                              padx=6)
        self.update_idletasks()
        self.geometry('+%d+%d' % (parent.winfo_rootx() + 120,
                                  parent.winfo_rooty() + 150))

    _BASE_LABELS = {'10': '10 (decimal)', '16': '16 (hex)'}

    def _base_items(self):
        # Radio circles (●/○) — these are mutually-exclusive picks, like the
        # Structure section of the site-structure Options menu, not checkboxes.
        return mark_rows([('10', '10 (decimal)'), ('16', '16 (hex)')],
                         lambda v: self.base_var.get() == v, self._pick_base,
                         on='●', off='○')

    def _pick_base(self, v):
        self.base_var.set(v)
        _menu_btn_settext(self.base_btn, self._BASE_LABELS[v])
        self.base_btn.open_menu()

    def _charset_items(self):
        return mark_rows([(k, '%s  (%s…)' % (k, cs[:6]))
                          for k, cs in FUZZ_CHARSETS],
                         lambda k: self.charset_var.get() == k,
                         self._pick_charset, on='●', off='○')

    def _pick_charset(self, k):
        self.charset_var.set(k)
        _menu_btn_settext(self.charset_btn, k)
        self.charset_btn.open_menu()

    _FMT_LABELS = {'base64': 'Base64', 'base64url': 'Base64 URL-safe',
                   'base64x2': 'Base64 ×2 (double)',
                   'base64urlx2': 'Base64 URL ×2', 'hex': 'Hex',
                   'raw': 'Raw bytes'}

    def _fmt_items(self):
        return mark_rows([(k, self._FMT_LABELS[k])
                          for k in ('base64', 'base64url', 'base64x2',
                                    'base64urlx2', 'hex', 'raw')],
                         lambda v: self.fmt_var.get() == v, self._pick_fmt,
                         on='●', off='○')

    def _pick_fmt(self, v):
        self.fmt_var.set(v)
        _menu_btn_settext(self.fmt_btn, self._FMT_LABELS[v])
        self.fmt_btn.open_menu()

    _IV_LABELS = {'1': 'First block is IV', '0': 'No IV (first block is C0)'}

    def _iv_items(self):
        return mark_rows([(k, self._IV_LABELS[k]) for k in ('1', '0')],
                         lambda v: self.iv_var.get() == v, self._pick_iv,
                         on='●', off='○')

    def _pick_iv(self, v):
        self.iv_var.set(v)
        _menu_btn_settext(self.iv_btn, self._IV_LABELS[v])
        self.iv_btn.open_menu()

    _SWEEP_LABELS = {'bit': 'Bit flip', 'byte': 'Byte values'}

    def _sweepmode_items(self):
        return mark_rows([(k, self._SWEEP_LABELS[k]) for k in ('bit', 'byte')],
                         lambda v: self.sweep_var.get() == v,
                         self._pick_sweepmode, on='●', off='○')

    def _pick_sweepmode(self, v):
        self.sweep_var.set(v)
        _menu_btn_settext(self.sweep_btn, self._SWEEP_LABELS[v])
        self.sweep_btn.open_menu()

    def _apply(self):
        """Run the configured generator; append its payloads and close. All
        feedback stays inline (self.msg_lbl) — no popups: on success the dialog
        just closes, on a bad input / empty result it shows the reason in place.

        Fields now start blank (their old defaults live in the tooltips as
        examples), so guard the genuinely-required ones with a friendly message
        before the generators turn '' into a raw int() error."""
        if self.kind == 'number' and not (self.vars['start'].get().strip()
                                           and self.vars['stop'].get().strip()):
            self.msg_lbl.config(text='Enter a start and stop value (e.g. 1 and 100).')
            return
        if self.kind == 'regex' and not self.pattern_var.get().strip():
            self.msg_lbl.config(text='Enter a regex pattern (e.g. [a-z]{1,2}).')
            return
        if self.kind == 'null' and not self.vars['count'].get().strip():
            self.msg_lbl.config(text='Enter how many null payloads (e.g. 5).')
            return
        if self.kind in ('cbc', 'cbcsweep') and not self.vars['seed'].get().strip():
            self.msg_lbl.config(text='Enter the seed ciphertext.')
            return
        try:
            if self.kind == 'number':
                out = fuzz_gen_number_range(
                    self.vars['start'].get(), self.vars['stop'].get(),
                    self.vars['step'].get() or 1, self.vars['pad'].get() or 0,
                    int(self.base_var.get()))
            elif self.kind == 'ip':
                out = fuzz_gen_iprange(
                    self.vars['o1'].get(), self.vars['o2'].get(),
                    self.vars['o3'].get(), self.vars['o4'].get())
            elif self.kind == 'null':
                out = fuzz_gen_null(self.vars['count'].get())
            elif self.kind == 'charset':
                cset = self.custom_var.get() or self.charset_var.get()
                out = fuzz_gen_bruteforce(cset,
                                          int(self.vars['min'].get() or 1),
                                          int(self.vars['max'].get() or 1))
            elif self.kind == 'cbc':
                out, self._cbc_note = fuzz_gen_cbc_bitflip(
                    self.vars['seed'].get(), self.vars['known'].get(),
                    self.vars['find'].get(), self.vars['replace'].get(),
                    seed_fmt=self.fmt_var.get(),
                    block_size=int(self.vars['bs'].get() or 16),
                    has_iv=(self.iv_var.get() == '1'))
            elif self.kind == 'cbcsweep':
                out = fuzz_gen_cbc_sweep(
                    self.vars['seed'].get(), seed_fmt=self.fmt_var.get(),
                    mode=self.sweep_var.get(),
                    start=int(self.vars['start'].get() or 0),
                    stop=self.vars['stop'].get().strip() or None)
            else:
                out = fuzz_gen_regex(self.pattern_var.get(),
                                     int(self.vars['limit'].get() or 1000))
        except ValueError as e:
            self.msg_lbl.config(text=str(e))
            return
        except Exception as e:
            self.msg_lbl.config(text='Bad input: %s' % e)
            return
        if not out:
            self.msg_lbl.config(text='No payloads produced.')
            return
        self.on_payloads(out)
        # CBC with a garble warning: keep the dialog open so the note is read
        # (the payload is already inserted); a clean flip closes like the rest.
        if self.kind == 'cbc' and getattr(self, '_cbc_note', ''):
            self.msg_lbl.config(fg=C['err'], text='Inserted — ' + self._cbc_note)
            return
        self.destroy()


# Markers are always numbered: §FUZZ1§, §FUZZ2§, … and §SIGN1§, §SIGN2§, …
# (no bare §FUZZ§ / §SIGN§). Shared by the module-level signer and the dialog.
_FUZZ_MARK_RE = re.compile(r'§FUZZ(\d+)§')
_SIGN_MARK_RE = re.compile(r'§SIGN(\d+)§')
# §SERVn§ — each expands to a FRESH Servitor (OAST) host per iteration, so
# an out-of-band callback correlates back to the exact request (see oast.py).
_SERVITOR_MARK_RE = re.compile(r'§SERV(\d+)§')


def _sign_request(raw_req, combo, fv, positions, marker_sets, pos_chain, pos_enc):
    """Build the signed artifact for one combo and drop it in at every §SIGNn§
    marker (all share the one signer, so each resolves to the same artifact). Each
    Sign field has the fuzz positions substituted with the SAME transforms the
    request got (encoder/encrypter chain + legacy encode), so a §FUZZn§ in the
    payload / secret / signature resolves identically. Pure — safe on the worker
    thread. Delegates the actual signing to tools.py's sign_build_artifact."""
    def subst(text):
        out = text
        for pos, marks, payload in zip(positions, marker_sets, combo):
            value = fuzz_apply_chain(payload, pos_chain.get(pos, ()))
            value = _encode_value(value, pos_enc.get(pos, ''))
            for mk in marks:
                out = out.replace(mk, value)
        return out

    cred = sign_resolve_cred(fv['kind'], secret=subst(fv.get('secret', '')),
                             secretenc=fv.get('secretenc', 'text'),
                             pem=subst(fv.get('pem', '')))
    sig = subst(fv.get('signature', ''))
    sig_override = sig if sig.strip() != '' else None
    artifact = sign_build_artifact(
        fv['category'], fv['alg'],
        header=subst(fv.get('header', '')), payload=subst(fv.get('payload', '')),
        msg=subst(fv.get('msg', '')), components=subst(fv.get('components', '')),
        keyid=subst(fv.get('keyid', '')), created=subst(fv.get('created', '')),
        siglabel=subst(fv.get('siglabel', '')), outenc=fv.get('outenc', 'hex'),
        salt=subst(fv.get('salt', '')), key_derivation=fv.get('keyderiv', 'hmac'),
        ts=subst(fv.get('ts', '')), cred=cred, sig_override=sig_override)
    return _SIGN_MARK_RE.sub(lambda _m: artifact, raw_req)


class _FuzzReplacerDialog(ModalToplevel):
    """Configure the Fuzzer 'replacer' (Processors ▾ → Replacer ▸ Set replacer):
    pick a §FUZZn§ position from the dropdown and type the fixed value to
    send there (each position keeps its own value), plus how often (every N
    fuzzing requests) to slip ONE such 'replacer' request in between the
    payloads.

    The point is to defeat flawed brute-force protection that resets the
    failed-attempt / IP-block counter whenever the account owner logs in
    successfully: seed your own valid credentials at regular intervals through
    the run so the limit is never reached. Hands {position -> value}, interval
    back via `on_apply`."""
    def __init__(self, parent, positions, cur_vals, cur_interval, on_apply):
        super().__init__(parent, modal=True, resizable=False)
        self.on_apply = on_apply
        self.title('Set replacer')
        self.configure(bg=C['bg'])
        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=10, pady=10)

        # One Wizard-style dropdown picks the §FUZZn§ position (same look as
        # the main Fuzzer's position dropdown), and ONE value entry edits the
        # picked position's replacer value. Values are kept per position in
        # self._vals; switching the dropdown saves the current entry and loads
        # the newly picked position's stored value.
        self._positions = list(positions)
        self._vals: dict[int, str] = {n: cur_vals.get(n, '') for n in positions}
        self._active = (next((n for n in positions if n in cur_vals), None)
                        or (positions[0] if positions else None))

        prow = tk.Frame(wrap, bg=C['bg'])
        prow.pack(fill='x', pady=(0, 2))
        self._pos_btn = scroll_menu(
            prow, ('FUZZ%d' % self._active) if self._active else 'no positions',
            self._pos_items, width=12)
        if self._active is None:
            self._pos_btn.config(state='disabled')
        self._pos_btn.pack(side='left')
        self._val_var = tk.StringVar(
            value=self._vals.get(self._active, '') if self._active else '')
        self._val_e = Entry95(prow, textvariable=self._val_var, width=30)
        self._val_e.pack(side='left', padx=(6, 0), fill='x', expand=True)
        attach_tooltip(self._val_e,
                       'Value substituted at the picked §FUZZn§ in the '
                       'replacer request (processed / encoded / signed like a '
                       'payload). Pick a position on the left; a position with a '
                       'value set is filled.')

        irow = tk.Frame(wrap, bg=C['bg'])
        irow.pack(fill='x', pady=(10, 2))
        tk.Label(irow, text='Send every:', bg=C['bg'], font=C['font'],
                 anchor='w').pack(side='left')
        self._interval_var = tk.StringVar(value=str(cur_interval or 5))
        self._interval_sb = tk.Spinbox(
            irow, textvariable=self._interval_var, from_=1, to=100000,
            increment=1, width=7, bg=C['window'], fg=C['black'],
            relief='sunken', bd=2, font=C['font'])
        self._interval_sb.pack(side='left', padx=(6, 0))
        tk.Label(irow, text='fuzzing requests', bg=C['bg'],
                 font=C['font']).pack(side='left', padx=(6, 0))
        attach_tooltip(self._interval_sb,
                       'A replacer request is sent after this many fuzzing '
                       'requests. Example: 5 sends one every 5 payloads.')

        self.msg_lbl = tk.Label(wrap, text='', bg=C['bg'], font=C['font'],
                                fg=C['err'], anchor='w', justify='left',
                                wraplength=380)
        self.msg_lbl.pack(anchor='w', fill='x', pady=(6, 0))

        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x', pady=(8, 0))
        Btn(bar, text='  Set  ', command=self._apply,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='right')
        Btn(bar, text=' Cancel ', command=self.destroy).pack(side='right',
                                                              padx=6)
        self.update_idletasks()
        self.geometry('+%d+%d' % (parent.winfo_rootx() + 120,
                                  parent.winfo_rooty() + 150))

    def _apply(self):
        """Validate the interval and the ticked positions, then hand the config
        back and close. Warns inline instead of closing on a bad interval or no
        ticked position."""
        try:
            interval = int(float(self._interval_var.get()))
        except (TypeError, ValueError):
            interval = 0
        if interval < 1:
            self.msg_lbl.config(text='Interval must be a whole number ≥ 1.')
            return
        if self._active is not None:
            self._vals[self._active] = self._val_var.get()
        vals = {n: v for n, v in self._vals.items() if v != ''}
        if not vals:
            self.msg_lbl.config(
                text='Set a value for at least one position for the replacer '
                     'to fill.')
            return
        self.on_apply(vals, interval)
        self.destroy()

    def _pos_items(self):
        """(label, command) rows for the position dropdown — one per detected
        §FUZZn§ marker, single-select like the main Fuzzer's position menu."""
        return [('FUZZ%d' % n, (lambda n=n: self._select_pos(n)))
                for n in self._positions]

    def _select_pos(self, n):
        """Save the current entry into the active position's slot, then make `n`
        active and load its stored value into the single value entry."""
        if self._active is not None:
            self._vals[self._active] = self._val_var.get()
        self._active = n
        _menu_btn_settext(self._pos_btn, 'FUZZ%d' % n)
        self._val_var.set(self._vals.get(n, ''))


def _fuzz_mode_label(key):
    """Human label for a fuzz transform mode (encoder coding or encrypter hash)."""
    for k, lbl in (FUZZ_ENCODERS + FUZZ_ENCRYPTERS):
        if k == key:
            return lbl
    return key


class _FuzzTransformDialog(ModalToplevel):
    """Add one Encoder / Encrypter transform to a §FUZZn§ position's chain
    (Processors ▾ ▸ Encoder / Encrypter).

    Pick the position, a mode (an encoder coding or an encrypter hash, per which
    option opened the popup) and an optional prefix / suffix; Set appends the
    transform to that position's chain. Each transform wraps the running value as
    ``prefix + value + suffix`` and then runs its one mode, so a transform's own
    prefix/suffix are themselves encoded / hashed by it — set them on an encoder
    (not on the hash) to wrap AFTER hashing. Reorder, edit or remove transforms in
    Manage ▸ Chain manager. Edits a working copy, committed on Set.

    `edit_at` is the index of an existing transform in `default_pos`'s chain to
    EDIT in place (its mode / prefix / suffix preloaded, Set replaces it) instead
    of appending a new one; the position selector is locked while editing."""
    def __init__(self, parent, kind, positions, cur_chain, on_apply,
                 default_pos=None, edit_at=None):
        super().__init__(parent, modal=True, resizable=False)
        self.on_apply = on_apply
        self._kind = kind
        self._edit_at = edit_at
        self.configure(bg=C['bg'])
        self._positions = list(positions)
        self._chain = {p: [dict(t) for t in cur_chain.get(p, [])]
                       for p in self._positions}
        self._active_pos = (default_pos if default_pos in self._positions
                            else self._positions[0])
        self._pool = FUZZ_ENCODERS if kind == 'encoder' else FUZZ_ENCRYPTERS
        self._mode_key = self._pool[0][0]
        # Editing: preload the selected transform's mode / prefix / suffix.
        _existing = None
        if edit_at is not None:
            _row = self._chain.get(self._active_pos, [])
            if 0 <= edit_at < len(_row):
                _existing = _row[edit_at]
                self._mode_key = _existing.get('mode', self._mode_key)
        self.title(('Edit %s' if edit_at is not None else 'Set %s') % kind)

        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=10, pady=10)

        prow = tk.Frame(wrap, bg=C['bg'])
        prow.pack(fill='x', pady=(0, 4))
        tk.Label(prow, text='Position:', bg=C['bg'], font=C['font_b'],
                 width=9, anchor='w').pack(side='left')
        self._pos_btn = scroll_menu(prow, 'FUZZ%d' % self._active_pos,
                                    self._pos_items, width=12)
        self._pos_btn.pack(side='left')
        if edit_at is not None:                 # locked to this position's chain
            self._pos_btn.config(state='disabled')

        mrow = tk.Frame(wrap, bg=C['bg'])
        mrow.pack(fill='x', pady=(0, 4))
        tk.Label(mrow, text='Mode:', bg=C['bg'], font=C['font_b'],
                 width=9, anchor='w').pack(side='left')
        self._mode_btn = scroll_menu(mrow, _fuzz_mode_label(self._mode_key),
                                     self._mode_items, width=22)
        self._mode_btn.pack(side='left')

        self._prefix_var = tk.StringVar(value=(_existing or {}).get('prefix', ''))
        self._suffix_var = tk.StringVar(value=(_existing or {}).get('suffix', ''))
        for label, var, tip in (
                ('Prefix:', self._prefix_var,
                 'Text put BEFORE the value, then encoded / hashed together with '
                 'it by this transform.'),
                ('Suffix:', self._suffix_var,
                 'Text put AFTER the value, then encoded / hashed together with '
                 'it by this transform.')):
            r = tk.Frame(wrap, bg=C['bg'])
            r.pack(fill='x', pady=(0, 2))
            tk.Label(r, text=label, bg=C['bg'], font=C['font_b'],
                     width=9, anchor='w').pack(side='left')
            e = Entry95(r, textvariable=var, width=34)
            e.pack(side='left', fill='x', expand=True)
            attach_tooltip(e, tip)

        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x', pady=(8, 0))
        Btn(bar, text='  Set  ', command=self._apply,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='right')
        Btn(bar, text=' Cancel ', command=self.destroy).pack(side='right',
                                                             padx=6)
        self.update_idletasks()
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 110,
                                      parent.winfo_rooty() + 110))
        except tk.TclError:
            pass

    def _pos_items(self):
        return [('FUZZ%d' % n, (lambda n=n: self._select_pos(n)))
                for n in self._positions]

    def _select_pos(self, n):
        self._active_pos = n
        _menu_btn_settext(self._pos_btn, 'FUZZ%d' % n)

    def _mode_items(self):
        return [(lbl, (lambda k=k, lbl=lbl: self._pick_mode(k, lbl)))
                for k, lbl in self._pool]

    def _pick_mode(self, key, lbl):
        self._mode_key = key
        _menu_btn_settext(self._mode_btn, lbl)

    def _apply(self):
        """Commit the transform: replace the edited one in place, or append a new
        one to the active position's chain."""
        t = {'kind': self._kind, 'mode': self._mode_key,
             'prefix': self._prefix_var.get(), 'suffix': self._suffix_var.get()}
        row = self._chain.setdefault(self._active_pos, [])
        if self._edit_at is not None and 0 <= self._edit_at < len(row):
            row[self._edit_at] = t
        else:
            row.append(t)
        self.on_apply({p: [dict(t) for t in c]
                       for p, c in self._chain.items() if c})
        self.destroy()


class _FuzzChainDialog(ModalToplevel):
    """Chain manager (Processors ▾ → Manage ▸ Chain manager): reorder or remove a
    §FUZZn§ position's Encoder / Encrypter transforms.

    Pick the position, select a row in its chain, then move it with ▲ / ▼, change
    it with Edit, or drop it with Remove. Transforms are ADDED from the Encoder /
    Encrypter options; Edit reopens that same popup preloaded with the selected
    transform so its mode / prefix / suffix can be changed in place. Edits a
    working copy, committed on Set."""
    def __init__(self, parent, positions, cur_chain, on_apply, default_pos=None):
        super().__init__(parent, modal=True, resizable=False)
        self.on_apply = on_apply
        self.title('Chain manager')
        self.configure(bg=C['bg'])
        self._positions = list(positions)
        self._chain = {p: [dict(t) for t in cur_chain.get(p, [])]
                       for p in self._positions}
        self._active_pos = (default_pos if default_pos in self._positions
                            else self._positions[0])

        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=10, pady=10)

        prow = tk.Frame(wrap, bg=C['bg'])
        prow.pack(fill='x', pady=(0, 6))
        tk.Label(prow, text='Position:', bg=C['bg'], font=C['font_b'],
                 width=9, anchor='w').pack(side='left')
        self._pos_btn = scroll_menu(prow, 'FUZZ%d' % self._active_pos,
                                    self._pos_items, width=12)
        self._pos_btn.pack(side='left')

        tk.Label(wrap, text='Chain for this position:', bg=C['bg'],
                 font=C['font_b'], anchor='w').pack(fill='x')
        lrow = tk.Frame(wrap, bg=C['bg'])
        lrow.pack(fill='both', expand=True, pady=(0, 8))
        self._list = tk.Listbox(lrow, height=7, width=42, bg=C['window'],
                                fg=C['black'], font=C['mono'], activestyle='none',
                                exportselection=False, relief='sunken', bd=2,
                                highlightthickness=0)   # no focus ring on click
        self._list.pack(side='left', fill='both', expand=True)
        self._list.bind('<<ListboxSelect>>', lambda _e: self._sync_buttons())
        bind_listbox_escape_deselect(self._list)        # Esc clears the selection
        # ▲ / ▼ move the selected transform up / down one slot in the chain,
        # vertically centred beside the list.
        arr = tk.Frame(lrow, bg=C['bg'])
        arr.pack(side='left', fill='y', padx=(6, 0))
        arr_mid = tk.Frame(arr, bg=C['bg'])
        arr_mid.pack(expand=True)                        # centres the pair in arr
        self._up_btn = Btn(arr_mid, text='▲', width=3,
                           command=lambda: self._move(-1))
        self._up_btn.pack(side='top')
        self._dn_btn = Btn(arr_mid, text='▼', width=3,
                           command=lambda: self._move(1))
        self._dn_btn.pack(side='top', pady=(4, 0))

        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x')
        self._remove_btn = Btn(bar, text=' Remove ', command=self._remove)
        self._remove_btn.pack(side='left')          # bottom-left corner
        self._edit_btn = Btn(bar, text=' Edit ', command=self._edit)
        self._edit_btn.pack(side='left', padx=(6, 0))
        Btn(bar, text='  Set  ', command=self._apply,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='right')
        Btn(bar, text=' Cancel ', command=self.destroy).pack(side='right',
                                                             padx=6)
        self._refresh_list()
        self._sync_buttons()
        self.update_idletasks()
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 100,
                                      parent.winfo_rooty() + 80))
        except tk.TclError:
            pass

    def _pos_items(self):
        return [('FUZZ%d' % n, (lambda n=n: self._select_pos(n)))
                for n in self._positions]

    def _select_pos(self, n):
        self._active_pos = n
        _menu_btn_settext(self._pos_btn, 'FUZZ%d' % n)
        self._refresh_list()
        self._sync_buttons()

    def _refresh_list(self):
        self._list.delete(0, 'end')
        for i, t in enumerate(self._chain.get(self._active_pos, []), 1):
            kind = 'Encrypter' if t.get('kind') == 'encrypter' else 'Encoder'
            pre, suf = t.get('prefix', ''), t.get('suffix', '')
            wrapped = ' · "%s"…"%s"' % (pre, suf) if (pre or suf) else ''
            self._list.insert('end', '%d. %-9s · %s%s'
                              % (i, kind, _fuzz_mode_label(t.get('mode')),
                                 wrapped))

    def _sel(self):
        s = self._list.curselection()
        return s[0] if s else None

    def _sync_buttons(self):
        """Enable Remove only with a selection, and ▲ / ▼ only when there is a row
        to move into."""
        idx = self._sel()
        n = len(self._chain.get(self._active_pos, []))
        self._remove_btn.config(state='normal' if idx is not None else 'disabled')
        self._edit_btn.config(state='normal' if idx is not None else 'disabled')
        self._up_btn.config(
            state='normal' if (idx is not None and idx > 0) else 'disabled')
        self._dn_btn.config(
            state='normal' if (idx is not None and idx < n - 1) else 'disabled')

    def _move(self, delta):
        """Swap the selected transform with its neighbour `delta` away, keeping it
        selected."""
        idx = self._sel()
        if idx is None:
            return
        chain = self._chain.get(self._active_pos, [])
        j = idx + delta
        if not (0 <= j < len(chain)):
            return
        chain[idx], chain[j] = chain[j], chain[idx]
        self._refresh_list()
        self._list.selection_set(j)
        self._list.see(j)
        self._sync_buttons()

    def _edit(self):
        """Reopen the Encoder / Encrypter popup preloaded with the selected
        transform so its mode / prefix / suffix can be changed in place; Set
        replaces the transform at its slot. The selected transform decides which
        popup (encoder vs encrypter) opens."""
        idx = self._sel()
        if idx is None:
            return
        chain = self._chain.get(self._active_pos, [])
        if not (0 <= idx < len(chain)):
            return
        kind = 'encrypter' if chain[idx].get('kind') == 'encrypter' else 'encoder'
        # Suspend this manager's own modal grab while the child popup is open —
        # two live modals would fight over the input grab and keyboard focus;
        # restore it once the child window is destroyed (Set or Cancel).
        self._modal_suspended = True
        try:
            self.grab_release()
        except tk.TclError:
            pass

        def _adopt(new_chain, idx=idx):
            self._chain = {p: [dict(t) for t in new_chain.get(p, [])]
                           for p in self._positions}
            self._refresh_list()
            row = self._chain.get(self._active_pos, [])
            if row:
                self._list.selection_set(min(idx, len(row) - 1))
            self._sync_buttons()

        dlg = _FuzzTransformDialog(self, kind, self._positions, self._chain,
                                   _adopt, default_pos=self._active_pos,
                                   edit_at=idx)

        def _restore(e=None, dlg=dlg):
            if e is not None and getattr(e, 'widget', None) is not dlg:
                return                      # a child widget's destroy, not the window
            self._modal_suspended = False
            self._enable_modal()
        dlg.bind('<Destroy>', _restore, add='+')

    def _remove(self):
        """Delete the selected transform, then select a sensible neighbour."""
        idx = self._sel()
        if idx is None:
            return
        chain = self._chain.get(self._active_pos, [])
        if 0 <= idx < len(chain):
            del chain[idx]
        self._refresh_list()
        if chain:
            self._list.selection_set(min(idx, len(chain) - 1))
        self._sync_buttons()

    def _apply(self):
        out = {p: [dict(t) for t in c] for p, c in self._chain.items() if c}
        self.on_apply(out)
        self.destroy()


class FuzzerDialog(ModalToplevel):
    """The Fuzzer: replay a node's request with wordlist payloads substituted at
    one or more §FUZZ§ positions, filter the results with ffuf-style match/
    filter rules, and save interesting hits as new nodes via `on_save`."""
    # (Request pacing is the Delay field below — no per-intensity table any more.)
    # Parallel race-test modes (Modes ▾ ▸ Parallel) → backend send_parallel()
    # names. All fire their batch together, so the Delay field doesn't apply.
    _PARALLEL_MODES = {'Thread pool': 'threadpool',
                       'Last-byte sync': 'lastbyte',
                       'Single-packet': 'singlepacket'}
    def __init__(self, parent, node: SiteNode, on_save=None):
        """Build the Fuzzer for `node`: request template, payload positions,
        attack mode, match/filter inputs and the results table."""
        super().__init__(parent, modal=False)   # non-blocking: leave other windows usable
        self.node = node
        self.on_save = on_save
        self.results: list[tuple[str, int, int, str, str]] = []
        self._result_media = {}     # results index → raw media body bytes
        self._hidden_cols: set = set()   # results columns hidden via View ▸ Columns
        # Results-table click-to-sort (like the History table): several columns
        # at once, highest priority first — [(column id, 1 asc | -1 desc), …].
        # Empty restores insertion order.
        self._res_sorts = []
        self._running = False
        self._stop_requested = False
        # Per-position payload encoding, set via the Encode dropdown when a
        # §FUZZn§ marker is in the selection: position number -> coding kind.
        self.pos_enc: dict[int, str] = {}
        # Per-position transform chain (Processors ▾ → Encoder / Encrypter):
        # position number -> ordered list of transform dicts
        #   {'kind': 'encoder'|'encrypter', 'mode': <coding/hash key>,
        #    'prefix': str, 'suffix': str}.
        # Each transform wraps the running value as prefix+value+suffix and runs
        # it through the one coding (encoder) or hash (encrypter); the chain
        # applies left→right before substitution. Transforms are added from the
        # Encoder / Encrypter options (_FuzzTransformDialog) and reordered / edited
        # / removed in the Chain manager (_FuzzChainDialog, under Manage).
        self.pos_chain: dict[int, list] = {}
        # Replacer (Processors ▾ → Replacer ▸ Set replacer): slip a fixed
        # "replacer" request in between the fuzzing payloads every N requests,
        # substituting chosen §FUZZn§ positions with set values (processed /
        # encoded / signed exactly like a normal payload). Defeats flawed
        # brute-force protection that resets the failed-attempt / IP-block
        # counter on a successful login — seed your own valid credentials at
        # intervals so the limit is never reached. {position number -> value};
        # interval is in fuzzing requests (0 = disabled).
        self.replacer_vals: dict[int, str] = {}
        self.replacer_interval = 0
        # Signing mode (Options ▾ → Signing): a companion window mirrors the Sign
        # popup's inputs (any Sign method), all marker-able with §FUZZn§; the
        # signed artifact replaces §SIGN§ in the request on each send. Shares the
        # pure signing core (build_sign_inputs / sign_build_artifact) in tools.py.
        self.sign_enabled = tk.BooleanVar(value=False)
        self._sign_inputs: dict = {}
        self._sign_groups: dict = {}
        self._sign_h: dict = {}
        self._sign_win = None
        self._last_sign_editor = None
        self._sign_cat = _SIGN_CATEGORIES[0][0]
        self._sign_alg = _SIGN_CATEGORIES[0][1][0]
        self._sign_kind = _sign_spec(self._sign_cat, self._sign_alg)[0]
        self._warned_no_sign = False

        self.title(f'Fuzzer — {(node.req_url or node.url)[:80]}')
        self.configure(bg=C['bg'])

        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=8)

        # Editable request template + body — mark fuzz positions with §FUZZ1§
        # §FUZZ2§ … in either box. The discovered results and the selected
        # result's response live in the bottom split.
        self.pos_payloads: dict[int, str] = {}
        self.active_pos = None
        # Pending debounced position-rescan (markers typed/pasted live into the
        # request); coalesces bursts so each keystroke/paste doesn't rescan.
        self._pos_refresh_after = None
        self.mode_var = tk.StringVar(value='Cluster bomb')
        # Parallel (race-test) modes → backend send_parallel() names. Membership
        # here is also how the UI tells an attack mode from a parallel one.
        self._copies_var = tk.StringVar()   # blank = 20 (example lives in the tooltip)

        # Editable template: the Headers box and the Body box SIDE BY SIDE, joined
        # by a draggable vertical sash (labels above, so it never crosses them).
        # Fixed height — the results / request-response below take the slack.
        tcont, self.req_txt, self.body_txt = _build_hdr_body_split(
            wrap, 'Headers input', 'Body input', editable=True,
            orient='horizontal', labels_above=True)
        tcont.pack(fill='x', pady=(0, 4))
        self._tpl_cont = tcont      # the request-being-fuzzed split (top)
        attach_tooltip(self.req_txt, 'Request headers template; mark payload spots '
                                     'with §FUZZ1§, §FUZZ2§, …')
        attach_tooltip(self.body_txt, 'Request body template; mark payload spots '
                                      'with §FUZZ1§, §FUZZ2§, …')

        # ── fuzz positions + per-position payloads ──────────────
        # Multiple positions are supported: mark them in the request with
        # §FUZZ1§, §FUZZ2§, … (always numbered; a bare §FUZZ§ is ignored).
        # Each position keeps its own payload list (typed or loaded from a
        # wordlist); the position strip below switches which list the editor
        # shows. The attack mode decides how the lists combine:
        #   • Sniper       — one position at a time; each position's payloads are
        #                    tried in turn while the others are blanked.
        #   • Cluster bomb — every combination of all lists (Cartesian product).
        #   • Pitchfork    — lists advance in lockstep (stops at the shortest).
        # ── position strip: the FUZZn ▾ selector (which position the payload
        #    editor edits); Insert position / Clear at the far right. No "Payloads"
        #    / "Edit position" labels — the dropdown's own label names the position.
        # ── Row 1: the FUZZn ▾ position selector, then Load Wordlist and the three
        #    Insert markers (§FUZZ§ / §SIGN§ / §SERV§), with Clear pinned
        #    far right (the gap between is intentional). All width 15 so they line
        #    up with the dropdowns below.
        ptop = tk.Frame(wrap, bg=C['bg'])
        ptop.pack(fill='x', pady=(2, 0))
        self.pos_btn = scroll_menu(ptop, 'no positions', self._pos_items,
                                   width=15)
        self.pos_btn.config(state='disabled')
        self.pos_btn.pack(side='left')
        Btn(ptop, text='Load Wordlist…', width=15,
            command=self._load_wordlist).pack(side='left', padx=(6, 0))
        # Insert the §FUZZ§ / §SIGN§ / §SERV§ markers at the caret.
        Btn(ptop, text='Insert §FUZZ§', width=15,
            command=self._insert_marker).pack(side='left', padx=(6, 0))
        self.sign_mark_btn = Btn(ptop, text='Insert §SIGN§', width=15,
                                 command=self._insert_sign_marker)
        self.sign_mark_btn.pack(side='left', padx=(6, 0))
        # §SERV§ — each send mints a fresh Servitor (OAST) host here, so a
        # blind out-of-band callback ties back to the request.
        self.servitor_mark_btn = Btn(ptop, text='Insert §SERV§', width=15,
                                   command=self._insert_servitor_marker)
        self.servitor_mark_btn.pack(side='left', padx=(6, 0))
        # Right stack: "Clear positions" (strip every inserted marker from the
        # request) above a same-width "Clear" that empties the active position's
        # wordlist. Row 2's "Clear" is packed below (in gpf) so they line up.
        _clr_pos = Btn(ptop, text='Clear positions', width=15,
                       command=self._clear_positions)
        _clr_pos.pack(side='right', padx=2)
        attach_tooltip(_clr_pos, 'Remove every inserted §FUZZ§ / §SIGN§ / '
                                 '§SERV§ position from the request.')

        # ── Row 2: Modes ▾ (intensity + attack mode), Payload Generators ▾ and
        #    Processors ▾ for the active position, then Signing mode (opens the
        #    companion Sign window whose artifact replaces §SIGN§) and the
        #    Servitor. All width 15 so they line up with row 1.
        gpf = tk.Frame(wrap, bg=C['bg'])
        gpf.pack(fill='x', pady=(2, 0))
        self.mode_btn = scroll_menu(gpf, 'Modes', self._mode_items, width=15)
        self.mode_btn.pack(side='left')
        self.gen_btn = scroll_menu(gpf, 'Generators', self._gen_items, width=15)
        self.gen_btn.pack(side='left', padx=(6, 0))
        self.proc_btn = scroll_menu(gpf, 'Processors', self._proc_items,
                                    width=15)
        self.proc_btn.pack(side='left', padx=(6, 0))
        self.sign_btn = Btn(gpf, text='Signing mode', width=15,
                            command=self._open_sign)
        self.sign_btn.pack(side='left', padx=(6, 0))
        # Dedicated button: open the Servitor to create/manage the OAST
        # domains §SERV§ mints payloads from (and watch the callbacks).
        _cbtn = Btn(gpf, text='Servitor', width=15,
                    command=self._gen_servitor_domains)
        _cbtn.pack(side='left', padx=(6, 0))
        attach_tooltip(_cbtn, 'Generate / manage Servitor (OAST) domains — '
                              'opens the Servitor, where §SERV§ payload '
                              'hosts are minted and their callbacks are read.')
        # Same-width "Clear" directly under "Clear positions": empties the active
        # position's wordlist (payload list) only.
        _clr_wl = Btn(gpf, text='Clear wordlist', width=15,
                      command=self._clear_payloads)
        _clr_wl.pack(side='right', padx=2)
        attach_tooltip(_clr_wl, "Clear the selected position's wordlist "
                                '(payload list).')

        pf = tk.Frame(wrap, bg=C['bg'])
        pf.pack(fill='x', pady=(2, 2))
        self.payloads_txt = dual_scrollbars(EditText95(pf, height=5))
        attach_tooltip(self.payloads_txt, 'Payloads for the selected position, one '
                                          'per line; type them or load a wordlist.')

        # ffuf-style match / filter on the responses. Comma lists + ranges
        # ("200,301,400-499"); empty = no constraint. -mc/-ms keep only matches,
        # -fc/-fs exclude. A result is shown only if it passes all set criteria.
        mff = tk.Frame(wrap, bg=C['bg'])
        mff.pack(fill='x', pady=(0, 6))
        tk.Label(mff, text='Match/Filter', bg=C['bg'],
                 font=C['font_b']).pack(side='left', padx=(0, 4))
        self.mc_var = tk.StringVar(); self.ms_var = tk.StringVar()
        self.fc_var = tk.StringVar(); self.fs_var = tk.StringVar()
        for lbl, var in (('-mc', self.mc_var), ('-ms', self.ms_var),
                         ('-fc', self.fc_var), ('-fs', self.fs_var)):
            tk.Label(mff, text=lbl, bg=C['bg'], font=C['font']).pack(side='left', padx=(6, 1))
            _mf_e = Entry95(mff, textvariable=var, width=9)
            _mf_e.pack(side='left')
            attach_tooltip(_mf_e, {
                '-mc': 'Keep only responses with these status codes '
                       '(e.g. 200,301,400-499); blank keeps all.',
                '-ms': 'Keep only responses of these byte sizes (lists/ranges); '
                       'blank keeps all.',
                '-fc': 'Drop responses with these status codes (lists/ranges); '
                       'blank drops none.',
                '-fs': 'Drop responses of these byte sizes (lists/ranges); '
                       'blank drops none.',
            }.get(lbl, ''))
        # Delay (seconds) between requests, far right — overrides the Modes
        # intensity pacing when set; empty falls back to it.
        self.delay_var = tk.StringVar()
        _delay_e = delay_spinbox(mff, self.delay_var, width=7)
        self._delay_e = _delay_e
        _delay_e.pack(side='right')
        attach_tooltip(_delay_e, 'Seconds to wait between requests (decimals allowed, '
                                 '0.5 = half a second); 0 or blank = no wait. '
                                 'Ignored by Parallel modes (they fire together).')
        tk.Label(mff, text='Delay:', bg=C['bg'],
                 font=C['font']).pack(side='right', padx=(12, 2))
        # Copies: how many identical requests a Parallel race test fires when no
        # §FUZZ§ positions are marked. Enabled only in a parallel mode (see
        # _sync_mode_widgets); ignored by the attack modes and by parallel runs
        # that do have positions (those fire one request per lockstep combo).
        self._copies_sb = tk.Spinbox(
            mff, textvariable=self._copies_var, from_=1, to=10000, increment=1,
            width=6, bg=C['window'], fg=C['black'], relief='sunken', bd=2,
            font=C['font'], state='disabled')
        self._copies_sb.pack(side='right')
        attach_tooltip(self._copies_sb, 'Parallel modes only: number of identical '
                                        'copies of the base request to fire together '
                                        'when no §FUZZ§ positions are marked '
                                        '(a race test). Blank means 20. Example: 20')
        tk.Label(mff, text='Copies:', bg=C['bg'],
                 font=C['font']).pack(side='right', padx=(12, 2))

        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x', pady=(0, 6))
        self.start_btn = Btn(bar, text='Start', width=8, command=self._start,
                             bg=C['go_bg'], fg=C['action_fg'])
        self.start_btn.pack(side='left')
        self.stop_btn = Btn(bar, text='Stop', width=8, command=self._stop,
                            bg=C['stop_bg'], fg=C['action_fg'], state='disabled')
        self.stop_btn.pack(side='left', padx=4)
        # Auto-refresh CSRF token (feature #13): default OFF. Now a toggle in the
        # Options ▾ menu rather than a checkbox on the bar.
        self.csrf_var = tk.BooleanVar(value=False)
        # Follow 3xx redirects when sending (default OFF so a redirect shows as
        # its own 302 row); a checkable row in the Options ▾ menu.
        self.follow_redirects_var = tk.BooleanVar(value=False)
        # Options ▾ — Encode/Decode · Sign · Crack · View toggles PLUS the Fuzzer's
        # own result actions (Save in Site Structure / Clear Results) and the CSRF toggle.
        # The request-body save rows are suppressed (body_sides=('response',)).
        self._codec_btn = build_codec_menus(
            bar, lambda: [self.req_txt, self.body_txt, self.res_req_txt,
                          self.res_req_body_txt, self.resp_txt,
                          self.resp_body_txt],
            side='left', show_media=True, body_sides=('response',),
            reset_view=self._reset_view, extra_items=self._fuzz_options_extra)
        # Same Chicago95 loading bar + success/fail indicator the main
        # toolbar uses, so the user can see when the fuzzer is still
        # running and whether the last run finished cleanly.
        self.status_box = StatusBox(bar, size=18)
        self.status_box.pack(side='right', padx=2)
        self.progress = Chicago95Progress(bar, width=150, height=16)
        self.progress.pack(side='right', padx=6)
        # Payload counter, just LEFT of the loading bar — the TOTAL number of
        # payloads this run will send (0 by default, set from `total` when a run
        # starts). Right-anchored, so it grows leftwards as the number climbs.
        self._count_var = tk.StringVar(value='0 payloads')
        tk.Label(bar, textvariable=self._count_var, bg=C['bg'], font=C['font'],
                 anchor='e').pack(side='right', padx=(6, 0))

        # ── Bottom: the Results table (left half) and the selected result's sent
        #    Request / Response tabs (right half). The two halves split the width
        #    50/50 (equal, uniform grid columns) and EXPAND to take the vertical
        #    slack freed by the now side-by-side template above. ──
        bottom = tk.Frame(wrap, bg=C['bg'])
        bottom.pack(fill='both', expand=True)
        bottom.rowconfigure(0, weight=1)
        bottom.columnconfigure(0, weight=1, uniform='half')
        bottom.columnconfigure(1, weight=1, uniform='half')

        lf = tk.Frame(bottom, bg=C['bg'])
        lf.grid(row=0, column=0, sticky='nsew', padx=(0, 3))
        tk.Label(lf, text='Results', bg=C['bg'],
                 font=C['font_b']).pack(anchor='w')
        lwrap = tk.Frame(lf, bg=C['bg'])
        lwrap.pack(fill='both', expand=True, pady=(2, 0))
        # Results table — same style as the History popup's table: a Treeview with
        # always-visible vertical + horizontal scrollbars on a grid. The #/Status/
        # Req. Size/Resp. Size/Time columns are FIXED (never resize); Payload ALWAYS
        # soaks up the remaining width. ttk's own `stretch` distributes space
        # unreliably, so every column is stretch=False and _fit_payload_col (bound
        # to <Configure>) sets Payload's width to exactly what's left on each resize.
        # Req. Size / Resp. Size: request- and response-BODY byte sizes, in the same
        # order and measured the same way as the History popup's columns.
        # Time (ms): how long the response took — the signal for time-based blind
        # injection (e.g. SLEEP()/pg_sleep() payloads), sortable like the others.
        self._RES_COLS = (('num', '#', 54), ('status', 'Status', 70),
                          ('req_size', 'Req. Size', 84),
                          ('resp_size', 'Resp. Size', 90),
                          ('req_hdr', 'Req. Hdr', 84),
                          ('resp_hdr', 'Resp. Hdr', 90),
                          ('time', 'Time (ms)', 100),
                          ('payload', 'Payload', 440))
        self._PAY_MIN = 160    # Payload never narrower than this (then hsb scrolls)
        cols = tuple(c[0] for c in self._RES_COLS)
        # Sunken frame around the table (the ttk field border is removed app-wide
        # to kill the click/focus ring); scrollbars stay in lwrap around it.
        _rbox = tk.Frame(lwrap, relief='sunken', bd=2, bg=C['window'])
        _rbox.grid(row=0, column=0, sticky='nsew')
        _rbox.rowconfigure(0, weight=1)
        _rbox.columnconfigure(0, weight=1)
        # 'extended' so two rows can be picked (Ctrl-click) for Compare, exactly
        # like the History popup's table.
        self.results_tv = ttk.Treeview(_rbox, columns=cols, show='headings',
                                       selectmode='extended')
        for cid, txt, w in self._RES_COLS:
            self.results_tv.heading(cid, text=txt,
                                    command=lambda c=cid: self._on_result_sort(c))
            if cid == 'payload':
                self.results_tv.column(cid, width=w, minwidth=self._PAY_MIN,
                                       anchor='center', stretch=False)
            else:
                self.results_tv.column(cid, width=w, minwidth=w, stretch=False,
                                       anchor='e')
        # The fixed columns are at least wide enough for their title + sort mark
        # in the active style's heading font (refit on a style switch); Payload
        # gives up the difference.
        self._fit_sort_cols()
        self.results_tv._on_style = self._fit_sort_cols
        self.results_tv.bind('<Configure>', self._fit_payload_col, add='+')
        rvsb = tk.Scrollbar(lwrap, orient='vertical',
                            command=self.results_tv.yview)
        rhsb = tk.Scrollbar(lwrap, orient='horizontal',
                            command=self.results_tv.xview)
        self.results_tv.config(yscrollcommand=rvsb.set, xscrollcommand=rhsb.set)
        self.results_tv.grid(row=0, column=0, sticky='nsew')
        rvsb.grid(row=0, column=1, sticky='ns')
        rhsb.grid(row=1, column=0, sticky='ew')
        lwrap.rowconfigure(0, weight=1)
        lwrap.columnconfigure(0, weight=1)
        self.results_tv.bind('<<TreeviewSelect>>', self._on_select)
        # Esc clears the selection AND the req/resp boxes (like the Node Inspector)
        bind_escape_deselect(self.results_tv, on_clear=self._clear_result_views)

        rrf = tk.Frame(bottom, bg=C['bg'])
        rrf.grid(row=0, column=1, sticky='nsew', padx=(3, 0))
        # Selected result's sent Request + its Response, split across two tabs,
        # each with Headers on top and Body below (a horizontal sash between them).
        sel_nb = ttk.Notebook(rrf)
        _treq = tk.Frame(sel_nb, bg=C['bg'])
        sel_nb.add(_treq, text='Request')
        _rqc, self.res_req_txt, self.res_req_body_txt = _build_hdr_body_split(
            _treq, 'Headers', 'Body', editable=False, orient='vertical')
        _rqc.pack(fill='both', expand=True, padx=4, pady=4)
        _tresp = tk.Frame(sel_nb, bg=C['bg'])
        sel_nb.add(_tresp, text='Response')
        _rsc, self.resp_txt, self.resp_body_txt = _build_hdr_body_split(
            _tresp, 'Headers', 'Body', editable=False, media=True,
            orient='vertical')
        _rsc.pack(fill='both', expand=True, padx=4, pady=4)
        sel_nb.pack(fill='both', expand=True)
        # Reset view re-centres the fuzzed-request split (top) AND both result
        # tabs' splits (bottom).
        self._view_conts = [self._tpl_cont, _rqc, _rsc]
        # 'Search all' raises the tab holding the current match.
        _req_boxes = {self.res_req_txt, self.res_req_body_txt}
        self._sel_reveal = lambda box: sel_nb.select(
            _treq if box in _req_boxes else _tresp)
        # Options ▾ ▸ Search, on the clicked widget. A box: Search is that box,
        # Search all its group (the input's headers + body, or the selected
        # result's four boxes). The wordlist: itself. The results table: Search
        # looks inside the selected result(s), Search all inside every result
        # (sent request + response; each hit selects its row and is shown in
        # the result boxes, raising their tab).
        self._sel_text_ctl = TextSearchController(
            lambda: [self.res_req_txt, self.res_req_body_txt,
                     self.resp_txt, self.resp_body_txt],
            reveal=self._sel_reveal)
        self.search_hub = SearchHub(
            self,
            groups=[lambda: [self.req_txt, self.body_txt],
                    lambda: [self.res_req_txt, self.res_req_body_txt,
                             self.resp_txt, self.resp_body_txt]],
            tables={self.results_tv: tree_rows_spec(
                self.results_tv, text=self._result_haystack,
                load=lambda _iid: self._on_select(None),
                text_ctl=self._sel_text_ctl)},
            reveal=self._sel_reveal)

        head, body = split_req_body(InfoPanel._fmt_request(node))
        self.req_txt.set_content(head)
        # Exact bytes. Markers inserted into a pretty-printed display are mapped
        # back onto the original layout (body_source_text), so the template —
        # and every request — keeps the original body text around them.
        raw, hdrs, _text = node_body(node, 'req')
        fill_body(self.body_txt, raw, hdrs, text=body)
        # Pick up any positions already present in the prefilled request.
        self._refresh_positions()
        # Keep the position dropdown in sync with what's typed/pasted live: a
        # §FUZZn§ marker entered anywhere in the Headers or Body input appears
        # in the FUZZn ▾ selector at once, ready to load a wordlist / edit, with
        # no button press needed (the same for the Sign boxes, bound in
        # _open_sign). Debounced so bursts rescan once.
        for _w in (self.req_txt, self.body_txt):
            self._bind_pos_refresh(_w)

        self.update_idletasks()
        px = parent.winfo_rootx() + parent.winfo_width() // 2 - 540
        py = parent.winfo_rooty() + parent.winfo_height() // 2 - 400
        self.geometry(f'1080x860+{max(px, 0)}+{max(py, 0)}')
        # Minimum: half the usable width by the full usable height of its
        # monitor (less the panels and this window's measured title bar and
        # borders; kept per monitor as the window moves), so the control rows /
        # results never clip AND the window manager can still maximize it or
        # tile it to a screen half.
        track_monitor_minsize(self, lambda m: half_width_full_height(m, self))
        # Right-click anywhere in the Fuzzer opens the same Options menu.
        bind_rightclick_menu(self, self._codec_btn.open_menu)

    # ── results table ────────────────────────────────────────────────
    def _on_result_sort(self, col):
        """Cycle a results column's sort on heading click: none → asc → desc →
        none. Several columns can be ordered at once (mirrors the History
        table): a column joins at the lowest priority, so the first one clicked
        is the primary key and the next ones break its ties."""
        for i, (c, d) in enumerate(self._res_sorts):
            if c == col:
                if d > 0:
                    self._res_sorts[i] = (col, -1)
                else:
                    del self._res_sorts[i]
                break
        else:
            self._res_sorts.append((col, 1))
        self._apply_result_sort()

    def _apply_result_sort(self):
        """Reorder the results rows per the active sorts (in place; iids — the
        results indices — are preserved, so selection still maps correctly)."""
        tv = self.results_tv
        items = list(tv.get_children(''))

        def num_key(iid):
            try:
                return int(iid)
            except ValueError:
                return 0
        order = sorted(items, key=num_key)          # insertion order first

        def col_key(col):
            numeric = col in ('num', 'status', 'req_size', 'resp_size',
                              'req_hdr', 'resp_hdr', 'time')

            def key(iid):
                v = tv.set(iid, col)
                if numeric:
                    try:
                        return (0, float(v))
                    except (TypeError, ValueError):
                        return (1, 0.0)
                return (0, str(v or '').lower())
            return key
        # Stable sorts, lowest priority first: each keeps the previous order
        # among its ties.
        for col, d in reversed(self._res_sorts):
            order = sorted(order, key=col_key(col), reverse=(d < 0))
        for i, iid in enumerate(order):
            tv.move(iid, '', i)
        rank = {c: (i + 1, d) for i, (c, d) in enumerate(self._res_sorts)}
        multi = len(self._res_sorts) > 1
        for cid, txt, _w in self._RES_COLS:
            mark = ''
            if cid in rank:
                n, d = rank[cid]
                mark = (' ▲' if d > 0 else ' ▼') + (str(n) if multi else '')
            tv.heading(cid, text=txt + mark)

    def _fit_sort_cols(self):
        """Size #/Status/Req. Size/Resp. Size/Time for their title + sort mark."""
        tv = self.results_tv
        for cid, txt, w in self._RES_COLS:
            if cid != 'payload':
                need = sort_heading_width(tv, txt, w)
                tv.column(cid, width=need, minwidth=need)
        self._fit_payload_col()

    def _fit_payload_col(self, _e=None):
        """Keep #/Status/Req. Size/Resp. Size/Time at their fixed widths and let
        Payload take all the remaining pane width (never below _PAY_MIN). Bound to the table's
        <Configure>, so Payload fills the pane exactly on every resize."""
        tv = self.results_tv
        total = tv.winfo_width()
        if total <= 1:                 # not realised yet
            return
        fixed = sum(int(tv.column(cid, 'width'))
                    for cid, _t, _w in self._RES_COLS if cid != 'payload')
        avail = max(self._PAY_MIN, total - fixed - 2)   # -2: cell border slack
        if tv.column('payload', 'width') != avail:
            tv.column('payload', width=avail)

    def _clear_result_rows(self):
        """Remove every row from the results table (headings stay)."""
        self.results_tv.delete(*self.results_tv.get_children())

    def _result_haystack(self, iid):
        """A result row's searchable text: its sent request + response."""
        try:
            r = self.results[int(iid)]
        except (ValueError, IndexError, TypeError):
            return ''
        return '%s\n%s' % (r[4] or '', r[3] or '')

    def _selected_result_idx(self):
        """The results-list index of the selected table row, or None."""
        sel = self.results_tv.selection()
        if not sel:
            return None
        try:
            return int(sel[0])
        except (ValueError, TypeError):
            return None

    def _clear_results(self):
        """Clear the results table, request/response panes and selection."""
        self.results = []
        self._result_media = {}
        if hasattr(self, '_count_var'):
            self._count_var.set('0 payloads')
        self._clear_result_rows()
        _set_split(self.res_req_txt, self.res_req_body_txt, '')
        set_media_bytes(self.resp_body_txt, None)
        _set_split(self.resp_txt, self.resp_body_txt, '')

    def _reset_view(self):
        """Options ▾ ▸ Reset view — re-centre the fuzzed-request split (top) and
        both result tabs' splits (bottom)."""
        _reset_view_conts(getattr(self, '_view_conts', ()))

    def _fuzz_options_extra(self):
        """Extra Options ▾ rows for the Fuzzer: Clear Results (Manage), Save in
        Site Structure (Save) — moved off the button bar — and the Auto-refresh
        CSRF toggle (moved off the bar as a checkable row, under Request)."""
        rows = [(divider('Manage'), None),
                ('Clear Results', self._clear_results),
                (divider('Save'), None),
                ('Save in Site Structure', self._save_selected),
                (divider('Request'), None)]
        rows += mark_rows([('csrf', 'Auto-refresh CSRF')],
                          lambda _k: self.csrf_var.get(),
                          lambda _k: self._toggle_csrf())
        rows += mark_rows([('follow', 'Follow redirects')],
                          lambda _k: self.follow_redirects_var.get(),
                          lambda _k: self._toggle_follow())
        # Compare (same as the History popup): select two result rows (Ctrl-click
        # the second), then diff their requests or responses.
        rows.append((divider('Compare'), None))
        rows.append(('Compare Requests', lambda: self._compare_results('request')))
        rows.append(('Compare Responses', lambda: self._compare_results('response')))
        # View ▸ Columns ▸ — pick which results columns show (merged into the
        # View section that build_codec_menus adds).
        rows.append((divider('View'), None))
        rows += column_menu_rows(
            self.results_tv, [(c, l) for c, l, _w in self._RES_COLS],
            self._hidden_cols, reopen=self._codec_btn.open_menu)
        return rows + self.search_hub.rows()

    def _selected_result_indices(self):
        """The results-list indices of all selected rows (0, 1 or 2+), in the
        tree's selection order."""
        out = []
        for iid in self.results_tv.selection():
            try:
                i = int(iid)
            except (ValueError, TypeError):
                continue
            if 0 <= i < len(self.results):
                out.append(i)
        return out

    def _result_diff_record(self, idx):
        """A HistoryDiffDialog record for result `idx` (shown payload, sent
        request and captured response)."""
        shown, _status, _length, raw_resp, raw_req = self.results[idx]
        base = self.node.req_url or self.node.url
        return make_diff_record('%s' % (shown or idx), raw_req, raw_resp, base)

    def _compare_results(self, which):
        """Diff the two selected results' requests or responses, like History."""
        idxs = self._selected_result_indices()
        if len(idxs) != 2:
            warn_unavailable(self, 'Compare',
                             'Select exactly two result rows to compare '
                             '(Ctrl-click the second).\n'
                             'Currently selected: %d.' % len(idxs))
            return
        HistoryDiffDialog(self, self._result_diff_record(idxs[0]),
                          self._result_diff_record(idxs[1]), which)

    def _toggle_csrf(self):
        """Flip the Auto-refresh CSRF toggle and reopen the menu (mark refreshes)."""
        self.csrf_var.set(not self.csrf_var.get())
        self._codec_btn.open_menu()

    def _toggle_follow(self):
        """Flip the Follow-redirects toggle and reopen the menu (mark refreshes)."""
        self.follow_redirects_var.set(not self.follow_redirects_var.get())
        self._codec_btn.open_menu()

    # ── signing mode ─────────────────────────────────────────────────
    def _open_sign(self):
        """Main 'Signing mode' button: show the Signing editor and enable signing;
        if the editor is already open, turn signing OFF and hide it (the toggle).
        Closing the editor with Set / X / Esc instead keeps signing on, so the main
        Fuzzer keeps using the configured positions / header / payload / secret."""
        shown = (self._sign_win is not None and self._sign_win.winfo_exists()
                 and self._sign_win.state() != 'withdrawn')
        if shown:
            self.sign_enabled.set(False)
            try:
                self._sign_win.withdraw()
            except tk.TclError:
                pass
            self._refresh_positions()
            return
        self.sign_enabled.set(True)
        self._ensure_sign_win()
        try:
            self._sign_win.deiconify()
            self._sign_win.lift()
        except tk.TclError:
            pass
        self._refresh_positions()

    def _hide_sign_win(self):
        """Close (X / Esc) just HIDES the Signing window — signing stays active and
        the main Fuzzer keeps using the configured positions / header / payload /
        secret. Toggle signing off with the main 'Signing mode' button."""
        if self._sign_win is not None:
            try:
                self._sign_win.withdraw()
            except tk.TclError:
                pass

    def _sign_set(self):
        """'Set' in the Signing window: apply + collapse the editor; signing stays
        on, so the main Fuzzer uses these settings even with the window closed."""
        self.sign_enabled.set(True)
        self._refresh_positions()
        if self._sign_win is not None:
            try:
                self._sign_win.withdraw()
            except tk.TclError:
                pass

    def _ensure_sign_win(self):
        """Build the companion Signing window once (reused on later opens)."""
        if self._sign_win is not None and self._sign_win.winfo_exists():
            return
        win = tk.Toplevel(self, bg=C['bg'])
        win.title('Fuzzer — Signing')
        win.protocol('WM_DELETE_WINDOW', self._hide_sign_win)
        win.bind('<Escape>', lambda _e: self._hide_sign_win())
        wrap = tk.Frame(win, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=8)
        self._sign_h = build_sign_inputs(
            wrap, self._sign_inputs, self._sign_groups,
            on_category=self._sign_on_category, on_alg=self._sign_on_alg,
            with_signature=True, with_generate=True, with_wordlist=True,
            wordlist_cmd=self._sign_load_secret_wordlist,
            generate_cmd=self._sign_gen)
        self._sign_cat = self._sign_h['cat_var'].get()
        self._sign_alg = self._sign_h['alg_var'].get()
        self._sign_kind = _sign_spec(self._sign_cat, self._sign_alg)[0]
        # Track the last-focused Sign box so 'Insert position' targets it even
        # after the button steals focus.
        for k in ('header', 'payload', 'msg', 'components', 'pem', 'signature',
                  'secret', 'keyid', 'created', 'siglabel'):
            w = self._sign_inputs.get(k)
            if w is not None:
                w.bind('<FocusIn>',
                       lambda _e, w=w: setattr(self, '_last_sign_editor', w),
                       add='+')
                # A §FUZZn§ marker typed/pasted into a Sign box registers as a
                # position too (see _marker_scan_text), so keep the dropdown live
                # there as well.
                self._bind_pos_refresh(w)
        self._last_sign_editor = self._sign_inputs.get('payload')
        btnrow = tk.Frame(wrap, bg=C['bg'])
        btnrow.pack(fill='x', pady=(6, 0))
        Btn(btnrow, text='  Set  ', command=self._sign_set,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='left')
        Btn(btnrow, text='Insert §FUZZ§',
            command=self._insert_sign_position).pack(side='right')
        self._sign_win = win
        self._sign_sync()
        win.update_idletasks()
        try:
            win.geometry('+%d+%d' % (self.winfo_rootx() + 60,
                                     self.winfo_rooty() + 60))
        except tk.TclError:
            pass
        # Non-resizable, sized to its content (same as the Sign popup).
        lock_popup_size(win)

    def _sign_on_category(self):
        """Method dropdown changed: reset the algorithm list + grey inapplicable
        boxes (mirrors _SignDialog._on_category, shared greying logic)."""
        self._sign_cat = self._sign_h['cat_var'].get()
        self._sign_alg = dict(_SIGN_CATEGORIES)[self._sign_cat][0]
        self._sign_h['alg_var'].set(self._sign_alg)
        fill_dropdown(self._sign_h['alg_mb'],
                      dict(_SIGN_CATEGORIES)[self._sign_cat])
        self._sign_kind = _sign_spec(self._sign_cat, self._sign_alg)[0]
        self._sign_sync()

    def _sign_on_alg(self, v):
        """Algorithm dropdown changed."""
        self._sign_alg = v
        self._sign_h['alg_var'].set(v)
        self._sign_kind = _sign_spec(self._sign_cat, self._sign_alg)[0]
        self._sign_sync()

    def _sign_sync(self):
        """Grey the Sign boxes the current method doesn't use (shared rules)."""
        act = sign_active_groups(self._sign_cat, self._sign_kind)
        for name, widgets in self._sign_groups.items():
            on = act.get(name, True)
            for w in widgets:
                try:
                    w.config(state='normal' if on else 'disabled')
                except tk.TclError:
                    pass

    def _sign_gen(self):
        """Generate a keypair into the PEM box (asymmetric methods)."""
        if not _HAVE_CRYPTO:
            messagebox.showerror('cryptography required',
                                 'Install the cryptography package to sign with '
                                 'asymmetric algorithms.')
            return
        try:
            key = sign_generate_key(self._sign_kind)
        except Exception as e:
            messagebox.showerror('Key generation failed', str(e))
            return
        w = self._sign_inputs.get('pem')
        try:
            w.config(state='normal')
            w.delete('1.0', 'end')
            w.insert('1.0', sign_private_pem(key))
            text_home(w)
        except tk.TclError:
            pass
        jwk = sign_public_jwk(key, self._sign_kind)
        if self._sign_cat == 'DPoP':
            hw = self._sign_inputs.get('header')
            try:
                hdr = json.loads(hw.get('1.0', 'end-1c'))
            except Exception:
                hdr = {'typ': 'dpop+jwt', 'alg': self._sign_alg}
            hdr['jwk'] = jwk
            try:
                hw.delete('1.0', 'end')
                hw.insert('1.0', json.dumps(hdr, indent=2))
                text_home(hw)
            except tk.TclError:
                pass
        messagebox.showinfo(
            'Keypair generated',
            'Private key written to the PEM box.\n\n# Public key:\n'
            + sign_public_pem(key) + '\n# Public JWK:\n' + json.dumps(jwk, indent=2))

    def _sign_positions(self):
        """Sorted unique §SIGNn§ numbers present in the request template."""
        return sorted({int(m.group(1))
                       for m in self._SIGN_RE.finditer(self._template())})

    def _insert_sign_marker(self):
        """Drop the next free numbered §SIGNn§ placeholder at the caret in the
        request headers box (the main Fuzzer's 'Insert §SIGN§' button). Always
        numbered — a bare §SIGN§ is never inserted."""
        used = set(self._sign_positions())
        n = 1
        while n in used:
            n += 1
        marker = '§SIGN%d§' % n
        editor = self._active_editor()
        if editor not in (self.req_txt, self.body_txt):
            editor = self.req_txt
        try:
            editor.insert(editor.index('insert'), marker)
        except tk.TclError:
            editor.insert('end', marker)

    def _servitor_positions(self):
        """Sorted unique §SERVn§ numbers present in the request template."""
        return sorted({int(m.group(1))
                       for m in self._SERVITOR_RE.finditer(self._template())})

    def _insert_servitor_marker(self):
        """Drop the next free numbered §SERVn§ placeholder at the caret (the
        'Insert §SERV§' button). Each send mints a fresh OAST host here."""
        used = set(self._servitor_positions())
        n = 1
        while n in used:
            n += 1
        marker = '§SERV%d§' % n
        editor = self._active_editor()
        if editor not in (self.req_txt, self.body_txt):
            editor = self.req_txt
        try:
            editor.insert(editor.index('insert'), marker)
        except tk.TclError:
            editor.insert('end', marker)

    def _gen_servitor_domains(self):
        """Open the Servitor (OAST) popup to create/manage payload domains."""
        open_servitor(self._root())

    def _insert_sign_position(self):
        """Insert the next free §FUZZn§ marker into the last-focused Sign box
        (the Signing window's 'Insert position' button)."""
        editor = self._last_sign_editor or self._sign_inputs.get('payload')
        if editor is None:
            return
        used = set(self._detected_positions(self._marker_scan_text()))
        n = 1
        while n in used:
            n += 1
        marker = '§FUZZ%d§' % n
        try:
            editor.insert(editor.index('insert'), marker)
        except tk.TclError:
            try:
                editor.insert('end', marker)
            except tk.TclError:
                pass
        self._refresh_positions()
        self._select_pos(n)

    def _sign_load_secret_wordlist(self):
        """Secret 'Load Wordlist…' in the Signing window: make the Secret field a
        fuzz position (reusing/creating a §FUZZn§ marker) and load the chosen
        wordlist into that position — so the secrets flow through the normal fuzz
        machinery (modes, pacing, filters) and are actually sent, one token each."""
        sec = self._sign_inputs.get('secret')
        if sec is None:
            return
        try:
            cur = sec.get()
        except tk.TclError:
            cur = ''
        m = self._MARK_RE.search(cur)
        if m:
            n = int(m.group(1)) if m.group(1) else 1
        else:
            used = set(self._detected_positions(self._marker_scan_text()))
            n = 1
            while n in used:
                n += 1
            try:
                sec.delete(0, 'end')
                sec.insert(0, '§FUZZ%d§' % n)
            except tk.TclError:
                pass
        self._refresh_positions()
        self._select_pos(n)
        # Load into the now-active secret position via the shared per-position
        # loader (appends the file's lines to this position's payload list).
        self._load_wordlist()

    def _marker_scan_text(self):
        """Text scanned for §FUZZn§ markers: the request template plus, when
        Signing mode is on, every Sign input box — so a marker in the payload /
        secret / signature registers as a position like one in the request."""
        parts = [self._template()]
        if self.sign_enabled.get() and self._sign_inputs:
            for k in ('header', 'payload', 'msg', 'components', 'secret',
                      'pem', 'signature', 'salt', 'ts'):
                w = self._sign_inputs.get(k)
                if w is None:
                    continue
                try:
                    parts.append(w.get('1.0', 'end-1c'))
                except (tk.TclError, TypeError):
                    try:
                        parts.append(w.get())
                    except Exception:
                        pass
        return '\n'.join(parts)

    def _sign_snapshot(self):
        """Read every Sign field on the Tk thread into a plain dict so the worker
        can build artifacts off-thread (no Tk access from the worker)."""
        gi = self._sign_inputs

        def tx(k):
            w = gi.get(k)
            if w is None:
                return ''
            try:
                return w.get('1.0', 'end-1c')
            except (tk.TclError, TypeError):
                try:
                    return w.get()
                except Exception:
                    return ''

        return {
            'category': self._sign_cat, 'alg': self._sign_alg,
            'kind': self._sign_kind,
            'header': tx('header'), 'payload': tx('payload'),
            'msg': tx('msg'), 'components': tx('components'),
            'keyid': tx('keyid'), 'created': tx('created'),
            'siglabel': tx('siglabel'),
            'outenc': (gi['outenc'].get() if 'outenc' in gi else 'hex'),
            'secret': tx('secret'),
            'secretenc': (gi['secretenc'].get() if 'secretenc' in gi else 'text'),
            'pem': tx('pem'), 'signature': tx('signature'),
            # Flask-cookie options (salt / timestamp are markerable Entries).
            'salt': (gi['salt'].get() if 'salt' in gi else _FLASK_DEFAULT_SALT),
            'keyderiv': (gi['keyderiv'].get() if 'keyderiv' in gi else 'hmac'),
            'ts': (gi['ts'].get() if 'ts' in gi else ''),
        }

    def _on_select(self, _e):
        """Show the selected result's sent request + response, or blank the boxes
        when nothing is selected (e.g. Esc deselects)."""
        i = self._selected_result_idx()
        if i is not None and 0 <= i < len(self.results):
            _set_split(self.res_req_txt, self.res_req_body_txt,
                       self.results[i][4])
            set_media_bytes(self.resp_body_txt, self._result_media.get(i))
            _set_split(self.resp_txt, self.resp_body_txt, self.results[i][3])
            # Re-highlight an open Search popup's hits in the freshly loaded
            # boxes. This only repaints the text tags — it never moves the row
            # selection, so landing on a result here cannot recurse back in.
            hub = getattr(self, 'search_hub', None)
            if hub is not None:
                hub.rehighlight()
        else:
            self._clear_result_views()

    def _clear_result_views(self):
        """Blank the result request/response panes (nothing selected)."""
        _set_split(self.res_req_txt, self.res_req_body_txt, '')
        set_media_bytes(self.resp_body_txt, None)
        _set_split(self.resp_txt, self.resp_body_txt, '')

    @staticmethod
    def _body_sizes(raw_req, raw_resp):
        """(req-header, resp-header, req-body, resp-body) byte sizes for a result
        row — header section and body measured separately, UTF-8, the same way
        the History popup and Node Inspector measure them, so the tables agree."""
        rqh, rqb = http_msg_sizes(raw_req or '')
        rsh, rsb = http_msg_sizes(raw_resp or '')
        return rqh, rsh, rqb, rsb

    def _save_selected(self):
        """Save the selected result (its sent request + captured response) as an
        edited node in the graph, via the on_save callback."""
        if not self.on_save:
            return
        if len(self.results_tv.selection()) > 1:
            messagebox.showinfo(
                'Single result only',
                '"Save in Site Structure" works on one result at a time.\n'
                'Select a single result row first.')
            return
        i = self._selected_result_idx()
        if i is None:
            messagebox.showinfo('No selection', 'Select a result row first.')
            return
        if not (0 <= i < len(self.results)):
            return
        shown, status, length, raw, raw_req = self.results[i]
        base = self.node.req_url or self.node.url
        parsed_req = parse_raw_request(raw_req, base)
        if not parsed_req:
            messagebox.showerror('Save error', 'Could not parse the request.')
            return
        method, url, req_headers, req_body = parsed_req
        parsed_resp = parse_raw_response(raw)
        if parsed_resp:
            rstatus, reason, resp_headers, resp_body = parsed_resp
        else:
            rstatus, reason, resp_headers, resp_body = status, '', {}, raw
        new = SiteNode(url=url, node_type=self.node.node_type,
                       parent_url=self.node.url)
        new.req_method   = method
        new.req_url      = url
        new.req_headers  = dict(req_headers)
        new.req_body     = req_body or ''
        new.headers      = dict(req_headers)
        new.title        = (self.node.title or '') + f' (fuzz: {shown[:40]})'
        new.status_code  = rstatus
        new.content_type = ((resp_headers.get('Content-Type', '') if resp_headers
                             else '') or self.node.content_type)
        new.resp_status  = rstatus
        new.resp_reason  = reason
        new.resp_headers = dict(resp_headers) if resp_headers else {}
        new.resp_body    = resp_body
        new.raw_html     = resp_body
        new.text_content = resp_body
        new.scanned      = True
        new.edited       = True
        self.on_save(new)
        self._status_saved(shown)

    def _status_saved(self, shown):
        """Confirm the result was saved as a node."""
        try:
            messagebox.showinfo('Saved',
                                f'Saved result as a node:\n{shown[:80]}')
        except Exception:
            pass

    # ── fuzz positions ──────────────────────────────────────────────
    _MARK_RE = _FUZZ_MARK_RE        # §FUZZn§ only — bare §FUZZ§ is not a marker
    _SIGN_RE = _SIGN_MARK_RE        # §SIGNn§ only — bare §SIGN§ is not a marker
    _SERVITOR_RE = _SERVITOR_MARK_RE    # §SERVn§ only — bare §SERV§ is not a marker

    @staticmethod
    def _marker_strings(n):
        """Literal marker(s) that map to position `n`. Markers are always numbered
        (§FUZZn§); a bare §FUZZ§ is not recognised."""
        return ['§FUZZ%d§' % n]

    def _template(self):
        """The full raw request to fuzz — the headers editor combined with the
        Body box (markers in either are preserved). The body part is the box's
        unformatted text, joined verbatim (its CRLFs / trailing bytes kept)."""
        body = body_source_text(self.body_txt)
        if not body:
            return self.req_txt.get('1.0', 'end')
        head = self.req_txt.get('1.0', 'end').replace('\r\n', '\n')
        return head.split('\n\n', 1)[0].rstrip('\n') + '\n\n' + body

    def _active_editor(self):
        """The request/body/Sign text editor that currently has focus (request
        editor by default), so 'Insert position' targets where the caret is."""
        w = self.focus_get()
        if w is self.body_txt:
            return self.body_txt
        if w is not None:       # no focus / focus left the app → request editor
            for k in ('header', 'payload', 'msg', 'components', 'pem', 'signature'):
                if w is self._sign_inputs.get(k):
                    return w
        return self.req_txt

    def _detected_positions(self, template):
        """Sorted unique position numbers present in the request template."""
        nums = set()
        for m in self._MARK_RE.finditer(template):
            nums.add(int(m.group(1)))
        return sorted(nums)

    def _position_words(self, n):
        """The payload list for position `n`, parsed from its stored text:
        non-blank lines kept in order, each Null-payloads sentinel
        (FUZZ_NULL_TOKEN) turned into a real empty payload '', and blank lines
        skipped as wordlist noise. Pure — the sequential and parallel runs both
        build their combos from this."""
        return [('' if p == FUZZ_NULL_TOKEN else p)
                for p in self.pos_payloads.get(n, '').splitlines()
                if p == FUZZ_NULL_TOKEN or p.strip()]

    def _save_active(self):
        """Persist the editor's current text into the active position's list."""
        if self.active_pos is not None:
            self.pos_payloads[self.active_pos] = \
                self.payloads_txt.get('1.0', 'end').rstrip('\n')

    def _pos_items(self):
        """(label, command) rows for the position dropdown — one per detected
        §FUZZn§ marker (rebuilt each open)."""
        positions = self._detected_positions(self._marker_scan_text())
        return [('FUZZ%d' % n, (lambda n=n: self._select_pos(n)))
                for n in positions]

    def _mode_items(self):
        """The Modes ▾ dropdown rows — ONE ●/○ radio group spanning the attack
        modes (Sniper / Cluster bomb / Pitchfork) at the top, with no section
        header, and a 'Parallel' section below (Thread pool / Last-byte sync /
        Single-packet). Every row reads the same mode_var, so exactly one mode is
        marked at any time across both groups. Picking reopens so the mark
        updates."""
        out = mark_rows([(m, m) for m in
                         ('Sniper', 'Cluster bomb', 'Pitchfork')],
                        lambda v: self.mode_var.get() == v, self._pick_mode,
                        on='●', off='○')
        out.append((divider('Parallel'), None))
        out += mark_rows([(m, m) for m in
                          ('Thread pool', 'Last-byte sync', 'Single-packet')],
                         lambda v: self.mode_var.get() == v, self._pick_mode,
                         on='●', off='○')
        return out

    def _pick_mode(self, m):
        """Set the mode (attack or parallel) and reopen the menu. One radio group,
        so this deselects whatever was marked before."""
        self.mode_var.set(m)
        self._sync_mode_widgets()
        self.mode_btn.open_menu()

    def _sync_mode_widgets(self):
        """Grey the Delay field for parallel modes (they fire together, so a
        per-request delay has no meaning) and enable the Copies spinbox only
        then (number of identical requests when there are no §FUZZ§ positions)."""
        parallel = self.mode_var.get() in self._PARALLEL_MODES
        try:
            self._delay_e.config(state='disabled' if parallel else 'normal')
            self._copies_sb.config(state='normal' if parallel else 'disabled')
        except (tk.TclError, AttributeError):
            pass

    def _copies_value(self):
        """The Copies spinbox as a positive int (default 20) — how many identical
        copies of the base request a parallel race test fires when no positions
        are marked."""
        try:
            n = int(float(self._copies_var.get()))
        except (ValueError, TypeError):
            n = 20
        return max(1, n)

    @staticmethod
    def _sniper_combos(lists):
        """Sniper attack: fuzz one position at a time. For each position, send one
        request per payload in that position's list while the OTHER positions are
        blanked (their §FUZZ§ markers replaced with ''). Yields one combo per
        request, aligned to `positions`; total = sum of the list lengths."""
        n = len(lists)
        for i, words in enumerate(lists):
            for payload in words:
                combo = [''] * n
                combo[i] = payload
                yield tuple(combo)

    def _bind_pos_refresh(self, widget):
        """Make live edits to `widget` (a request/body/Sign box) re-scan for
        §FUZZn§ markers automatically. Bound to the explicit user-edit events
        (not <<Modified>>, whose flag the hscroll helper already owns) so typing
        or pasting a marker updates the position dropdown on its own."""
        if widget is None:
            return
        for seq in ('<KeyRelease>', '<<Paste>>', '<<Cut>>', '<<Clear>>',
                    '<<Undo>>', '<<Redo>>'):
            try:
                widget.bind(seq, self._schedule_pos_refresh, add='+')
            except tk.TclError:
                pass

    def _schedule_pos_refresh(self, _e=None):
        """Debounce a position rescan: coalesce a burst of keystrokes / a paste
        into one _refresh_positions, run after the edit has landed."""
        try:
            if self._pos_refresh_after is not None:
                self.after_cancel(self._pos_refresh_after)
        except Exception:
            pass
        try:
            self._pos_refresh_after = self.after(120, self._do_pos_refresh)
        except tk.TclError:
            self._pos_refresh_after = None

    def _do_pos_refresh(self):
        """Fire the debounced rescan (guarded against a torn-down window)."""
        self._pos_refresh_after = None
        try:
            self._refresh_positions()
        except tk.TclError:
            pass

    def _refresh_positions(self):
        """Re-scan the request for §FUZZn§ markers and refresh the position
        dropdown, preserving the payload list already typed for each position."""
        self._save_active()
        positions = self._detected_positions(self._marker_scan_text())
        if not positions:
            self.active_pos = None
            _menu_btn_settext(self.pos_btn, 'no positions')
            self.pos_btn.config(state='disabled')
            self.payloads_txt.set_content('')
            return
        self.pos_btn.config(state='normal')
        for n in positions:
            self.pos_payloads.setdefault(n, '')
        nxt = self.active_pos if self.active_pos in positions else positions[0]
        self.active_pos = None
        self._select_pos(nxt)

    def _select_pos(self, n):
        """Switch the payload editor to fuzz position `n`, saving the previously
        edited position's payloads first."""
        if n == self.active_pos:
            return
        self._save_active()
        self.active_pos = n
        self.payloads_txt.set_content(self.pos_payloads.get(n, ''))
        _menu_btn_settext(self.pos_btn, 'FUZZ%d' % n)

    # ── payload helpers ─────────────────────────────────────────────
    def _insert_marker(self):
        """Insert the next free numbered marker at the caret (in whichever of the
        request/body editors has focus) and register it."""
        used = set(self._detected_positions(self._marker_scan_text()))
        n = 1
        while n in used:
            n += 1
        marker = '§FUZZ%d§' % n
        editor = self._active_editor()
        try:
            editor.insert(editor.index('insert'), marker)
        except tk.TclError:
            editor.insert('end', marker)
        self._refresh_positions()
        self._select_pos(n)

    def _clear_positions(self):
        """Remove ALL inserted positions — strip every §FUZZn§ / §SIGNn§ /
        §SERVn§ marker from the request headers and body editors — and drop
        their stored payload lists. The templates keep everything else intact."""
        def _strip(text):
            for rx in (_FUZZ_MARK_RE, _SIGN_MARK_RE, _SERVITOR_MARK_RE):
                text = rx.sub('', text)
            return text
        self.req_txt.set_content(
            _strip(self.req_txt.get('1.0', 'end')).rstrip('\n'))
        body = body_source_text(self.body_txt)
        stripped = _strip(body)
        if stripped != body:            # only disturb the body box if it had markers
            self.body_txt.set_content(stripped)
        self.pos_payloads.clear()
        self.active_pos = None
        self.payloads_txt.set_content('')
        self._refresh_positions()

    def _clear_payloads(self):
        """Clear the payload list (wordlist) for the active position only."""
        self.payloads_txt.set_content('')
        if self.active_pos is not None:
            self.pos_payloads[self.active_pos] = ''

    def _load_wordlist(self):
        """Append a wordlist file's lines to the active position's payloads."""
        if self.active_pos is None:
            messagebox.showinfo(
                'No position',
                'Insert a §FUZZ§ position first, then load a wordlist for it.')
            return
        fn = self.run_child_dialog(
            filedialog.askopenfilename,
            title='Load wordlist for FUZZ%d' % self.active_pos,
            filetypes=[('Text files', '*.txt *.lst *.dict'), ('All files', '*.*')])
        if not fn:
            return
        try:
            with open(fn, 'r', encoding='utf-8', errors='ignore') as f:
                words = f.read()
        except Exception as e:
            messagebox.showerror('Load error', str(e))
            return
        current = self.payloads_txt.get('1.0', 'end').rstrip()
        joined = (current + '\n' + words) if current else words
        self.payloads_txt.set_content(joined)

    # ── payload generators + processors (active position) ───────────
    def _append_payloads(self, lines):
        """Append generated payload `lines` to the active position's list and
        persist them (shared by the generators)."""
        if self.active_pos is None:
            messagebox.showinfo('No position',
                                'Insert a §FUZZ§ position first.')
            return
        current = self.payloads_txt.get('1.0', 'end').rstrip()
        text = '\n'.join(lines)
        self.payloads_txt.set_content((current + '\n' + text) if current
                                      else text)
        self._save_active()

    def _gen_items(self):
        """Generators ▾ rows — each opens a small config dialog for the active
        position (file loading reuses Load Wordlist). Without a position they stay
        clickable and warn."""
        return [
            ('Number range',       lambda: self._open_generator('number')),
            ('IP range',           lambda: self._open_generator('ip')),
            ('Null payloads',      lambda: self._open_generator('null')),
            ('Charset brute-force', lambda: self._open_generator('charset')),
            ('Regex expand',        lambda: self._open_generator('regex')),
            ('CBC bit-flip', lambda: self._open_generator('cbc')),
            ('CBC blind sweep',
             lambda: self._open_generator('cbcsweep')),
        ]

    def _open_generator(self, kind):
        """Open the generator config dialog for `kind`, appending to this pos."""
        if self.active_pos is None:
            messagebox.showinfo('No position',
                                'Insert a §FUZZ§ position first.')
            return
        _FuzzGenDialog(self, kind, self._append_payloads)

    def _proc_items(self):
        """Processors ▾ rows — Encoder, Encrypter and Replacer are root options
        that each open their own popup; the Manage section holds the Chain
        manager (reorder / edit / remove transforms) and the Clear … rows. Every
        row stays clickable and warns when it can't act yet (no §FUZZ§ position,
        nothing to clear)."""
        return [
            ('Encode', self._open_encoder),
            ('Encrypt', self._open_encrypter),
            ('Replace', self._open_replacer),
            (divider('Manage'), None),
            ('Chain manager', self._open_chain_manager),
            ('Clear encodes', self._clear_encoders),
            ('Clear encrypts', self._clear_encrypters),
            ('Clear replaces', self._clear_replacers),
        ]

    # ── encoder / encrypter transform chains (Processors ▾) ───────────
    def _open_encoder(self):
        """Add an Encoder transform to a position (Processors ▾ ▸ Encoder)."""
        self._open_transform('encoder')

    def _open_encrypter(self):
        """Add an Encrypter transform to a position (Processors ▾ ▸ Encrypter)."""
        self._open_transform('encrypter')

    def _open_transform(self, kind):
        """Open the Encoder / Encrypter add popup — pick the position, mode and
        prefix/suffix for ONE new transform. Needs a §FUZZ§ position."""
        positions = self._detected_positions(self._marker_scan_text())
        if not positions:
            warn_unavailable(
                self, 'No position',
                'Insert at least one §FUZZ§ position first, then add its '
                'encoders / encrypters.')
            return
        _FuzzTransformDialog(self, kind, positions, self.pos_chain,
                             self._apply_chain, default_pos=self.active_pos)

    def _open_chain_manager(self):
        """Open the Chain manager (Manage ▸) — reorder / edit / remove the
        transforms set on each position. Needs a §FUZZ§ position."""
        positions = self._detected_positions(self._marker_scan_text())
        if not positions:
            warn_unavailable(
                self, 'No position',
                'Insert at least one §FUZZ§ position first; there is no '
                'transform chain to manage yet.')
            return
        _FuzzChainDialog(self, positions, self.pos_chain, self._apply_chain,
                         default_pos=self.active_pos)

    def _apply_chain(self, chain):
        """Store the per-position transform chain (callback from the Encoder /
        Encrypter add popups and the Chain manager). `chain` is {position ->
        [transform dict, …]} for positions with at least one transform."""
        self.pos_chain = {int(p): [dict(t) for t in c]
                          for p, c in chain.items() if c}

    def _chain_has(self, kind):
        """True when any position carries a transform of `kind`."""
        return any(t.get('kind') == kind
                   for c in self.pos_chain.values() for t in c)

    def _clear_encoders(self):
        """Remove every Encoder transform from all positions (encrypters kept)."""
        self._clear_chain_kind('encoder', 'encoders')

    def _clear_encrypters(self):
        """Remove every Encrypter transform from all positions (encoders kept)."""
        self._clear_chain_kind('encrypter', 'encrypters')

    def _clear_chain_kind(self, kind, label):
        if not self._chain_has(kind):
            warn_unavailable(self, 'No %s' % label,
                             'No %s are set, so there is nothing to clear.'
                             % label)
            return
        trimmed = {p: [t for t in c if t.get('kind') != kind]
                   for p, c in self.pos_chain.items()}
        self.pos_chain = {p: c for p, c in trimmed.items() if c}

    # ── replacer (Processors ▾ → Replacer) ───────────────────────────
    def _open_replacer(self):
        """Open the Set-replacer popup: pick the §FUZZn§ positions (and the
        fixed value for each) to send as a 'replacer' request, plus how often
        (every N fuzzing requests) to slip one in. Needs at least one position."""
        positions = self._detected_positions(self._marker_scan_text())
        if not positions:
            warn_unavailable(
                self, 'No position',
                'Insert at least one §FUZZ§ position first, then set which '
                'positions the replacer fills and how often it is sent.')
            return
        _FuzzReplacerDialog(self, positions, self.replacer_vals,
                            self.replacer_interval, self._apply_replacer)

    def _apply_replacer(self, vals, interval):
        """Store the replacer config chosen in the popup (callback). `vals` is
        {position -> value} for the positions given a value; `interval` is the
        number of fuzzing requests between replacer sends (0 disables it)."""
        self.replacer_vals = dict(vals)
        self.replacer_interval = int(interval)

    def _clear_replacers(self):
        """Clear the replacer config — no more replacer requests will be sent."""
        if not self.replacer_vals and not self.replacer_interval:
            warn_unavailable(self, 'No replacer',
                             'No replacer is set, so there is nothing to clear.')
            return
        self.replacer_vals = {}
        self.replacer_interval = 0

    # ── run / stop ───────────────────────────────────────────────────
    def _start(self):
        """Validate positions/payloads and launch the fuzzing run on a background
        thread, combining the per-position lists per the chosen attack mode."""
        self._save_active()
        template = self._template()
        # Exact body bytes for the run: a body part equal to the box's original
        # text goes out as its original bytes; any other (payload-substituted)
        # body text is converted with the box's binary flag (body_from_text).
        body_src = body_source_text(self.body_txt)
        if not body_src:
            template = template.rstrip()
        body_bin = body_is_binary(self.body_txt)
        tpl_parsed = parse_raw_request(template, self.node.req_url or self.node.url)
        body_wire0 = wire_body(self.body_txt, tpl_parsed[2] if tpl_parsed else {})
        positions = self._detected_positions(self._marker_scan_text())
        sign_on = (self.sign_enabled.get() and bool(self._sign_inputs)
                   and bool(_SIGN_MARK_RE.search(template)))
        if (self.sign_enabled.get() and not _SIGN_MARK_RE.search(template)
                and not self._warned_no_sign):
            self._warned_no_sign = True
            messagebox.showinfo(
                'Signing',
                'Signing mode is on but the request has no §SIGN1§ placeholder, '
                'so nothing will be signed. Use "Insert §SIGN§".')
        parallel = self.mode_var.get() in self._PARALLEL_MODES
        if not positions and not sign_on and not parallel:
            messagebox.showinfo(
                'No position',
                'Mark at least one position with §FUZZ1§.')
            return
        lists = []
        for n in positions:
            words = self._position_words(n)
            if not words:
                messagebox.showinfo(
                    'No payloads',
                    'Position FUZZ%d has no payloads. Select it and add some '
                    '(or load a wordlist).' % n)
                return
            lists.append(words)

        mode = self.mode_var.get()
        if parallel:
            # Parallel race test: one request per lockstep (pitchfork) combo when
            # positions are marked, else N identical copies of the base request.
            if positions:
                total = min(len(w) for w in lists)
                combos = zip(*lists)
            else:
                total = self._copies_value()
                combos = iter([()] * total)
        elif not positions:
            # Signing with no fuzz positions → a single fixed (signed) request.
            total, combos = 1, iter([()])
        elif mode == 'Sniper':
            total = sum(len(w) for w in lists)
            combos = self._sniper_combos(lists)
        elif mode == 'Pitchfork':
            total = min(len(w) for w in lists)
            combos = zip(*lists)
        else:
            total = 1
            for w in lists:
                total *= len(w)
            combos = itertools.product(*lists)
        if total <= 0:
            messagebox.showinfo('No payloads', 'Nothing to send.')
            return
        # Parallel modes fire their whole batch together, so the Delay field does
        # not apply; the attack modes pace solely from it (0 = back-to-back).
        delay = 0.0 if parallel else delay_value(self.delay_var.get())
        # Guard against an accidental combinatorial blow-up / hammering a host.
        if parallel:
            pacing = 'all fired together (Delay ignored for parallel modes)'
        else:
            pacing = ('back-to-back with no rate limit' if not delay
                      else '~%.2gs between requests' % delay)
        if total > 50000 and not self.run_child_dialog(
                messagebox.askyesno,
                'Large run',
                'This will send %d requests (%s mode), %s. Continue?'
                % (total, mode, pacing)):
            return

        self._clear_results()
        # Show the TOTAL number of payloads this run will send (not a running
        # sent-so-far counter); _clear_results reset it to 0 just above.
        self._count_var.set('%d payloads' % total)
        # Fuzz start → Wizard holds a sustained "working" anim (scry/processing/
        # held magic, random); 'fuzzer_done' (in finish()) releases it.
        wizard_react('fuzzer')
        self._running = True
        self._stop_requested = False
        self.start_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.progress.start()
        self.status_box.clear()
        base = self.node.req_url or self.node.url
        # Compile the match/filter criteria once for this run.
        mc = _make_int_matcher(self.mc_var.get())
        ms = _make_int_matcher(self.ms_var.get())
        fc = _make_int_matcher(self.fc_var.get())
        fs = _make_int_matcher(self.fs_var.get())
        # Per-position legacy payload encoding + the per-position transform chain
        # (Processors ▾ → Encoder / Encrypter). Captured now so the worker thread
        # reads a stable copy.
        pos_enc = dict(self.pos_enc)
        pos_chain = {n: [dict(t) for t in self.pos_chain.get(n, ())]
                     for n in positions}
        marker_sets = [self._marker_strings(n) for n in positions]

        def _shown_values(combo):
            """The per-position payload values AS SUBSTITUTED — after the
            encoder/encrypter chain + legacy encode — for the results 'Payload'
            column, so the table shows what actually went on the wire."""
            out = []
            for pos, payload in zip(positions, combo):
                v = fuzz_apply_chain(payload, pos_chain.get(pos, ()))
                out.append(_encode_value(v, pos_enc.get(pos, '')))
            return out
        # Replacer snapshot (Processors ▾ → Replacer) — the fixed value for each
        # chosen position and how many fuzzing requests go between replacer
        # sends. Only positions still marked in the request count. Active only in
        # the sequential (paced) worker: parallel modes fire their whole batch at
        # once, so there is no "between" to slip a replacer into.
        replacer_interval = int(self.replacer_interval or 0)
        replacer_combo = tuple(self.replacer_vals.get(n, '') for n in positions)
        replacer_on = (replacer_interval >= 1
                       and any(n in self.replacer_vals for n in positions))
        # Auto-refresh CSRF toggle — read now so the worker uses a stable value.
        csrf = _csrf_arg(self.csrf_var.get())
        follow = bool(self.follow_redirects_var.get())
        # Signing snapshot — read every Sign field on the main (Tk) thread now so
        # the worker can build artifacts off-thread. None when signing is inactive.
        sign_fields = self._sign_snapshot() if sign_on else None
        # UI updates go through inboxes (no Tk calls on the worker thread).
        inbox, root_inbox = UiInbox.of(self), UiInbox.of(self._root())

        def _sub_combo(idx, combo):
            """Substitute one payload combo into the template exactly as the
            sequential loop does (processors/encode → Servitor mint → Sign),
            returning the full raw request string, or None to skip it (a signing
            error). Shared by the sequential and parallel paths."""
            raw_req = template
            for pos, marks, payload in zip(positions, marker_sets, combo):
                value = fuzz_apply_chain(payload, pos_chain.get(pos, ()))
                value = _encode_value(value, pos_enc.get(pos, ''))
                for mk in marks:
                    raw_req = raw_req.replace(mk, value)
            if _SERVITOR_MARK_RE.search(raw_req):
                try:
                    _ctok, _chost = servitor_server().mint()
                    servitor_register(_ctok, 'Fuzzer #%d: %s'
                                    % (idx, ' | '.join(combo)))
                    raw_req = _SERVITOR_MARK_RE.sub(lambda _m: _chost, raw_req)
                except Exception:
                    pass
            if sign_fields is not None:
                try:
                    raw_req = _sign_request(raw_req, combo, sign_fields,
                                            positions, marker_sets,
                                            pos_chain, pos_enc)
                except Exception:
                    return None
            return raw_req

        def _finish(sent_any, errors):
            """Reset the run UI and set the success/fail badge (both paths)."""
            def finish():
                self._running = False
                self.start_btn.config(state='normal')
                self.stop_btn.config(state='disabled')
                self.progress.reset()
                if self._stop_requested or (not sent_any and errors):
                    self.status_box.fail()
                    if not sent_any and errors:
                        log_event('✖ Fuzzer: all %d request(s) failed to send '
                                  '(none reached the target).' % errors)
                elif sent_any:
                    self.status_box.success()
                else:
                    self.status_box.clear()
            root_inbox.post(lambda: wizard_react('fuzzer_done'))
            inbox.post(finish)

        def _emit(idx, shown, raw_req, r, raw):
            """Filter one (request, response) result and, if it passes, append a
            row to the table through the inbox. Returns True if the request
            landed (r is not None). Shared by both paths."""
            status = r.status_code if r is not None else 0
            length = len(r.text) if r is not None else 0
            if not _passes_filters(status, length, mc, ms, fc, fs):
                return r is not None
            entry = (shown, status, length, raw, raw_req)
            ridx = len(self.results)
            if r is not None:
                mb = media_record_fields(r.headers.get('Content-Type', ''),
                                         r.content).get('resp_bytes')
                if mb:
                    self._result_media[ridx] = mb
            self.results.append(entry)
            rqh, rsh, rqln, rsln = self._body_sizes(raw_req, raw)

            def add(ridx=ridx, i=idx, p=shown, s=status, rln=rqln, sln=rsln,
                    rqh=rqh, rsh=rsh,
                    ms=fmt_ms(response_time_ms(r)), rq=raw_req, rr=r, rt=raw):
                follow_b = tree_at_bottom(self.results_tv)
                self.results_tv.insert('', 'end', iid=str(ridx),
                                       values=(i, s, rln, sln, rqh, rsh, ms,
                                               p[:200]))
                if follow_b:
                    self.results_tv.yview_moveto(1.0)
                record_history(rq, base, rr, rt, 'fuzzer')
            inbox.post(add)
            return r is not None

        def parallel_worker():
            """Build every substituted request up front, fire the whole batch at
            once through the backend's send_parallel() engine, then feed the
            results (in input order) into the table via the shared _emit path."""
            reqs, shown_list = [], []
            for idx, combo in enumerate(combos, 1):
                raw_req = _sub_combo(idx, combo)
                if raw_req is None:          # signing error → skip this one
                    continue
                reqs.append(raw_req)
                shown_list.append(' | '.join(_shown_values(combo)))
            pmode = self._PARALLEL_MODES[mode]
            try:
                pairs = send_parallel(reqs, base, pmode, timeout=15.0,
                                      csrf=csrf, auth=None,
                                      follow_redirects=follow)
            except Exception as exc:
                root_inbox.post(lambda exc=exc: log_event(
                    '✖ Fuzzer parallel send failed: %s' % exc))
                _finish(False, len(reqs))
                return
            sent_any, errors = False, 0
            for i, (r, raw) in enumerate(pairs, 1):
                if inbox.closed:
                    break
                shown = shown_list[i - 1] if i - 1 < len(shown_list) else ''
                raw_req = reqs[i - 1] if i - 1 < len(reqs) else ''
                landed = _emit(i, shown, raw_req, r, raw)
                if landed:
                    sent_any = True
                else:
                    errors += 1
            _finish(sent_any, errors)

        if parallel:
            threading.Thread(target=parallel_worker, daemon=True).start()
            return

        def _send_replacer(after_idx):
            """Send one 'replacer' request between the fuzzing payloads: the
            chosen positions filled with their set values (processed / encoded /
            signed exactly like a payload), the rest blanked. Shown in the
            results tagged ↻ so the counter-resetting login is visible. Used to
            defeat brute-force lockouts that reset on a successful login."""
            rreq = _sub_combo(after_idx, replacer_combo)
            if rreq is None:                # signing error → skip this one
                return
            head, sep2, btxt2 = rreq.partition('\n\n')
            if body_src and sep2:
                if btxt2 == body_src:
                    rwire = body_wire0
                else:
                    p = parse_raw_request(rreq, base)
                    rwire = body_from_text(btxt2, body_bin, p[2] if p else {})
                rr, rraw = send_raw_request(head + '\n\n', base, csrf=csrf,
                                            body=rwire, body_binary=body_bin,
                                            follow_redirects=follow)
            else:
                rr, rraw = send_raw_request(rreq, base, csrf=csrf,
                                            follow_redirects=follow)
            shown = '↻ replacer: ' + ' | '.join(
                v for raw, v in zip(replacer_combo, _shown_values(replacer_combo))
                if raw)
            _emit(after_idx, shown, rreq, rr, rraw)

        def worker():
            """Run the fuzzing loop: substitute each payload combo, send the
            request, and append passing results to the table."""
            sent_any = False
            errors = 0
            since_replacer = 0        # fuzzing requests since the last replacer
            for idx, combo in enumerate(combos, 1):
                if not self._running or inbox.closed:      # stopped / closed
                    break
                # Pace per the Delay field; sleep in small slices so Stop stays
                # responsive. Not before the 1st request.
                if delay and idx > 1:
                    end = time.time() + delay
                    while self._running and time.time() < end:
                        time.sleep(min(0.05, max(0.0, end - time.time())))
                    if not self._running:
                        break
                raw_req = template
                for pos, marks, payload in zip(positions, marker_sets, combo):
                    # Transform chain first (encoder/encrypter each payload), then
                    # the legacy per-position encode (normally empty).
                    value = fuzz_apply_chain(payload, pos_chain.get(pos, ()))
                    value = _encode_value(value, pos_enc.get(pos, ''))
                    for mk in marks:
                        raw_req = raw_req.replace(mk, value)
                # Servitor: mint a fresh OAST host per iteration at every
                # §SERVn§ and register the token → this request, so an out-of-
                # band callback correlates back to it in the Servitor popup.
                if _SERVITOR_MARK_RE.search(raw_req):
                    try:
                        _ctok, _chost = servitor_server().mint()
                        servitor_register(_ctok, 'Fuzzer #%d: %s'
                                        % (idx, ' | '.join(combo)))
                        raw_req = _SERVITOR_MARK_RE.sub(lambda _m: _chost, raw_req)
                    except Exception:
                        pass
                # Signing: build the artifact from the Sign fields (positions
                # substituted into them identically) and drop it in at §SIGN§.
                if sign_fields is not None:
                    try:
                        raw_req = _sign_request(raw_req, combo, sign_fields,
                                                positions, marker_sets,
                                                pos_chain, pos_enc)
                    except Exception:
                        errors += 1
                        continue
                head_part, sep, btxt = raw_req.partition('\n\n')
                if body_src and sep:
                    if btxt == body_src:
                        wire = body_wire0
                    else:
                        p = parse_raw_request(raw_req, base)
                        wire = body_from_text(btxt, body_bin, p[2] if p else {})
                    r, raw = send_raw_request(head_part + '\n\n', base,
                                              csrf=csrf, body=wire,
                                              body_binary=body_bin,
                                              follow_redirects=follow)
                else:
                    r, raw = send_raw_request(raw_req, base, csrf=csrf,
                                              follow_redirects=follow)
                status = r.status_code if r is not None else 0
                length = len(r.text) if r is not None else 0
                if r is None:
                    errors += 1
                else:
                    sent_any = True
                # Replacer: every `replacer_interval` fuzzing requests, slip in
                # one fixed replacer request (own valid credentials) so a flawed
                # lockout that resets the failed-attempt / IP-block counter on a
                # successful login never trips. Fires regardless of the filters
                # below (which only gate what the fuzzing rows show).
                if replacer_on and self._running:
                    since_replacer += 1
                    if since_replacer >= replacer_interval:
                        since_replacer = 0
                        _send_replacer(idx)
                # Apply ffuf-style match/filter: only keep/show passing results
                # (an errored request has status 0, which the criteria judge too).
                if not _passes_filters(status, length, mc, ms, fc, fs):
                    continue
                shown = ' | '.join(_shown_values(combo))
                entry = (shown, status, length, raw, raw_req)
                ridx = len(self.results)        # this result's index in self.results
                if r is not None:       # media bodies only (for the media view)
                    mb = media_record_fields(r.headers.get('Content-Type', ''),
                                             r.content).get('resp_bytes')
                    if mb:
                        self._result_media[ridx] = mb
                self.results.append(entry)
                rqh, rsh, rqln, rsln = self._body_sizes(raw_req, raw)

                def add(ridx=ridx, i=idx, p=shown, s=status, rln=rqln, sln=rsln,
                        rqh=rqh, rsh=rsh,
                        ms=fmt_ms(response_time_ms(r)), rq=raw_req, rr=r, rt=raw):
                    """Append one result row to the table (iid = results index) and
                    log the send into the proxy history (tagged 'F'), on the main
                    thread."""
                    # Tail-follow: only auto-scroll to the newest row when the
                    # user is already at the bottom, so scrolling up to analyse
                    # results pauses the follow until they return to the end.
                    follow = tree_at_bottom(self.results_tv)
                    self.results_tv.insert('', 'end', iid=str(ridx),
                                           values=(i, s, rln, sln, rqh, rsh, ms,
                                                   p[:200]))
                    if follow:
                        self.results_tv.yview_moveto(1.0)
                    record_history(rq, base, rr, rt, 'fuzzer')
                inbox.post(add)

            # Release the Wizard's held fuzz animation (a separate window, so
            # signal it even if this dialog was closed mid-run) — through the
            # root's inbox, which outlives the dialog.
            root_inbox.post(lambda: wizard_react('fuzzer_done'))

            def finish(_sent=sent_any, _errs=errors):
                """Reset the run UI and set the success/fail badge."""
                self._running = False
                self.start_btn.config(state='normal')
                self.stop_btn.config(state='disabled')
                self.progress.reset()
                # Fail badge if every request errored OR the user stopped
                # the run early; success if at least one request landed
                # and we weren't interrupted.
                if self._stop_requested or (not _sent and _errs):
                    self.status_box.fail()
                    if not _sent and _errs:
                        log_event('✖ Fuzzer: all %d request(s) failed to send '
                                  '(none reached the target).' % _errs)
                elif _sent:
                    self.status_box.success()
                else:
                    self.status_box.clear()
            inbox.post(finish)

        threading.Thread(target=worker, daemon=True).start()

    def _stop(self):
        """Request the running fuzz to stop after the in-flight request."""
        self._stop_requested = True
        self._running = False


# ─────────────────────────────────────────────
# Console — a browser-F12-style JavaScript console. Pick a Domain (the origin a
# command runs in / targets), type JS, and Send runs it in a headless browser
# that connects DIRECTLY (never through the intercepting proxy, and with no
# HTTPS-Only upgrade), streaming the result + console output — including async
# WebSocket replies — into the output box. So a `new WebSocket("ws://"+
# location.host+"/ws/")` that the proxied browser can't open works here.
# ─────────────────────────────────────────────
def _console_managed_driver_path(browser):
    """Selenium-Manager driver path for `browser`, skipping any stale driver on
    PATH; None lets Selenium resolve normally. Mirrors the scanner's resolver so a
    stale distro geckodriver/chromedriver doesn't shadow the right one."""
    try:
        from selenium.webdriver.common.selenium_manager import SeleniumManager
        out = SeleniumManager().binary_paths(
            ['--browser', browser, '--skip-driver-in-path'])
        path = (out or {}).get('driver_path') or ''
        if path and os.path.isfile(path):
            return path
    except Exception:
        pass
    return None


class ConsoleDialog(ModalToplevel):
    """A browser-style JavaScript console. The URL box sets the page the commands
    run in (so `location.*`, cookies and relative URLs resolve there, and a
    WebSocket to that host connects); you type JS at the prompt in the single
    console box and Enter / Send runs it, echoing the command and its result +
    console output inline — exactly like the browser F12 console. Async output
    (e.g. WebSocket replies) streams in above the live prompt. Non-blocking; the
    headless browser is created lazily on the first run and connects directly (no
    proxy, no HTTPS-Only upgrade), so WebSockets the proxied browser can't open work
    here. An Options ▾ menu offers Encode/Decode · Sign · Crack over the selection
    plus the View toggles."""

    PROMPT = '> '

    # Injected once per loaded page: mirror console.* + errors into a buffer we can
    # read back — synchronously AND asynchronously (e.g. WebSocket onmessage logs).
    _CAPTURE = r"""
      if (!window.__mm_con) {
        window.__mm_con = [];
        var S = function(a){ try { return typeof a==='string'?a:JSON.stringify(a); }
                             catch(e){ return String(a); } };
        ['log','info','warn','error','debug'].forEach(function(fn){
          var orig = console[fn] ? console[fn].bind(console) : function(){};
          console[fn] = function(){
            try { window.__mm_con.push(Array.prototype.map.call(arguments,S).join(' ')); }
            catch(e){}
            try { orig.apply(console, arguments); } catch(e){}
          };
        });
        window.addEventListener('error', function(ev){
          window.__mm_con.push('Uncaught: ' + ev.message); });
        window.addEventListener('unhandledrejection', function(ev){
          window.__mm_con.push('Unhandled rejection: ' + ev.reason); });
      }
    """

    # Run the user's code in GLOBAL scope (indirect eval), so `var`/function
    # declarations persist across sends like the F12 REPL. Returns {logs,result,len}.
    _EXEC = r"""
      var code = arguments[0];
      var mark = window.__mm_con.length;
      var res;
      try { res = (0, eval)(code); }
      catch(e){ window.__mm_con.push('Error: ' + (e && e.stack ? e.stack : e)); }
      var S = function(a){ try { return typeof a==='string'?a:JSON.stringify(a); }
                           catch(e){ return String(a); } };
      var rstr;
      try { rstr = (typeof res==='undefined') ? 'undefined' : S(res); }
      catch(e){ rstr = String(res); }
      return JSON.stringify({logs: window.__mm_con.slice(mark), result: rstr,
                             len: window.__mm_con.length});
    """

    def __init__(self, parent, initial_url=None):
        """Build the console; `initial_url` pre-fills the URL box (the page the
        commands run in) — a node's URL from the Site Structure / Node Inspector, or
        '' when opened from the Proxy panel."""
        super().__init__(parent, modal=False)
        self.title('Console')
        self.configure(bg=C['bg'])
        self._driver = None
        self._loaded_url = None         # URL currently loaded in the browser
        self._con_len = 0               # console-buffer length last read
        self._busy = False
        self._gen = 0                   # bumped per run — cancels a prior async poll
        self._prompt_shown = False
        self._lock = threading.Lock()   # Selenium isn't thread-safe — serialise it
        self._history = []
        self._hist_idx = None
        self._log = []                  # (kind, text) scrollback entries, for re-render
        self._prettify = tk.BooleanVar(value=False)

        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=8)

        # URL row — the page commands run in — with the Options ▾ menu at the right.
        urow = tk.Frame(wrap, bg=C['bg'])
        urow.pack(fill='x', pady=(0, 6))
        tk.Label(urow, text='URL:', bg=C['bg'],
                 font=C['font_b']).pack(side='left', padx=(0, 4))
        # Options ▾ — Encode/Decode · Sign · Crack over the console selection, and a
        # single 'Prettify' toggle under View (the body-view toggles don't apply).
        self._codec_btn = build_codec_menus(
            urow, lambda: [self.con], side='right', show_media=False,
            body_sides=(), extra_items=self._options_view)
        self.url_var = tk.StringVar(value=(initial_url or ''))
        _url_e = Entry95(urow, textvariable=self.url_var)
        _url_e.pack(side='left', fill='x', expand=True, padx=(0, 6))
        attach_tooltip(_url_e, 'URL of the page the commands run in; pre-filled '
                               'from the selected node.')

        # ── ONE unified console box (prompt + input + scrollback) — like a terminal
        #    / the browser console: type at the prompt, Enter runs, and the command
        #    plus its output appear inline; async output (WebSocket replies) streams
        #    in above the live prompt. Scrollback above the prompt is read-only. ──
        cf = tk.Frame(wrap, bg=C['bg'])
        cf.pack(fill='both', expand=True, pady=(0, 6))
        self.con = dual_scrollbars(EditText95(cf, wrap='word', undo=False),
                                   horizontal=False)
        attach_tooltip(self.con, 'Type a JavaScript command at the prompt and press '
                                 'Enter to run it in the loaded page.')
        # Syntax colouring: lex the whole console as JavaScript and paint it with
        # the SAME ZAP palette (SYNTAX_COLORS) the request/response boxes use —
        # keywords blue/bold, strings dark-red, numbers purple, comments green, etc.
        self._syn_painted = set()
        self._syn_job = None
        self.con.bind('<KeyRelease>', lambda _e: self._schedule_highlight(),
                      add='+')
        self.con.bind('<Return>', self._on_return)
        self.con.bind('<Shift-Return>', self._on_shift_return)
        self.con.bind('<Up>', self._on_up)
        self.con.bind('<Down>', self._on_down)
        self.con.bind('<BackSpace>', self._on_backspace)
        self.con.bind('<Key>', self._guard, add='+')

        # Green Send button (same as Enter) + success/fail badge.
        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x')
        self.send_btn = Btn(bar, text='  Send  ', command=self._submit,
                            bg=C['go_bg'], fg=C['action_fg'])
        self.send_btn.pack(side='left')
        self.status_box = StatusBox(bar, size=18)
        self.status_box.pack(side='right', padx=2)

        if not SELENIUM_AVAILABLE:
            self._emit('out', '[console] Selenium is not installed — cannot run '
                       'commands.')
        self._prompt()
        self.con.focus_set()

        self.update_idletasks()
        self.geometry('760x600+%d+%d' % (parent.winfo_rootx() + 110,
                                         parent.winfo_rooty() + 70))
        self.minsize(520, 420)
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        # Opens at the first line / column (the caret stays at the prompt).
        self.after_idle(lambda: text_view_home(self.con))

    # ── prompt / input region ────────────────────────────────────────
    def _prompt(self):
        """Show a fresh '> ' prompt at the end and mark the editable input region."""
        self.con.insert('end-1c', self.PROMPT)
        self.con.mark_set('prompt_start', 'end-1c -%dc' % len(self.PROMPT))
        self.con.mark_gravity('prompt_start', 'right')   # async output inserts here
        self.con.mark_set('input_start', 'end-1c')
        self.con.mark_gravity('input_start', 'left')     # typing stays in the input
        self.con.mark_set('insert', 'end-1c')
        self.con.see('end')
        self._prompt_shown = True

    def _current_input(self):
        try:
            return self.con.get('input_start', 'end-1c')
        except tk.TclError:
            return ''

    def _set_input(self, text):
        """Replace the current input region with `text` (history recall)."""
        try:
            self.con.delete('input_start', 'end-1c')
            self.con.insert('input_start', text)
            self.con.mark_set('insert', 'end-1c')
            self.con.see('end')
        except tk.TclError:
            pass

    # ── key handling ─────────────────────────────────────────────────
    def _on_return(self, _e):
        self._submit()
        return 'break'

    def _on_shift_return(self, _e):
        self.con.insert('insert', '\n')
        self.con.see('insert')
        return 'break'

    def _on_up(self, _e):
        if not self._history:
            return 'break'
        if self._hist_idx is None:
            self._hist_idx = len(self._history) - 1
        else:
            self._hist_idx = max(0, self._hist_idx - 1)
        self._set_input(self._history[self._hist_idx])
        return 'break'

    def _on_down(self, _e):
        if self._hist_idx is None:
            return 'break'
        self._hist_idx += 1
        if self._hist_idx >= len(self._history):
            self._hist_idx = None
            self._set_input('')
        else:
            self._set_input(self._history[self._hist_idx])
        return 'break'

    def _on_backspace(self, _e):
        try:
            if self.con.compare('insert', '<=', 'input_start'):
                return 'break'       # don't eat into the prompt / scrollback
        except tk.TclError:
            pass

    def _guard(self, event):
        """Keep edits inside the current input region (scrollback stays read-only):
        a printable key pressed up in the output jumps the caret back to the end."""
        if event.keysym in (
            'Up', 'Down', 'Left', 'Right', 'Home', 'End', 'Prior', 'Next',
            'Shift_L', 'Shift_R', 'Control_L', 'Control_R', 'Alt_L', 'Alt_R',
            'Escape', 'Return', 'BackSpace') or (event.state & 0x4):
            return
        try:
            if self.con.compare('insert', '<', 'input_start'):
                self.con.mark_set('insert', 'end-1c')
                self.con.see('end')
        except tk.TclError:
            pass

    # ── output / rendering ───────────────────────────────────────────
    def _options_view(self):
        """Extra Options ▾ rows: a single 'Prettify' toggle in a View section
        (replaces the body-view toggles, which a console has no use for)."""
        return [(divider('View'), None)] + mark_rows(
            [('prettify', 'Prettify')],
            lambda _v: self._prettify.get(),
            lambda _v: self._toggle_prettify())

    def _toggle_prettify(self):
        """Flip Prettify and re-render the whole scrollback accordingly."""
        self._prettify.set(not self._prettify.get())
        self._render()
        self._codec_btn.open_menu()

    @staticmethod
    def _prettify_text(text):
        """Pretty-print `text` if it is JSON; otherwise return it unchanged."""
        s = str(text).strip()
        if s[:1] in '{[':
            try:
                return json.dumps(json.loads(s), indent=2, ensure_ascii=False)
            except Exception:
                pass
        return str(text)

    def _format(self, kind, text):
        """Render one scrollback entry: prefix by kind, body prettified when the
        Prettify toggle is on. Always ends in a single newline."""
        body = self._prettify_text(text) if self._prettify.get() else str(text)
        prefix = {'cmd': self.PROMPT, 'result': '=> ',
                  'err': '[error] '}.get(kind, '')
        return prefix + body.rstrip('\n') + '\n'

    def _emit(self, kind, text):
        """Log a scrollback entry and insert it — above the live prompt when one is
        shown (so in-progress input stays at the bottom), else at the end. Only a
        COMMAND is syntax-coloured; output/errors/results stay plain."""
        if text is None:
            return
        self._log.append((kind, text))
        at = 'prompt_start' if self._prompt_shown else 'end-1c'
        try:
            start = self.con.index(at)
            self.con.insert(at, self._format(kind, text))
            if kind == 'cmd':
                body = (self._prettify_text(text) if self._prettify.get()
                        else str(text))
                self._highlight_range('%s+%dc' % (start, len(self.PROMPT)),
                                      body.rstrip('\n'))
            self.con.see('end')
        except tk.TclError:
            pass

    def _render(self):
        """Rebuild the whole console from the log (when Prettify toggles),
        preserving any in-progress input and the prompt."""
        was_prompt = self._prompt_shown
        saved = self._current_input() if was_prompt else ''
        try:
            self.con.delete('1.0', 'end')
        except tk.TclError:
            return
        self._syn_painted = set()        # the tags went with the delete
        self._prompt_shown = False
        for kind, text in self._log:
            start = self.con.index('end-1c')
            self.con.insert('end-1c', self._format(kind, text))
            if kind == 'cmd':
                body = (self._prettify_text(text) if self._prettify.get()
                        else str(text))
                self._highlight_range('%s+%dc' % (start, len(self.PROMPT)),
                                      body.rstrip('\n'))
        if was_prompt:
            self._prompt()
            if saved:
                self.con.insert('insert', saved)
                self._highlight_input()
        self.con.see('end')

    # ── syntax colouring — ONLY the commands / live input, with the same lexer +
    #    palette (SYNTAX_COLORS) as the request/response boxes. Output is left
    #    plain, since it's arbitrary text (prose, flags, error stacks), not code. ──
    def _schedule_highlight(self):
        """Debounced repaint of the live input line (what's being typed)."""
        if self._syn_job is not None:
            try:
                self.con.after_cancel(self._syn_job)
            except Exception:
                pass
        try:
            self._syn_job = self.con.after(120, self._highlight_input)
        except tk.TclError:
            self._syn_job = None

    def _highlight_input(self):
        """Re-paint only the editable input region (the command being typed)."""
        self._syn_job = None
        try:
            start = self.con.index('input_start')
            text = self.con.get('input_start', 'end-1c')
            for name in list(self._syn_painted):
                self.con.tag_remove(name, 'input_start', 'end-1c')
        except tk.TclError:
            return
        self._highlight_range(start, text)

    def _highlight_range(self, start, text):
        """Lex `text` as JavaScript and paint [start, start+len) with SYNTAX_COLORS
        (the same tags/colours/fonts the request & response boxes use)."""
        if not text:
            return
        g = globals()
        spans_fn = g.get('highlight_spans')
        if spans_fn is None:
            return
        colors = g.get('SYNTAX_COLORS') or {}
        synfont = g.get('_syn_font')
        try:
            spans = spans_fn(text, 'js')
        except Exception:
            return
        for tag, a, b in spans:
            if b <= a:
                continue
            name = _SYN_PREFIX + tag
            spec = colors.get(tag) or {}
            cfg = {'foreground': spec.get('foreground', C['black'])}
            if synfont is not None:
                cfg['font'] = synfont(spec.get('font_style'))
            try:
                self.con.tag_configure(name, **cfg)
                self.con.tag_add(name, '%s+%dc' % (start, a), '%s+%dc' % (start, b))
                self.con.tag_lower(name)
                self._syn_painted.add(name)
            except tk.TclError:
                pass

    # ── run ──────────────────────────────────────────────────────────
    def _submit(self):
        """Run the current input line against the URL in the headless browser."""
        if self._busy:
            return
        code = self._current_input()
        # Remove the live prompt+input line; the command is re-added from the log so
        # it renders consistently (and re-prettifies on toggle).
        try:
            self.con.delete('prompt_start', 'end-1c')
        except tk.TclError:
            pass
        self._prompt_shown = False
        if not code.strip():
            self._prompt()
            return
        self._emit('cmd', code)
        if not SELENIUM_AVAILABLE:
            self._emit('out', '[console] Selenium is not installed — cannot run '
                       'commands.')
            self._prompt()
            return
        self._history.append(code)
        self._hist_idx = None
        self._gen += 1
        gen = self._gen
        self._busy = True
        self.send_btn.config(state='disabled')
        self.status_box.clear()
        url = self.url_var.get().strip()
        inbox = UiInbox.of(self)

        def worker():
            try:
                with self._lock:
                    if self._driver is None:
                        inbox.post(lambda: self._emit(
                            'out', '[console] starting headless browser (direct, '
                            'no proxy)…'))
                        self._driver = self._make_driver()
                    target = url or 'about:blank'
                    if self._loaded_url != target:
                        self._driver.get(target)
                        self._loaded_url = target
                    self._driver.execute_script(self._CAPTURE)
                    raw = self._driver.execute_script(self._EXEC, code)
                data = json.loads(raw) if raw else {}
                for line in data.get('logs', []):
                    inbox.post(lambda l=line: self._emit('out', l))
                inbox.post(lambda r=data.get('result', 'undefined'):
                           self._emit('result', r))
                self._con_len = int(data.get('len', 0))
                inbox.post(self.status_box.success)
            except Exception as e:
                inbox.post(lambda e=e: (self._emit('err', str(e)),
                                        self.status_box.fail()))
            finally:
                inbox.post(self._finish)
            self._poll_async(inbox, gen)

        threading.Thread(target=worker, daemon=True).start()

    def _poll_async(self, inbox, gen):
        """Stream NEW console lines (async WebSocket replies etc.) above the prompt
        for a few seconds, extending the window while messages keep arriving. A
        newer run (gen bump) cancels this poll."""
        end = time.time() + 6.0
        while (time.time() < end and not inbox.closed
               and self._driver is not None and gen == self._gen):
            time.sleep(0.4)
            try:
                with self._lock:
                    if self._driver is None:
                        break
                    raw = self._driver.execute_script(
                        'return JSON.stringify(window.__mm_con ? '
                        'window.__mm_con.slice(arguments[0]) : []);', self._con_len)
                new = json.loads(raw) if raw else []
            except Exception:
                break
            if new:
                self._con_len += len(new)
                for line in new:
                    inbox.post(lambda l=line: self._emit('async', l))
                end = time.time() + 6.0

    def _finish(self):
        self._busy = False
        try:
            self.send_btn.config(state='normal')
        except tk.TclError:
            pass
        self._prompt()

    def _make_driver(self):
        """A headless browser that connects DIRECTLY (no proxy) and accepts
        insecure certs — Chrome first, Firefox fallback. A clean Selenium profile
        has no HTTPS-Only mode, so plain ws:// is not upgraded to wss://."""
        try:
            opts = ChromeOptions()
            opts.add_argument('--headless=new')
            opts.add_argument('--no-sandbox')
            opts.add_argument('--disable-dev-shm-usage')
            opts.add_argument('--ignore-certificate-errors')
            opts.set_capability('acceptInsecureCerts', True)
            drv = _console_managed_driver_path('chrome')
            service = ChromeService(executable_path=drv) if drv else None
            d = webdriver.Chrome(options=opts, service=service)
            d.set_page_load_timeout(30)
            return d
        except Exception:
            pass
        opts = FirefoxOptions()
        opts.add_argument('-headless')
        opts.set_capability('acceptInsecureCerts', True)
        drv = _console_managed_driver_path('firefox')
        service = FirefoxService(executable_path=drv) if drv else None
        d = webdriver.Firefox(options=opts, service=service)
        d.set_page_load_timeout(30)
        return d

    def _on_close(self):
        """Quit the browser (in the background so the UI closes instantly)."""
        d, self._driver = self._driver, None
        if d is not None:
            threading.Thread(target=lambda: self._safe_quit(d),
                             daemon=True).start()
        try:
            self.destroy()
        except tk.TclError:
            pass

    @staticmethod
    def _safe_quit(d):
        try:
            d.quit()
        except Exception:
            pass


# ─────────────────────────────────────────────
# AuthDialog — per-host credential prompt for an Auth scan. Pauses the scan
# (the caller blocks on an Event) while the user picks an auth type and enters
# credentials; a read-only preview shows the exact request that will be sent,
# updated live as they type.
# ─────────────────────────────────────────────
class AuthDialog(ModalToplevel):
    """Per-host credential prompt for an Auth scan. Pauses the scan (the caller
    blocks on an Event) while the user picks an auth type and enters credentials;
    a read-only preview shows the exact request that will be sent, updated live
    as they type."""
    # ordered: (type-key, menu label, [(field-key, field-label, secret?), …])
    _TYPES = [
        ('bearer', 'Bearer token',  [('token', 'Bearer token', False)]),
        ('basic',  'HTTP Basic',    [('username', 'Username', False),
                                     ('password', 'Password', True)]),
        ('form',   'Form login',    [('username', 'Username', False),
                                     ('password', 'Password', True)]),
        ('apikey', 'API key',       [('key', 'API key', False),
                                     ('header', 'Header name (default X-API-Key)',
                                      False)]),
        ('header', 'Custom header', [('name', 'Header name', False),
                                     ('value', 'Header value', False)]),
        ('cookie', 'Cookie',        [('cookie', 'Cookie', False)]),
        ('ntlm',   'NTLM (Windows)', [('domain', 'Domain', False),
                                      ('username', 'Username', False),
                                      ('password', 'Password', True)]),
        ('mtls',   'Client cert (mTLS)',
                                     [('cert_path', 'Client cert (PEM)', False),
                                      ('key_path', 'Private key (PEM)', False),
                                      ('key_password', 'Key passphrase', True),
                                      ('ca_path', 'CA bundle (optional)', False)]),
        ('none',   'None (skip)',   []),
    ]

    def __init__(self, parent, node: SiteNode, on_done):
        """Build the auth prompt for `node`'s host. `on_done` is called exactly
        once with the chosen credential dict (or None to skip/continue)."""
        super().__init__(parent, resizable=False)
        self.node = node
        self.on_done = on_done
        self._answered = False
        self._spec = {k: (lbl, fields) for k, lbl, fields in self._TYPES}
        host = _host_only(urlparse(node.url).netloc) or node.url
        self.title(f'Authenticate — {host[:60]}')
        self.configure(bg=C['bg'])

        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=8)

        st = node.resp_status or node.status_code
        tk.Label(wrap, text=f'{host} requires authentication (HTTP {st}). '
                 f'Choose a type and enter credentials:',
                 bg=C['bg'], font=C['font'], wraplength=600, justify='left'
                 ).pack(anchor='w', pady=(0, 6))

        # ── Auth-type dropdown ──
        top = tk.Frame(wrap, bg=C['bg'])
        top.pack(fill='x')
        tk.Label(top, text='Authentication type:', bg=C['bg'],
                 font=C['font_b']).pack(side='left')
        self.type_var = tk.StringVar(value='bearer')        # the key (rest of code)
        labels = [l for _k, l, _f in self._TYPES]
        self._type_label_var = tk.StringVar(value=labels[0])
        self.type_btn = styled_dropdown(top, self._type_label_var, labels,
                                        command=self._pick_type,
                                        width=max(len(l) for l in labels) + 3)
        self.type_btn.pack(side='left', padx=(6, 0))

        # ── Dynamic credential fields ──
        self.fields_frame = tk.Frame(wrap, bg=C['bg'])
        self.fields_frame.pack(fill='x', pady=(8, 4))
        self.field_vars = {}

        # ── Read-only request preview ──
        tk.Label(wrap, text='Request that will be sent:', bg=C['bg'],
                 font=C['font_b']).pack(anchor='w', pady=(6, 2))
        pf = tk.Frame(wrap, bg=C['bg'])
        pf.pack(fill='both', expand=True)
        # Read-only: shown for reference only, rewritten programmatically as the
        # user edits the credential fields (toggled to 'normal' just to update).
        self.preview = dual_scrollbars(EditText95(pf, height=10))
        self.preview.config(state='disabled')

        # ── Buttons ──
        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x', pady=(6, 0))
        Btn(bar, text=' Apply & retry ', command=self._apply,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='left')
        Btn(bar, text=' Skip host ',
            command=lambda: self._finish(None)).pack(side='left', padx=4)
        Btn(bar, text=' Continue unauthenticated ',
            command=lambda: self._finish(None)).pack(side='right', padx=2)

        self.protocol('WM_DELETE_WINDOW', lambda: self._finish(None))
        try:
            self.geometry('660x560')
        except tk.TclError:
            pass
        self._set_type('bearer', 'Bearer token')

    def _pick_type(self, label):
        """Dropdown callback — map the chosen label back to its key."""
        key = next((k for k, l, _f in self._TYPES if l == label), 'bearer')
        self._set_type(key, label)

    def _set_type(self, key, label):
        """Switch the auth type: relabel the dropdown and rebuild the credential
        fields to match, then refresh the request preview."""
        self.type_var.set(key)
        self._type_label_var.set(label)
        _dd_settext(self.type_btn, label)
        for w in self.fields_frame.winfo_children():
            w.destroy()
        self.field_vars = {}
        _lbl, fields = self._spec.get(key, ('', []))
        for row, (fkey, flabel, secret) in enumerate(fields):
            tk.Label(self.fields_frame, text=flabel + ':', bg=C['bg'],
                     font=C['font']).grid(row=row, column=0, sticky='w',
                                          padx=2, pady=2)
            var = tk.StringVar()
            var.trace_add('write', self._update_preview)
            ent = Entry95(self.fields_frame, textvariable=var, width=52,
                          show='*' if secret else '')
            ent.grid(row=row, column=1, sticky='ew', padx=2, pady=2)
            attach_tooltip(ent, 'Credential value sent to this host when you '
                                'Apply & retry.')
            self.field_vars[fkey] = var
        _append_dep_hint(self.fields_frame, key, len(fields))
        self.fields_frame.grid_columnconfigure(1, weight=1)
        self._update_preview()

    def _build_cred(self):
        """Assemble the credential dict from the selected type and field values."""
        cred = {'type': self.type_var.get()}
        for k, var in self.field_vars.items():
            cred[k] = var.get()
        return cred

    def _update_preview(self, *_):
        """Re-render the raw request with the auth applied from current inputs."""
        cred = self._build_cred()
        headers, cookie = scan._auth_mutations(cred)
        method = (self.node.req_method or 'GET')
        url = self.node.req_url or self.node.url
        pu = urlparse(url)
        pathq = (pu.path or '/') + (('?' + pu.query) if pu.query else '')
        out = dict(self.node.req_headers or {})
        out.pop('Host', None)
        for k, v in headers.items():
            out[k] = v
        if cookie:
            ck = next((h for h in out if h.lower() == 'cookie'), None)
            out[ck or 'Cookie'] = f'{out[ck]}; {cookie}' if ck else cookie
        lines = [f'{method} {pathq} HTTP/1.1', f'Host: {pu.netloc}']
        lines += [f'{k}: {v}' for k, v in out.items()]
        text = '\r\n'.join(lines)
        if cred['type'] == 'form':
            text += ('\r\n\r\n[Form login — the username/password are typed into '
                     'the page’s login form in the browser; no header is '
                     'injected into this request.]')
        elif self.node.req_body:
            text += '\r\n\r\n' + self.node.req_body
        self.preview.config(state='normal')
        self.preview.delete('1.0', 'end')
        self.preview.insert('1.0', text)
        text_home(self.preview)
        self.preview.config(state='disabled')

    def _apply(self):
        """Apply & retry: finish with the credential built from the inputs."""
        self._finish(self._build_cred())

    def _finish(self, cred):
        """Deliver the result to on_done exactly once and close the dialog
        (`cred` is None for skip/continue-unauthenticated)."""
        if self._answered:
            return
        self._answered = True
        try:
            self.on_done(cred)
        finally:
            try:
                self.grab_release()
            except tk.TclError:
                pass
            self.destroy()




# ─────────────────────────────────────────────
# _CredentialEditor — a reusable auth-type + dynamic-fields sub-editor, driven by
# the SAME spec AuthDialog uses (AuthDialog._TYPES), so every credential type
# (incl. NTLM / mTLS) is available wherever credentials are entered (context
# auth, per-user creds). get()/set() a credential dict ({'type':…, <fields>}).
# ─────────────────────────────────────────────
class _CredentialEditor(tk.Frame):
    """Auth-type dropdown + the fields for that type; round-trips a credential
    dict via get()/set()."""
    def __init__(self, parent, title='Credentials'):
        super().__init__(parent, bg=C['bg'])
        self._spec = {k: (lbl, fields) for k, lbl, fields in AuthDialog._TYPES}
        self._labels = [lbl for _k, lbl, _f in AuthDialog._TYPES]
        self._label_key = {lbl: k for k, lbl, _f in AuthDialog._TYPES}
        self._key_label = {k: lbl for k, lbl, _f in AuthDialog._TYPES}
        if title:
            tk.Label(self, text=title, bg=C['bg'],
                     font=C['font_b']).pack(anchor='w')
        top = tk.Frame(self, bg=C['bg'])
        top.pack(fill='x', pady=(2, 0))
        tk.Label(top, text='Type:', bg=C['bg'], font=C['font']).pack(side='left')
        self.type_var = tk.StringVar(value='none')
        self._label_var = tk.StringVar(value=self._key_label['none'])
        self.type_btn = styled_dropdown(
            top, self._label_var, self._labels, command=self._pick,
            width=max(len(l) for l in self._labels) + 3)
        self.type_btn.pack(side='left', padx=(6, 0))
        self.fields_frame = tk.Frame(self, bg=C['bg'])
        self.fields_frame.pack(fill='x', pady=(4, 0))
        self.field_vars = {}
        self._build_fields('none')

    def _pick(self, label):
        self._set_type(self._label_key.get(label, 'none'))

    def _set_type(self, key):
        self.type_var.set(key)
        self._label_var.set(self._key_label.get(key, key))
        _dd_settext(self.type_btn, self._key_label.get(key, key))
        self._build_fields(key)

    def _build_fields(self, key):
        for w in self.fields_frame.winfo_children():
            w.destroy()
        self.field_vars = {}
        _lbl, fields = self._spec.get(key, ('', []))
        for row, (fkey, flabel, secret) in enumerate(fields):
            tk.Label(self.fields_frame, text=flabel + ':', bg=C['bg'],
                     font=C['font']).grid(row=row, column=0, sticky='w',
                                          padx=2, pady=2)
            v = tk.StringVar()
            self.field_vars[fkey] = v
            _cred_e = Entry95(self.fields_frame, textvariable=v, width=40,
                              show='*' if secret else '')
            _cred_e.grid(row=row, column=1, sticky='ew', padx=2, pady=2)
            attach_tooltip(_cred_e, 'Credential value for this field, used for '
                                    'context auth / Force-User.')
        _append_dep_hint(self.fields_frame, key, len(fields))
        self.fields_frame.grid_columnconfigure(1, weight=1)

    def set(self, cred):
        """Load a credential dict into the editor."""
        cred = cred or {}
        key = cred.get('type', 'none')
        if key not in self._spec:
            key = 'none'
        self._set_type(key)
        for fkey, v in self.field_vars.items():
            v.set(cred.get(fkey, '') or '')

    def get(self):
        """Return the current credential dict ({'type':…, <fields>})."""
        cred = {'type': self.type_var.get()}
        for k, v in self.field_vars.items():
            cred[k] = v.get()
        return cred


# ─────────────────────────────────────────────
# ReportDialog — a thin wrapper over report.py: collect the live graph/history/
# fingerprints, render in the chosen format (HTML / Markdown / XML / JSON), show
# a preview and Save As. All formatting lives in report.py's pure exporters.
# ─────────────────────────────────────────────
class ReportDialog(ModalToplevel):
    """Export the current scan as a formatted report."""
    def __init__(self, parent, app):
        super().__init__(parent, modal=False, resizable=False)
        self.app = app
        self.title('Export Report')
        self.configure(bg=C['bg'])
        self._fmt_label = dict(REPORT_FORMATS)
        self._label_fmt = {v: k for k, v in REPORT_FORMATS}

        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=10, pady=10)

        row1 = tk.Frame(wrap, bg=C['bg'])
        row1.pack(fill='x')
        tk.Label(row1, text='Title:', bg=C['bg'],
                 font=C['font']).pack(side='left')
        self.title_var = tk.StringVar(value='MitMagick reconnaissance report')
        _title_e = Entry95(row1, textvariable=self.title_var, width=40)
        _title_e.pack(side='left', padx=(4, 10), fill='x', expand=True)
        attach_tooltip(_title_e, 'Report title shown at the top; blank uses the '
                                 'default name.')
        tk.Label(row1, text='Format:', bg=C['bg'],
                 font=C['font']).pack(side='left')
        self.fmt_var = tk.StringVar(value='html')
        self._fmt_label_var = tk.StringVar(value=self._fmt_label['html'])
        self.fmt_btn = styled_dropdown(
            row1, self._fmt_label_var, [l for _k, l in REPORT_FORMATS],
            command=self._pick_fmt,
            width=max(len(l) for _k, l in REPORT_FORMATS) + 3)
        self.fmt_btn.pack(side='left', padx=(4, 0))

        row2 = tk.Frame(wrap, bg=C['bg'])
        row2.pack(fill='x', pady=(6, 2))
        tk.Label(row2, text='Include:', bg=C['bg'],
                 font=C['font_b']).pack(side='left')
        self.inc_nodes = tk.BooleanVar(value=True)
        self.inc_history = tk.BooleanVar(value=True)
        self.inc_fp = tk.BooleanVar(value=True)
        for text, var in (('Nodes', self.inc_nodes),
                          ('Proxy history', self.inc_history),
                          ('Fingerprints', self.inc_fp)):
            tk.Checkbutton(row2, text=text, variable=var, bg=C['bg'],
                           font=C['font'], activebackground=C['bg'],
                           command=self._refresh).pack(side='left', padx=(8, 0))

        pf = tk.Frame(wrap, bg=C['bg'])
        pf.pack(fill='both', expand=True, pady=(6, 0))
        tk.Label(pf, text='Preview:', bg=C['bg'],
                 font=C['font_b']).pack(anchor='w')
        inner = tk.Frame(pf, bg=C['bg'])
        inner.pack(fill='both', expand=True)
        self.preview = dual_scrollbars(Text95(inner, height=18))
        self.preview.config(state='disabled')

        bar = tk.Frame(wrap, bg=C['bg'])
        bar.pack(fill='x', pady=(8, 0))
        Btn(bar, text='  Save As…  ', command=self._save,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='left')
        Btn(bar, text=' Refresh preview ',
            command=self._refresh).pack(side='left', padx=6)
        Btn(bar, text=' Close ', command=self.destroy).pack(side='right')

        try:
            self.geometry('760x640')
        except tk.TclError:
            pass
        self._refresh()

    def _pick_fmt(self, label):
        self.fmt_var.set(self._label_fmt.get(label, 'html'))
        self._refresh()

    def _collect(self):
        """Build the report dict from live state, honouring the Include toggles."""
        meta = {'title': self.title_var.get().strip()
                or 'MitMagick reconnaissance report'}
        full = report_collect_from_app(self.app, meta=meta)
        return report_build(
            full['meta'],
            full['nodes'] if self.inc_nodes.get() else [],
            full['history'] if self.inc_history.get() else [],
            full['fingerprints'] if self.inc_fp.get() else [])

    def _refresh(self):
        """Re-render the preview in the chosen format (bounded for display)."""
        try:
            text = render_report(self._collect(), self.fmt_var.get())
        except Exception as e:
            text = 'Preview error: %s' % e
        shown = text if len(text) <= 40000 else text[:40000] + '\n… (truncated)'
        self.preview.config(state='normal')
        self.preview.delete('1.0', 'end')
        self.preview.insert('1.0', shown)
        text_home(self.preview)
        self.preview.config(state='disabled')

    def _save(self):
        """Render in full and write to a user-chosen file."""
        fmt = self.fmt_var.get()
        ext = REPORT_EXT.get(fmt, '.txt')
        try:
            text = render_report(self._collect(), fmt)
        except Exception as e:
            messagebox.showerror('Report', 'Could not render: %s' % e)
            return
        fn = self.run_child_dialog(
            filedialog.asksaveasfilename, title='Save report',
            defaultextension=ext, initialfile='mitmagick-report' + ext,
            filetypes=[(self._fmt_label.get(fmt, fmt), '*' + ext),
                       ('All files', '*.*')])
        if not fn:
            return
        try:
            with open(fn, 'w', encoding='utf-8') as f:
                f.write(text)
        except Exception as e:
            messagebox.showerror('Report', 'Could not save: %s' % e)
            return
        messagebox.showinfo('Report', 'Saved report to:\n%s' % fn)


# ─────────────────────────────────────────────
# ContextsDialog — manage Contexts (scope + auth + session config + users). Edits
# work on deep copies of app.contexts; Save persists via app.save_context /
# app.delete_context (which push to the proxy + session store). Built against the
# backend data-model schema (mitmagick.Context / User / blank_session_config).
# ─────────────────────────────────────────────
class ContextsDialog(ModalToplevel):
    """Contexts & Users manager."""
    _SESSION_METHODS = ('cookie', 'header', 'http-auth')
    _CSRF_IN = ('body', 'header', 'both')

    def __init__(self, parent, app, on_change=None):
        super().__init__(parent, modal=False, resizable=False)
        self.app = app
        self.on_change = on_change
        # Deep copies so edits only land on Save.
        self.ctxs = [Context.from_dict(c.to_dict()) for c in app.contexts]
        self._removed = []        # ids to delete on Save
        self.cur = None           # currently-edited Context
        self.cur_user = None      # currently-edited User (within self.cur)

        self.title('Contexts & Users')
        self.configure(bg=C['bg'])
        wrap = tk.Frame(self, bg=C['bg'])
        wrap.pack(fill='both', expand=True, padx=8, pady=8)

        # ── left: contexts list ──
        left = tk.Frame(wrap, bg=C['bg'], width=180)
        left.pack(side='left', fill='y')
        left.pack_propagate(False)
        tk.Label(left, text='Contexts:', bg=C['bg'],
                 font=C['font_b']).pack(anchor='w')
        self.ctx_lb = tk.Listbox(left, bg=C['window'], fg=C['black'],
                                 font=C['font'], selectbackground=C['sel_bg'],
                                 selectforeground=C['sel_fg'], relief='sunken',
                                 bd=2, activestyle='none', highlightthickness=0,
                                 exportselection=False)
        self.ctx_lb.pack(fill='both', expand=True, pady=(2, 2))
        self.ctx_lb.bind('<<ListboxSelect>>', self._on_ctx_select)
        cbar = tk.Frame(left, bg=C['bg'])
        cbar.pack(fill='x')
        Btn(cbar, text='New', command=self._new_ctx).pack(side='left')
        Btn(cbar, text='Rename', command=self._rename_ctx).pack(side='left', padx=2)
        Btn(cbar, text='Delete', command=self._del_ctx).pack(side='left')

        # ── right: the selected context's detail ──
        right = tk.Frame(wrap, bg=C['bg'])
        right.pack(side='left', fill='both', expand=True, padx=(8, 0))

        scope = _panel(right, 'Scope — regex, one per line (include OR-ed; '
                              'any exclude match wins)')
        scope.pack(fill='x')
        sin = tk.Frame(scope, bg=C['bg'])
        sin.pack(fill='x', padx=6, pady=4)
        colI = tk.Frame(sin, bg=C['bg'])
        colI.pack(side='left', fill='both', expand=True)
        tk.Label(colI, text='Include:', bg=C['bg'], font=C['font']).pack(anchor='w')
        iwrap = tk.Frame(colI, bg=C['bg'])
        iwrap.pack(fill='both', expand=True)
        self.include_txt = dual_scrollbars(EditText95(iwrap, height=3))
        attach_tooltip(self.include_txt, 'Regex patterns (one per line) for URLs in '
                                         'scope; the includes are OR-ed together.')
        colE = tk.Frame(sin, bg=C['bg'])
        colE.pack(side='left', fill='both', expand=True, padx=(6, 0))
        tk.Label(colE, text='Exclude:', bg=C['bg'], font=C['font']).pack(anchor='w')
        ewrap = tk.Frame(colE, bg=C['bg'])
        ewrap.pack(fill='both', expand=True)
        self.exclude_txt = dual_scrollbars(EditText95(ewrap, height=3))
        attach_tooltip(self.exclude_txt, 'Regex patterns (one per line) for URLs to '
                                         'exclude; any exclude match wins over the '
                                         'includes.')

        midrow = tk.Frame(right, bg=C['bg'])
        midrow.pack(fill='both', expand=True, pady=(6, 0))

        # context auth
        authp = _panel(midrow, 'Context authentication')
        authp.pack(side='left', fill='both', expand=True)
        self.ctx_auth = _CredentialEditor(authp, title='')
        self.ctx_auth.pack(fill='x', padx=6, pady=4)

        # session config
        sessp = _panel(midrow, 'Session management')
        sessp.pack(side='left', fill='both', expand=True, padx=(6, 0))
        sfr = tk.Frame(sessp, bg=C['bg'])
        sfr.pack(fill='x', padx=6, pady=4)
        mrow = tk.Frame(sfr, bg=C['bg'])
        mrow.pack(fill='x')
        tk.Label(mrow, text='Method:', bg=C['bg'], font=C['font'],
                 width=12, anchor='w').pack(side='left')
        self.sess_method_var = tk.StringVar(value='cookie')
        self.sess_method_btn = styled_dropdown(
            mrow, self.sess_method_var, list(self._SESSION_METHODS), width=12)
        self.sess_method_btn.pack(side='left')
        attach_tooltip(self.sess_method_btn, 'How the logged-in session is tracked: '
                                             'a cookie, a header, or HTTP auth.')
        tk.Label(sfr, text='Session token names (one per line):', bg=C['bg'],
                 font=C['font']).pack(anchor='w', pady=(4, 0))
        stwrap = tk.Frame(sfr, bg=C['bg'])
        stwrap.pack(fill='x')
        self.sess_tokens_txt = dual_scrollbars(EditText95(stwrap, height=2))
        attach_tooltip(self.sess_tokens_txt, 'Session token names (one per line) '
                                             'that mark the authenticated session.')
        tk.Label(sfr, text='Anti-CSRF field names (one per line):', bg=C['bg'],
                 font=C['font']).pack(anchor='w', pady=(4, 0))
        cfwrap = tk.Frame(sfr, bg=C['bg'])
        cfwrap.pack(fill='x')
        self.csrf_fields_txt = dual_scrollbars(EditText95(cfwrap, height=2))
        attach_tooltip(self.csrf_fields_txt, 'Anti-CSRF field names (one per line) '
                                             'to track and refresh between '
                                             'requests.')
        crow = tk.Frame(sfr, bg=C['bg'])
        crow.pack(fill='x', pady=(4, 0))
        tk.Label(crow, text='CSRF token in:', bg=C['bg'], font=C['font'],
                 width=12, anchor='w').pack(side='left')
        self.csrf_in_var = tk.StringVar(value='body')
        self.csrf_in_btn = styled_dropdown(
            crow, self.csrf_in_var, list(self._CSRF_IN), width=10)
        self.csrf_in_btn.pack(side='left')
        attach_tooltip(self.csrf_in_btn, 'Where the anti-CSRF token is carried: the '
                                         'request body, a header, or both.')

        # users
        usersp = _panel(right, 'Users (per-user credentials for Force-User)')
        usersp.pack(fill='both', expand=True, pady=(6, 0))
        uwrap = tk.Frame(usersp, bg=C['bg'])
        uwrap.pack(fill='both', expand=True, padx=6, pady=4)
        uleft = tk.Frame(uwrap, bg=C['bg'], width=160)
        uleft.pack(side='left', fill='y')
        uleft.pack_propagate(False)
        self.user_lb = tk.Listbox(uleft, bg=C['window'], fg=C['black'],
                                  font=C['font'], selectbackground=C['sel_bg'],
                                  selectforeground=C['sel_fg'], relief='sunken',
                                  bd=2, activestyle='none', highlightthickness=0,
                                  exportselection=False, height=5)
        self.user_lb.pack(fill='both', expand=True)
        self.user_lb.bind('<<ListboxSelect>>', self._on_user_select)
        ubar = tk.Frame(uleft, bg=C['bg'])
        ubar.pack(fill='x')
        Btn(ubar, text='Add', command=self._add_user).pack(side='left')
        Btn(ubar, text='Rename', command=self._rename_user).pack(side='left', padx=2)
        Btn(ubar, text='Del', command=self._del_user).pack(side='left')
        uright = tk.Frame(uwrap, bg=C['bg'])
        uright.pack(side='left', fill='both', expand=True, padx=(6, 0))
        erow = tk.Frame(uright, bg=C['bg'])
        erow.pack(fill='x')
        tk.Label(erow, text='Enabled:', bg=C['bg'], font=C['font']).pack(side='left')
        self.user_enabled_var = tk.BooleanVar(value=True)
        ToggleSwitch(erow, variable=self.user_enabled_var).pack(side='left', padx=(4, 0))
        self.user_auth = _CredentialEditor(uright, title='')
        self.user_auth.pack(fill='x', pady=(4, 0))

        # ── bottom buttons ──
        bbar = tk.Frame(wrap, bg=C['bg'])
        bbar.pack(side='bottom', fill='x')
        barb = tk.Frame(right, bg=C['bg'])
        barb.pack(fill='x', pady=(8, 0))
        Btn(barb, text='  Save & close  ', command=self._save,
            bg=C['go_bg'], fg=C['action_fg']).pack(side='right')
        Btn(barb, text=' Cancel ', command=self.destroy).pack(side='right', padx=6)

        try:
            self.geometry('860x720')
        except tk.TclError:
            pass
        self._reload_ctx_list(select=0)

    # ── context list ────────────────────────────────────────────────
    def _reload_ctx_list(self, select=None):
        self.ctx_lb.delete(0, 'end')
        for c in self.ctxs:
            self.ctx_lb.insert('end', c.name)
        if select is not None and self.ctxs:
            idx = max(0, min(select, len(self.ctxs) - 1))
            self.ctx_lb.selection_clear(0, 'end')
            self.ctx_lb.selection_set(idx)
            self._load_ctx(self.ctxs[idx])
        elif not self.ctxs:
            self.cur = None
            self._set_detail_state('disabled')

    def _on_ctx_select(self, _e):
        self._commit_ctx()
        idxs = self.ctx_lb.curselection()
        if idxs:
            self._load_ctx(self.ctxs[idxs[0]])

    def _new_ctx(self):
        self._commit_ctx()
        ctx = Context(name='New context')
        self.ctxs.append(ctx)
        self._reload_ctx_list(select=len(self.ctxs) - 1)

    def _rename_ctx(self):
        if not self.cur:
            return
        name = self.run_child_dialog(ask_text, 'Rename context',
                                     'Name:', initial=self.cur.name)
        if name:
            self.cur.name = name
            idx = self.ctxs.index(self.cur)
            self._reload_ctx_list(select=idx)

    def _del_ctx(self):
        idxs = self.ctx_lb.curselection()
        if not idxs:
            return
        ctx = self.ctxs[idxs[0]]
        if not self.run_child_dialog(messagebox.askyesno, 'Delete context',
                                     'Delete context %r?' % ctx.name):
            return
        self._removed.append(ctx.id)
        self.ctxs.remove(ctx)
        self.cur = None
        self._reload_ctx_list(select=0)

    # ── load / commit the selected context ───────────────────────────
    def _set_detail_state(self, state):
        for w in (self.include_txt, self.exclude_txt, self.sess_tokens_txt,
                  self.csrf_fields_txt):
            try:
                w.config(state=state)
            except tk.TclError:
                pass

    def _load_ctx(self, ctx):
        self.cur = ctx
        self._set_detail_state('normal')
        self.include_txt.set_content('\n'.join(ctx.include_regex or []))
        self.exclude_txt.set_content('\n'.join(ctx.exclude_regex or []))
        self.ctx_auth.set(ctx.auth or blank_credential('none'))
        sess = ctx.session or blank_session_config()
        method = sess.get('method', 'cookie')
        self.sess_method_var.set(method)
        _dd_settext(self.sess_method_btn, method)
        self.sess_tokens_txt.set_content('\n'.join(sess.get('session_tokens') or []))
        self.csrf_fields_txt.set_content('\n'.join(sess.get('csrf_fields') or []))
        cin = sess.get('csrf_in', 'body')
        self.csrf_in_var.set(cin)
        _dd_settext(self.csrf_in_btn, cin)
        self.cur_user = None
        self._reload_user_list(select=(0 if ctx.users else None))

    def _lines(self, widget):
        return [ln.strip() for ln in widget.get('1.0', 'end').splitlines()
                if ln.strip()]

    def _commit_ctx(self):
        """Pull the detail widgets back into the current Context (and user)."""
        if not self.cur:
            return
        self._commit_user()
        self.cur.include_regex = self._lines(self.include_txt)
        self.cur.exclude_regex = self._lines(self.exclude_txt)
        self.cur.auth = self.ctx_auth.get()
        self.cur.session = {
            'method': self.sess_method_var.get(),
            'session_tokens': self._lines(self.sess_tokens_txt),
            'csrf_fields': self._lines(self.csrf_fields_txt),
            'csrf_in': self.csrf_in_var.get(),
        }

    # ── users ────────────────────────────────────────────────────────
    def _reload_user_list(self, select=None):
        self.user_lb.delete(0, 'end')
        users = self.cur.users if self.cur else []
        for u in users:
            self.user_lb.insert('end', u.name + ('' if u.enabled else '  (off)'))
        if select is not None and users:
            idx = max(0, min(select, len(users) - 1))
            self.user_lb.selection_clear(0, 'end')
            self.user_lb.selection_set(idx)
            self._load_user(users[idx])
        else:
            self.cur_user = None
            self.user_enabled_var.set(True)
            self.user_auth.set(blank_credential('none'))

    def _on_user_select(self, _e):
        self._commit_user()
        idxs = self.user_lb.curselection()
        if idxs and self.cur:
            self._load_user(self.cur.users[idxs[0]])

    def _load_user(self, user):
        self.cur_user = user
        self.user_enabled_var.set(bool(user.enabled))
        self.user_auth.set(user.credentials or blank_credential('none'))

    def _commit_user(self):
        if not self.cur_user:
            return
        self.cur_user.enabled = bool(self.user_enabled_var.get())
        self.cur_user.credentials = self.user_auth.get()

    def _add_user(self):
        if not self.cur:
            messagebox.showinfo('Users', 'Select or create a context first.')
            return
        self._commit_user()
        u = User(name='user%d' % (len(self.cur.users) + 1),
                 credentials=blank_credential('none'))
        self.cur.users.append(u)
        self._reload_user_list(select=len(self.cur.users) - 1)

    def _rename_user(self):
        if not self.cur_user:
            return
        name = self.run_child_dialog(ask_text, 'Rename user',
                                     'Name:', initial=self.cur_user.name)
        if name:
            self.cur_user.name = name
            idx = self.cur.users.index(self.cur_user)
            self._reload_user_list(select=idx)

    def _del_user(self):
        idxs = self.user_lb.curselection()
        if not idxs or not self.cur:
            return
        self.cur.users.pop(idxs[0])
        self.cur_user = None
        self._reload_user_list(select=0)

    # ── save ──────────────────────────────────────────────────────────
    def _save(self):
        self._commit_ctx()
        try:
            for ctx in self.ctxs:
                self.app.save_context(ctx)
            for cid in self._removed:
                self.app.delete_context(cid)
        except Exception as e:
            messagebox.showerror('Contexts', 'Could not save: %s' % e)
            return
        if callable(self.on_change):
            try:
                self.on_change()
            except Exception:
                pass
        self.destroy()

# ─────────────────────────────────────────────
# Single reused Repeater window. Every "Send to Repeater" (proxy History and the
# Site Structure / Node Inspector) routes through here, so there is only ever ONE
# Repeater open: if it already exists it is reused (its contents replaced, after a
# confirm when they're unsaved), otherwise it's created. HTTP requests load it in
# HTTP mode; WebSocket frames load the SAME window in WS mode.
# ─────────────────────────────────────────────
_REPEATER_WIN = None


def _repeater_window(parent):
    """The one live RepeaterDialog, created on first use."""
    global _REPEATER_WIN
    win = _REPEATER_WIN
    if win is not None:
        try:
            if win.winfo_exists():
                return win
        except tk.TclError:
            pass
    try:
        top = parent.winfo_toplevel()
    except Exception:
        top = parent
    _REPEATER_WIN = RepeaterDialog(top)
    # Wire the WS-mode Options actions to the live app's existing capabilities
    # (proxied-browser launch + graph-add) — the same methods the Proxy panel and
    # the HTTP Repeater's Save in Site Structure use. Absent headless/in tests.
    app = globals().get('_LIVE_APP')
    if app is not None:
        _REPEATER_WIN.on_open_browser = getattr(app, '_open_url_in_browser', None)
        _REPEATER_WIN.on_graph_add = getattr(app, '_add_edited_node', None)
    return _REPEATER_WIN


def ws_origin_page(url, headers):
    """The HTML origin page for a WebSocket connection — the page to open in a
    browser, NOT the ws/wss endpoint. Resolution order: the handshake's `Origin`
    header, then `Referer`, else `https://<host>/` (http for a ws:// target)
    derived from the connection url. '' when nothing is resolvable."""
    headers = headers or {}
    for want in ('origin', 'referer'):
        for k, v in headers.items():
            if k.lower() == want and str(v).strip():
                return str(v).strip()
    try:
        pu = urlparse(url or '')
    except Exception:
        return url or ''
    if not pu.netloc:
        return url or ''
    scheme = 'https' if pu.scheme in ('wss', 'https') else 'http'
    return f'{scheme}://{pu.netloc}/'


def _forget_repeater(win):
    """Drop the singleton reference when that window closes."""
    global _REPEATER_WIN
    if _REPEATER_WIN is win:
        _REPEATER_WIN = None


def open_repeater(parent, node, on_save=None):
    """Open (or reuse) the single Repeater in HTTP mode for `node`. Returns it."""
    return _repeater_window(parent).load_http(node, on_save=on_save)


def open_ws_repeater(parent, url='', headers=None, timeout=15.0, message=''):
    """Open (or reuse) the single Repeater in WebSocket mode for `url` + handshake
    `headers`, optionally pre-loading `message` into the composer. Returns it."""
    return _repeater_window(parent).load_ws(
        url=url, headers=headers, message=message, timeout=timeout)
