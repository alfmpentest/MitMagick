# ── mitmagick/app.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# app — master class
# ─────────────────────────────────────────────
class _ProgressAborted(Exception):
    """Raised inside a background import/export worker when its ProgressPopup is
    closed or the app is shutting down, so the worker stops cleanly instead of
    deadlocking on a UI callback the Tk loop will never run."""


class _OpWarning(Exception):
    """A background import/export failure to surface to the user as a warning
    popup (the ProgressPopup auto-closes on finish/fail and no longer shows errors
    inline, so each op closes its popup and shows a messagebox instead). Carries
    the exact `title` + `message` for that warning."""

    def __init__(self, title, message):
        super().__init__(message)
        self.title = title
        self.message = message


def _is_har_dict(data) -> bool:
    """Whether `data` looks like a HAR capture — a dict with log.entries as a
    list (the shape parse_har reads). An empty entries list is still valid HAR."""
    return (isinstance(data, dict) and isinstance(data.get('log'), dict)
            and isinstance(data['log'].get('entries'), list))


def _app_parent(appref):
    """A real Tk parent for a popup the app raises: the main window when there
    is one, else the toplevel that holds the graph panel. Works over the full
    app and over the bare objects the save/load tests drive it with (some have
    `root`, some only a widget `graph_panel`)."""
    root = getattr(appref, 'root', None)
    if root is not None:
        return root
    gp = getattr(appref, 'graph_panel', None)
    tl = getattr(gp, 'winfo_toplevel', None)
    return tl() if callable(tl) else gp


def _run_save_worker(appref, work):
    """Run a save/export worker. The app marshals progress back to the Tk
    thread through `ui_call`, so when one is wired we run on a daemon thread and
    keep the UI responsive. Without one (headless / embedded use, e.g. driving a
    save method over a bare object in the export tests) there is no event loop
    to drive the popup, so we run synchronously and let the worker's `ui_call`s
    execute inline."""
    if getattr(appref, 'ui_call', None) is None:
        appref.ui_call = lambda fn: fn()
        try:
            work()
        finally:
            try:
                del appref.ui_call
            except (AttributeError, TypeError):
                pass
    else:
        threading.Thread(target=work, daemon=True).start()


def _ui_sync(appref, fn, popup=None, timeout=30.0):
    """Run `fn()` on the Tk thread (via the UI queue) and BLOCK the calling
    background worker until it completes, returning fn()'s result or re-raising
    its exception. Used to pace per-batch state mutations one tick at a time so
    the UI stays responsive (the queue never holds more than one pending batch).
    Never hangs: raises `_ProgressAborted` if the popup is closed, the app is
    shutting down, or the Tk loop stops draining within `timeout`. With no UI
    queue (headless / embedded use) there is nothing to marshal to, so `fn()`
    runs inline on the calling thread."""
    if getattr(appref, '_ui_queue', None) is None:
        return fn()
    done = threading.Event()
    box = {}

    def run():
        try:
            box['r'] = fn()
        except BaseException as e:      # noqa: BLE001 — carried to the worker
            box['e'] = e
        finally:
            done.set()
    appref._ui_queue.put(run)
    waited = 0.0
    while not done.wait(0.1):
        waited += 0.1
        if (getattr(appref, '_shutting_down', False)
                or (popup is not None and getattr(popup, '_closed', False))
                or waited >= timeout):
            raise _ProgressAborted()
    if 'e' in box:
        raise box['e']
    return box.get('r')


def _load_json_reset(appref):
    """Clear the graph and the fingerprint/scan-run caches (Tk thread)."""
    appref.graph_panel.clear()
    appref.fingerprint_cache = {}
    appref.scan_runs = {}


def _load_json_apply_tail(appref, fps, data):
    """Restore tech-scan fingerprints, scan runs and the results view after a
    graph load (Tk thread). Returns the number of fingerprints restored."""
    n_fps = 0
    if isinstance(fps, dict):
        for url, entry in fps.items():
            if isinstance(entry, dict):
                appref.fingerprint_cache[url] = {
                    'fp': entry.get('fp', '') or '',
                    'ai': entry.get('ai')}
                n_fps += 1
                appref.graph_panel.ensure_graph(url)
    appref._restore_scan_runs(data.get('scan_runs') if isinstance(data, dict)
                              else None)
    appref._refresh_results()
    tgt = data.get('target') if isinstance(data, dict) else ''
    if tgt:
        appref.target_var.set(tgt)
    appref.status_box.success()
    return n_fps


class app:
    """Master class. Wires the other classes together and runs the program:
    builds the window, delegates widget construction to `gui`, creates the
    `ollama` AI client and the `scan` engine, opens the `inspector` tools, and
    uses `helper` utilities. (Currently still hosts the statusbar/main-panel
    construction and the run loop; those can move into `gui` in a later pass.)"""
    def __init__(self, root=None):
        """Create the main window, load settings, build the AI client, scanner
        state and all panels/toolbar, leaving the app ready to run().

        `root` is an existing (withdrawn) Tk root to build into — the startup
        splash's; there must only ever be one Tk interpreter. The caller shows
        it (deiconify) once the splash closes."""
        _boot('Creating main window…')
        try:
            DBG.banner(f'MitMagick session start — {datetime.now():%Y-%m-%d %H:%M:%S}')
            dbg_info('log file', cat='session', path=debug_log_path())
        except Exception:
            pass
        self.root = root if root is not None else tk.Tk()
        self.root.title('MitMagick')
        # Every popup from here on opens on the monitor the user is working on.
        install_active_monitor_placement()
        # Resizable, and on the active monitor (the one under the pointer): the
        # left half of it on first run; later the last saved size, at the saved
        # position when that is on this monitor, else centred on it. The toolbar
        # reflows to the current width, so any size works.
        mx, my, mw, mh = active_monitor(self.root)
        default_geom = f'{mw // 2}x{mh}+{mx}+{my}'
        saved_geom = load_settings().get('window_geometry') or ''
        w, h, x, y = _parse_geometry(saved_geom)
        if w is None:
            w, h, x, y = _parse_geometry(default_geom)
        w, h, x, y = fit_on_monitor((mx, my, mw, mh), w, h, x, y)
        try:
            self.root.geometry(f'{w}x{h}+{x}+{y}')
        except Exception:
            self.root.geometry(default_geom)
        self.root.resizable(True, True)
        # A small fixed floor only (so the window can't collapse to nothing); the
        # user is otherwise free to resize the main window to any size they want.
        self.root.minsize(480, 360)

        _boot('Loading settings…')
        self.settings = load_settings()
        # The last Ollama Test Connection result outlives the session (seeded
        # before the status bar is built, so its badge starts right).
        seed_ai_tested(self.settings)
        set_style(self.settings.get('ui_style'))
        apply_font_size(self.settings.get('font_size', 8))
        set_custom_headers(self.settings.get('custom_headers', ''))  # every request
        set_replace_headers(self.settings.get('replace_headers', ''),
                            self.settings.get('replace_headers_add', False))
        set_anon(self.settings.get('anonymize_requests', False),       # anonymise
                 self.settings.get('anonymize_per_request', False),    # every request
                 self.settings.get('anonymize_mode', 'auto'),
                 self.settings.get('anonymize_manual_headers', {}))
        set_tech_probes(self.settings.get('tech_probe_paths', ''),
                        self.settings.get('tech_waf_payload', ''),
                        self.settings.get('tech_probe_ports', ''),
                        self.settings.get('tech_delay', 0.0))        # Tech Scan sends

        # ── SQLite session store (autosave) ──────────────────────────────────
        # Everything the user builds — history, graph nodes, Contexts/Users,
        # Replacer rules and conditional breakpoints — is mirrored live into
        # ~/.mitmagick/session.db so a crash/restart loses nothing. JSON
        # export/import stays a separate, fully-working path. Opening the store
        # is pure I/O (no Tk/network), so it is safe this early. Best-effort: a
        # store failure must never stop the app from launching.
        #
        # Startup reads ONLY what is used here (contexts, Replacer rules,
        # breakpoints, two meta keys). The history and graph-node tables hold
        # every captured request/response body and can be hundreds of MB, so
        # SessionStore.load_all() at startup cost seconds for data that was then
        # discarded.
        _boot('Opening session store…')
        _loaded = {}
        try:
            self.session = SessionStore()
            try:
                _mb = sum(os.path.getsize(f) for f in
                          (str(self.session.path), str(self.session.path) + '-wal')
                          if os.path.exists(f)) / 1e6
                _boot(f'  {self.session.path} ({_mb:.1f} MB)', advance=0)
            except Exception:
                pass
            for _key, _label, _load in (
                    ('contexts', 'contexts', self.session.load_contexts),
                    ('replacer', 'Replacer rules', self.session.load_replacer),
                    ('breakpoints', 'breakpoints', self.session.load_breakpoints)):
                _loaded[_key] = _load()
                _boot(f'  loaded {len(_loaded[_key])} {_label}', advance=0)
            _loaded['active_context_id'] = self.session.get_meta(
                'active_context_id', '')
            _loaded['forced_user_id'] = self.session.get_meta('forced_user_id', '')
        except Exception as _e:
            _boot(f'  session store unavailable: {_e}', advance=0)
            self.session = None
            _loaded = {}
        # In-memory working copies (the store is the durable mirror of these).
        self.contexts: list = _loaded.get('contexts') or []
        self.replacer_rules: list = _loaded.get('replacer') or []
        self.breakpoints: list = _loaded.get('breakpoints') or []
        self.active_context_id = (_loaded.get('active_context_id')
                                  or self.settings.get('active_context_id', '') or '')
        self.forced_user_id = (_loaded.get('forced_user_id')
                               or self.settings.get('forced_user_id', '') or '')
        _boot(f'Applying style “{C["style"]}” (fonts + theme)…')
        _apply_named_fonts(self.root)
        apply_theme(self.root)
        apply_option_db(self.root)

        # Window/taskbar icon (same image as the toolbar logo & menu launcher).
        _boot('Loading window icon…')
        self._win_icon = _app_icon_photo(64)
        if self._win_icon is not None:
            try:
                self.root.iconphoto(True, self._win_icon)
            except Exception:
                pass

        _boot('Creating AI client…')
        self.ai = self._make_ai_client(self.settings)
        self.scanner: "scan | None" = None
        self._sub_scanners = []
        self._sub_by_host = {}
        self._sub_hosts = set()
        self._sub_pending = deque()
        self._sub_running = 0
        # Concurrent browser throttle: at most this many subdomain crawls run at
        # once (the primary crawl + up to N-1 subs); the rest wait in
        # _sub_pending. There is NO cap on the total number of subdomains found,
        # fingerprinted or crawled — this only limits how many run simultaneously.
        # User-configurable in Scan Settings ▸ Manage browser-scan (see _on_settings_apply).
        self._MAX_CONCURRENT_SUBS = max(
            1, int(self.settings.get('max_concurrent_browsers', 5)))
        # Bounded pool for fingerprint (Tech Scan) jobs. Subdomain discovery is
        # unbounded and each host is fingerprinted, so in Aggressive mode crt.sh
        # can surface hundreds at once; without a pool that's hundreds of
        # simultaneous HTTP/nmap/whatweb threads. The pool queues the overflow and
        # runs a fixed number at a time. Independent of the browser throttle —
        # fingerprinting is cheap HTTP, so it gets its own budget. Resized on
        # Apply by _on_settings_apply (the executor itself can't be resized live,
        # so it's swapped for a new one).
        self._fp_pool_size = max(
            1, int(self.settings.get('max_fingerprint_workers', 8)))
        self._fp_pool = ThreadPoolExecutor(
            max_workers=self._fp_pool_size, thread_name_prefix='fp')
        self._active_scans = 0
        self._scan_params = {}
        self._primary_failed = self._primary_stopped = False
        self._settings_popup = None
        # Rolling session log: every status-bar line is kept here so the Settings
        # ▸ Logs tab can show the full history (capped to bound memory).
        self._log_lines = deque(maxlen=2000)
        self._results_popup = None          # the Scan Results popup
        # (scan type, host) -> {'state', 'started', 'ended'}: each scan's last
        # run, for the Scan Results popup.
        self.scan_runs: dict = {}
        self._tech_cancelled = False
        # target URL -> {'fp': str, 'ai': str | None}.  Same target reuses the
        # cached scan; changing the URL re-runs the fingerprint.
        self.fingerprint_cache: dict[str, dict] = {}

        # Thread→UI marshalling: proxy handler threads enqueue callables here and
        # a periodic pump drains them on the Tk main thread (Tcl isn't thread-safe,
        # so root.after() can't be called directly from a worker thread).
        self._ui_queue: "queue.Queue" = queue.Queue()
        # App-level background ops (Save scan / Save all / HAR import-export / scan
        # import) marshal their worker-thread callbacks onto the Tk thread through
        # this, the same queue the proxy drains. Without it every self.ui_call(…)
        # in those workers raised AttributeError and the op's ProgressPopup hung
        # open forever (never advancing, never closing, nothing written).
        self.ui_call = self._ui_queue.put
        # Intercepting proxy controller. Callbacks run on the Tk thread (drained
        # from _ui_queue) so they can touch widgets directly. The ProxyPanel is
        # wired to it in build_main; the listener starts after the UI is up.
        _boot('Setting up intercepting proxy…')
        self.proxy = InterceptProxy(
            port=int(self.settings.get('proxy_port', 8080)),
            on_show=self._proxy_show,
            on_node=self._proxy_node,
            on_status=self._proxy_status,
            on_ws=self._proxy_ws,
            on_ws_trap=self._ws_trap_show,
            on_ws_count_change=self._ws_count_change,
            ui_call=self._ui_queue.put)
        # Seed the controller with the persisted Replacer / conditional-breakpoint
        # rules loaded from the session store.
        self.proxy.set_replacer_rules(self.replacer_rules)
        self.proxy.set_breakpoints(self.breakpoints)

        # The whole GUI is built by the gui class from declarative matrices;
        # it stores widget/variable handles back on this app object.
        _boot('Building toolbar…')
        self.gui = gui(self)
        self.gui.build_toolbar()
        self.gui.build_statusbar()
        _boot('Building panels…')
        self.gui.build_main()
        # The History popup persists annotation + deletions through these hooks.
        if getattr(self, 'proxy_panel', None) is not None:
            self.proxy_panel.on_annotate = self.annotate_history
            self.proxy_panel.on_history_delete = self._delete_history
            self.proxy_panel.on_history_clear = self._clear_history
        # Anti-CSRF config provider for the Repeater/Fuzzer auto-refresh toggle.
        set_csrf_config_provider(self.active_csrf_config)
        # Forced-user/context credential injection for the proxy relay (#9/#8):
        # the relay applies (headers, transport_kwargs) this returns per request.
        self.proxy.auth_provider = self.forced_auth
        # Register as the live app so settings toggles (show_media,
        # use_system_proxy) read/write this app's in-memory settings.
        set_live_app(self)
        # Route popup errors (styled messageboxes + dialogs' inline failures) into
        # the rolling session log shown in Settings ▸ Logs. Marshalled onto the UI
        # thread so popups/workers on any thread (e.g. AI streaming) can log safely.
        set_log_sink(self._log_event)
        # Clicking any on-screen log/status line opens Settings ▸ Logs (full log).
        set_log_viewer(self.open_log_viewer)
        # Start the proxy listener (best effort) and seed its scope from the field.
        self.proxy.set_scope(self.scope_var.get())
        _boot('Starting proxy listener…')
        self._start_proxy(startup=True)
        refresh_proxy_badge()
        # Begin draining proxy→UI callbacks on the main thread.
        self.root.after(50, self._drain_ui_queue)
        # Let any component nudge the open Wizard, and make committing data in a
        # single-line field (URL, Scope, settings, …) a Wizard reaction — except
        # the chat input and the multiline request/response/body editors (Text).
        set_wizard_react(self._wizard_react)
        try:
            self.root.bind_all('<Return>', self._on_data_entry, add='+')
        except Exception:
            pass
        self._status('Ready. Set a target URL in Scan Settings and click SCAN TARGET.')

    def _wizard_react(self, kind='magic'):
        """Route a MitMagick action to the open Wizard popup (no-op if closed)."""
        win = getattr(self, '_wizard_win', None)
        if win is not None and win.winfo_exists():
            try:
                win.react(kind)
            except Exception:
                pass

    def _on_data_entry(self, ev):
        """`<Return>` committed in a single-line entry → Wizard reacts. Skips the
        Wizard's own chat input; multiline editors (request/response/body) are Text,
        not Entry, so they're excluded automatically."""
        w = ev.widget
        if not isinstance(w, tk.Entry):
            return
        win = getattr(self, '_wizard_win', None)
        if win is not None and win.winfo_exists() and w.winfo_toplevel() is win:
            return                      # the Wizard's chat input — that's a chat
        self._wizard_react('magic')

    # ── proxy glue ──────────────────────────────────────────────────
    def _drain_ui_queue(self):
        """Run any callbacks queued by proxy worker threads on the Tk main thread,
        then reschedule. This is the thread-safe marshalling path into the UI."""
        try:
            while True:
                fn = self._ui_queue.get_nowait()
                try:
                    fn()
                except Exception:
                    # A proxy-thread callback failed on the UI thread: it would
                    # otherwise vanish entirely. Record it (and keep draining).
                    dbg_exc('UI-queue callback failed', cat='app')
        except queue.Empty:
            pass
        try:
            self.root.after(50, self._drain_ui_queue)
        except Exception:
            pass

    def _ui_sync(self, fn, popup=None, timeout=30.0):
        """Run `fn()` on the Tk thread and BLOCK the calling background worker
        until it completes (see _ui_sync). Thin instance wrapper over the
        module function so callers can also drive it over a bare object."""
        return _ui_sync(self, fn, popup=popup, timeout=timeout)

    def _op_warn(self, popup, title, message):
        """Close a background op's ProgressPopup and show a warning (Tk thread).
        The popup auto-closes on finish/fail and no longer displays errors inline,
        so every failure is reported here instead."""
        try:
            popup.close()
        except Exception:
            pass
        messagebox.showwarning(title, message, parent=self.root)

    def _set_target_url(self):
        """Scan Settings ▸ Set target ▸ Set target URL."""
        url = ask_text('Set target URL', 'Target URL:',
                       initial=self.target_var.get(), parent=self.root)
        if url is not None:
            self.target_var.set(url.strip())
            self._status(f'Target URL: {url.strip() or "(none)"}')

    def _set_scope(self):
        """Scan Settings ▸ Set target ▸ Set scope: '*' is a wildcard, commas
        separate OR'd patterns, empty = no restriction."""
        scope = ask_text('Set scope', 'Scope:', initial=self.scope_var.get(),
                         parent=self.root)
        if scope is not None:
            self.scope_var.set(scope.strip())
            self._apply_scope()

    def _apply_scope(self):
        """Scope set: apply it live to the proxy (and it's read by the
        next scan). Out-of-scope requests are never sent. An open History popup
        filters on this same scope, so refresh it too."""
        self.proxy.set_scope(self.scope_var.get())
        self._status(f'Scope applied: {self.scope_var.get().strip() or "(none)"}')
        self._wizard_react('magic')
        win = getattr(getattr(self, 'proxy_panel', None), '_history_win', None)
        if win is not None:
            try:
                win._rebuild_list()
            except Exception:
                pass

    def _proxy_show(self, flow):
        """Controller hook (UI thread): paint the trapped flow in the proxy panel
        and reflect the scan-paused state in the single state box by the loading
        bar — a yellow pause symbol while a request is held, cleared once the user
        forwards or drops it (which re-fires this with the next flow, or None when
        the queue empties). Only a pause is cleared, so a concluded/failed badge
        from a finished scan is never erased."""
        if getattr(self, 'proxy_panel', None) is not None:
            self.proxy_panel.show_item(flow)
        sb = getattr(self, 'status_box', None)
        if sb is not None and not getattr(self, '_scan_complete', False):
            if flow is not None:
                sb.pause()
            elif sb.state == 'pause':
                sb.clear()

    def _proxy_status(self, msg):
        """Controller hook (UI thread): reflect a proxy status line and re-sync the
        proxy toolbar (start/stop changes which buttons are enabled)."""
        if getattr(self, 'proxy_panel', None) is not None:
            self.proxy_panel.set_status(msg)
            self.proxy_panel._update_buttons()
        self._status(f'Proxy: {msg}')
        refresh_proxy_badge()

    def _start_proxy(self, startup=False) -> bool:
        """Start the proxy listener, falling back to the next free port when the
        configured one is taken (or answered by another program — e.g. a
        second MitMagick, or a WSL port forward). Tells the user when
        it had to switch or failed outright, instead of silently recording
        nothing. Returns whether the proxy is running."""
        if self.proxy.running():
            return True
        wanted = self.proxy.port
        ok = self.proxy.start_any()
        if ok and self.proxy.port == wanted:
            return True
        if ok:
            msg = (f'Proxy port {wanted} is unusable — {self.proxy.last_error}.\n\n'
                   f'MitMagick is listening on 127.0.0.1:{self.proxy.port} instead '
                   '(the browser opened by MitMagick uses it automatically). Set a '
                   'fixed port in Proxy Options ▸ Manage proxy if you point other tools at it.')
            title = 'Proxy port changed'
        else:
            msg = (f'The intercepting proxy could not start: '
                   f'{self.proxy.last_error}.\n\nNothing will be intercepted. '
                   'Close the program using the port or pick another one in '
                   'Proxy Options ▸ Manage proxy.')
            title = 'Proxy not running'
        self._status(f'Proxy: {msg.splitlines()[0]}')
        show = (lambda: messagebox.showwarning(title, msg, parent=self.root))
        if startup:
            self.root.after(800, show)         # once the main window is up
        else:
            show()
        return ok

    def _proxy_node(self, flow):
        """Controller hook (UI thread): record a completed proxied transaction as a
        SiteNode so it appears in the Site Structure tree, and add it to the proxy
        panel's traffic history."""
        if getattr(self, 'proxy_panel', None) is not None:
            try:
                self.proxy_panel.record_flow(flow)
            except Exception as e:
                # Never silently empty the History: say why a row is missing.
                self._status(f'Proxy history: could not record {flow.url[:80]} '
                             f'— {type(e).__name__}: {e}')
                dbg_exc('proxy history record failed', cat='proxy',
                        url=getattr(flow, 'url', ''))
        try:
            self._proxy_graph_add(flow)
        except Exception as e:
            # Never silently drop a node: say why the Site Structure missed it.
            self._status(f'Proxy graph: could not add {flow.url[:80]} '
                         f'— {type(e).__name__}: {e}')
            dbg_exc('proxy graph add failed', cat='proxy',
                    url=getattr(flow, 'url', ''))

    # Referrer-Policy values under which a same-origin request carries no
    # Referer or only the origin — the Referer then can't name the page.
    _PROXY_LOSSY_REFERRER = ('no-referrer', 'origin', 'strict-origin')
    _PROXY_REFERRER_TOKENS = (
        'no-referrer', 'no-referrer-when-downgrade', 'origin',
        'origin-when-cross-origin', 'same-origin', 'strict-origin',
        'strict-origin-when-cross-origin', 'unsafe-url')

    @staticmethod
    def _proxy_node_url(url, method):
        """The graph key for a proxied transaction: the URL itself for a GET (so
        a browsed page and the same page crawled are one node), `url [METHOD]`
        for any other method — a POST /login is its own node and never
        overwrites the login form the GET /login captured."""
        method = (method or 'GET').upper()
        return url if method == 'GET' else f'{url} [{method}]'

    @staticmethod
    def _proxy_endpoint(url):
        """`url` reduced to what makes two requests "the same node": scheme,
        host and path under `norm_url` — the query (and a non-route fragment)
        dropped, so POST /?t=1 and POST /?t=2 are one duplicate group."""
        return norm_url(urlparse(url)._replace(query='').geturl())

    def _proxy_graph_key(self, url, method='GET', exact=False):
        """The key of the node already in the graph that IS `url` (for `method`)
        under the crawler's normalisation (`norm_url`: no fragment, no trailing
        slash), or None. Lets a browsed page land on the node a scan (or an
        earlier visit) recorded for it — `https://x.com` vs `https://x.com/` —
        instead of forking a duplicate that its children then fail to nest
        under. A non-GET matches its own `url [METHOD]` node, else a crawled
        endpoint the scanner keyed by the bare URL with that same method.
        Failing an exact match, a node for the same endpoint with another (or
        no) query matches too (`_proxy_endpoint`) — query variants are one
        duplicate group; `exact=True` skips that fallback."""
        if not url:
            return None
        gp = self.graph_panel
        m = gp.graphs.get(gp._host_of(url))
        if not m:
            return None
        n = norm_url(url)
        cands = (url, n, n + '/')
        method = (method or 'GET').upper()
        if method == 'GET':
            hit = next((k for k in cands if k in m['nodes']), None)
        else:
            hit = next((k for k in (self._proxy_node_url(c, method)
                                    for c in cands) if k in m['nodes']), None)
            if hit is None:
                hit = next((k for k in cands if k in m['nodes'] and
                            (m['nodes'][k].req_method or '').upper() == method),
                           None)
        if hit is None and not exact:
            ep = self._proxy_endpoint(url)
            suffix = f' [{method}]'
            for k, node in m['nodes'].items():
                if node.dup_of:
                    continue
                base = k[:-len(suffix)] if k.endswith(suffix) else k
                if base.endswith(']') and ' [' in base:
                    continue          # another method's `url [METHOD]` node
                if base == k and (node.req_method or 'GET').upper() != method:
                    continue          # bare key of another method
                if self._proxy_endpoint(base) == ep:
                    hit = k
                    break
        # A duplicate (`#dup-N`) is never the node a URL resolves to — its
        # group's first node is (children/parents always attach there).
        return m['nodes'][hit].dup_root if hit is not None else None

    @classmethod
    def _proxy_referrer_lossy(cls, flow):
        """Whether the page this response delivers tells the browser to send no
        Referer / only the origin on its same-origin requests (Referrer-Policy
        header or <meta name="referrer">; the last recognised value wins, the
        meta tag over the header, as browsers apply them)."""
        vals = [t.strip().lower() for t in
                _header_get(flow.resp_headers, 'Referrer-Policy').split(',')]
        if 'html' in (flow.resp_ctype or '').lower():
            html = decoded_text(flow.resp_body, flow.resp_headers)[:65536]
            for tag in re.findall(r'<meta\b[^>]*>', html, re.I):
                if re.search(r'name\s*=\s*["\']?referrer\b', tag, re.I):
                    c = re.search(r'content\s*=\s*["\']?([\w-]+)', tag, re.I)
                    if c:
                        vals.append(c.group(1).lower())
        known = [v for v in vals if v in cls._PROXY_REFERRER_TOKENS]
        return bool(known) and known[-1] in cls._PROXY_LOSSY_REFERRER

    def _proxy_last_page(self, host):
        """The key of the last top-level navigation recorded on `host` and
        whether its page declared a lossy Referrer-Policy, or (None, False)."""
        gp = self.graph_panel
        key, lossy = self.__dict__.get('_proxy_last_nav', {}).get(
            host, (None, False))
        if key is None or key not in gp.graphs.get(host, {}).get('nodes', {}):
            return None, False
        return key, lossy

    def _proxy_referer_parent(self, flow, host, ref):
        """Parent for a new node from its Referer (no redirect pointed at it).

        - Referer names a node → that node.
        - FALLBACK HEURISTIC (Referrer-Policy): the Referer is absent, or only
          the origin of this host, AND the last page navigated on this host
          declared Referrer-Policy no-referrer / origin / strict-origin → that
          last page. Gated on the declared policy, because a bare-origin Referer
          is also what a real click on the home page sends; and skipped for a
          typed URL / bookmark (Sec-Fetch-Site: none), which stays a root.
          Per-element policies (rel=noreferrer, referrerpolicy=…) aren't seen.
        - Same-host Referer that never became a node (an SPA pushState route, or
          a page browsed before Clear / proxy start) → a placeholder 'page' node
          for it, created under the last page navigated on this host, so the
          request nests under the route it was made from.
        - Another host's Referer → returned as is; `_proxy_same_host_parent`
          then walks it back onto this host."""
        gp = self.graph_panel
        last, lossy = self._proxy_last_page(host)
        pr = urlparse(ref) if ref else None
        same = bool(ref) and gp._host_of(ref) == host
        origin_only = same and pr.path in ('', '/') and not pr.query
        typed = _header_get(flow.req_headers, 'Sec-Fetch-Site').lower() == 'none'
        if lossy and (not ref or origin_only) and not typed:
            return last
        if not ref:
            return None
        k = self._proxy_graph_key(ref)
        if k is not None:
            return k
        if same:
            return self._proxy_placeholder(ref, host, last)
        return ref

    def _proxy_placeholder(self, ref, host, parent):
        """Add (and return the key of) a placeholder node for a same-host page
        that was only ever seen as a Referer — typically an SPA client route
        (history.pushState) that the server never served. Typed 'page', with no
        captured request/response (scanned=False)."""
        gp = self.graph_panel
        if parent is not None and norm_url(parent) == norm_url(ref):
            parent = None
        node = SiteNode(url=ref, node_type='page', parent_url=parent)
        node.req_method = 'GET'
        node.req_url = ref
        node.text_content = ('(client-side route seen only as a Referer — '
                             'never requested through the proxy)')
        gp.add_node(node)
        if getattr(self, 'session', None) is not None:
            try:
                self.session.put_node(node)
            except Exception:
                pass
        return node.url

    def _proxy_same_host_parent(self, parent, host):
        """Keep the parent on the node's own host: a parent on another host (an
        SSO round-trip — /login → sso.test/auth → /callback) is walked up its
        parent chain to the nearest ancestor on `host` (/login). If the chain
        never returns to `host`, the other host's node stays as the parent when
        it is a node (an entry point reached from that site; a root of this
        host's tree), else None."""
        gp = self.graph_panel
        p, seen, first = parent, set(), None
        while p and p not in seen:
            h = gp._host_of(p)
            if h == host:
                return (p if p in gp.graphs.get(host, {}).get('nodes', {})
                        else self._proxy_graph_key(p))
            seen.add(p)
            n = gp.graphs.get(h, {}).get('nodes', {}).get(p)
            if n is None:
                k = self._proxy_graph_key(p)
                n = gp.graphs[h]['nodes'][k] if k is not None else None
            if n is None:
                break
            if first is None:
                first = n.url
            p = n.parent_url
        return first

    # <a href> and <form action> targets, for real-structure parenting: a page
    # nests under the first loaded page whose HTML actually links to it.
    _PROXY_HREF_RE = re.compile(
        r'''<(?:a|link|area)\b[^>]*?\bhref\s*=\s*["']([^"'>]+)["']''', re.I)
    _PROXY_ACTION_RE = re.compile(
        r'''<form\b[^>]*?\baction\s*=\s*["']([^"'>]+)["']''', re.I)

    @classmethod
    def _proxy_page_links(cls, base_url, html):
        """Absolute URLs of the <a href> / <form action> links in `html`
        (resolved against `base_url`), skipping non-navigations."""
        if not html:
            return []
        out = []
        for rx in (cls._PROXY_HREF_RE, cls._PROXY_ACTION_RE):
            for m in rx.finditer(html):
                href = (m.group(1) or '').strip()
                if (not href or href.startswith('#')
                        or href.lower().startswith(
                            ('javascript:', 'mailto:', 'tel:', 'data:', 'blob:'))):
                    continue
                try:
                    out.append(urljoin(base_url, href).split('#', 1)[0])
                except Exception:
                    pass
        return out

    def _proxy_resolve_parent(self, parent, new_key, host):
        """Keep `parent` on `host` (SSO walk-back) and never let a node nest under
        its own descendant — walking the parent chain, which may name pages that
        aren't nodes yet. Returns the safe parent key, or None for a root."""
        gp = self.graph_panel
        parent = self._proxy_same_host_parent(parent, host)
        p, seen = parent, set()
        while p and p not in seen:
            if p == new_key or norm_url(p) == norm_url(new_key):
                return None
            seen.add(p)
            n = gp.graphs.get(gp._host_of(p), {}).get('nodes', {}).get(p)
            if n is None:
                k = self._proxy_graph_key(p)
                n = (gp.graphs[gp._host_of(p)]['nodes'][k]
                     if k is not None else None)
            p = n.parent_url if n is not None else None
        return parent

    def _proxy_graph_add(self, flow):
        """Grow the Site Structure from one proxied transaction, the way a crawl
        does — the only difference being the user clicks instead of Selenium.

        - Parent = the browser's Referer (the page the request was made FROM), so
          subresources/XHR nest under their page and pages under the page that
          linked to them. A redirect's target nests under the redirect node, like
          the scanner's entrance → landing chain. Edge cases (Referrer-Policy
          fallback heuristic, SPA-route placeholders): `_proxy_referer_parent`.
        - The parent is always on the node's own host: a cross-host hop (SSO)
          is walked back to the nearest same-host ancestor
          (`_proxy_same_host_parent`).
        - URLs are matched with the crawler's normalisation. A revisit of a node
          that already holds a captured response (an earlier visit, a scanned
          page) never overwrites it — a second GET often comes back 304 with no
          body — but becomes a numbered duplicate beside it (`add_dup`: key
          `<key>#dup-N`, same parent, dup_of/dup_index set); children keep
          nesting under the first node. A node with no response yet (a Referer
          placeholder, an unsent/failed probe) is filled in place, keeping its
          place in the tree and crawl data. The method is part of the
          identity for non-GETs (`_proxy_node_url`): POST /login is a node of
          its own, so it never overwrites the form GET /login captured.
        - A top-level navigation shows that host's graph. Like the crawler (no
          scope → the entry's registrable domain only), a new host graph is
          seeded only by a navigation or by a host on the same site as the
          Target / an existing graph — so background browser chatter
          (captive-portal checks, telemetry) and third-party subresources
          (CDNs, analytics, fonts) stay in History. Otherwise the first such
          request claims the active graph and everything the user browses lands
          in a hidden one.
        - A node is never parented under its own descendant: a back-navigation
          whose Referer chain leads to the page itself (the graph was cleared or
          the proxy started mid-session) makes it a root instead."""
        gp = self.graph_panel
        url = flow.url
        ref = _header_get(flow.req_headers, 'Referer').split('#', 1)[0].strip()
        host = gp._host_of(url)
        nav = _proxy_is_navigation(flow)
        if host not in gp.graphs and not nav:
            tv = getattr(self, 'target_var', None)
            target = tv.get().strip() if tv is not None else ''
            site = _registrable_domain(host)
            known = list(gp.graphs) + ([gp._host_of(target)] if target else [])
            if not any(_registrable_domain(h) == site for h in known):
                return
        redirects = self.__dict__.setdefault('_proxy_redirects', {})
        key = self._proxy_graph_key(url, flow.method)
        node = (gp.graphs.get(host, {}).get('nodes', {}).get(key)
                if key is not None else None)
        # A query variant of a node (POST /?t=2 after /?t=1) is always a new
        # duplicate — even of a placeholder — never filled into its key.
        if node is not None and (self._proxy_has_response(node) or self.
                                 _proxy_graph_key(url, flow.method,
                                                  exact=True) is None):
            node = add_dup(gp.graphs[host]['nodes'], key,
                           SiteNode(url=key,
                                    node_type=self._proxy_node_type(flow)))
        elif node is None:
            new_key = self._proxy_node_url(url, flow.method)
            # Navigation (Referer) parent: a redirect target nests under the
            # redirect; otherwise under the Referer (see _proxy_referer_parent).
            nav_cand = redirects.pop(norm_url(url), None)
            if nav_cand is None:
                nav_cand = self._proxy_referer_parent(flow, host, ref)
            nav_parent = self._proxy_resolve_parent(nav_cand, new_key, host)
            # Real-structure parent: the first loaded page whose HTML links here.
            link_src = self.__dict__.get('_proxy_link_source', {}).get(
                norm_url(url))
            link_parent = None
            if link_src:
                lk = self._proxy_graph_key(link_src)
                link_parent = (self._proxy_resolve_parent(lk, new_key, host)
                               if lk is not None else None)
            # Active parent follows the panel's structure toggle; 'links' mode
            # falls back to the Referer parent when nothing known links here.
            mode = getattr(gp, 'structure_mode', 'navigation')
            parent = (link_parent if (mode == 'links' and link_parent is not None)
                      else nav_parent)
            node = SiteNode(url=new_key, node_type=self._proxy_node_type(flow),
                            parent_url=parent)
            node.nav_parent = nav_parent
            node.link_parent = link_parent
        node.req_method  = flow.method
        node.req_url     = url
        node.req_headers = dict(flow.req_headers)
        node.req_body    = decoded_text(flow.req_body, flow.req_headers)
        node.req_raw     = faithful_raw(flow.req_body, node.req_body)
        node.headers     = dict(flow.resp_headers)
        node.status_code = flow.status
        node.resp_status = flow.status
        node.resp_reason = flow.reason
        node.resp_headers = dict(flow.resp_headers)
        body = decoded_text(flow.resp_body, flow.resp_headers)
        node.resp_body   = body
        node.resp_raw    = faithful_raw(flow.resp_body, body)
        node.resp_bytes  = flow.media_fields().get('resp_bytes')
        node.content_type = flow.resp_ctype
        node.raw_html    = body
        node.text_content = body
        node.probe_state = 'ok' if flow.status is not None else 'error'
        node.scanned     = True
        # Remember where a redirect points so the follow-up request nests under
        # it. A form submit's redirect (POST /login → 302 /dashboard) nests the
        # landing page under the form's page instead (/login → /dashboard), the
        # POST itself staying a leaf beside it.
        if flow.status and 300 <= flow.status < 400:
            loc = _header_get(flow.resp_headers, 'Location')
            if loc:
                if len(redirects) > 200:
                    redirects.pop(next(iter(redirects)))
                via = node.dup_root
                if (flow.method or 'GET').upper() != 'GET' and node.parent_url:
                    via = node.parent_url
                redirects[norm_url(urljoin(url, loc))] = via
        # Record this page as the link-source for every same-host URL its HTML
        # links to (first loaded page wins) — powering real-structure parenting.
        if 'html' in (flow.resp_ctype or '').lower() and body:
            src = self.__dict__.setdefault('_proxy_link_source', {})
            for link in self._proxy_page_links(url, body):
                if gp._host_of(link) == host:
                    src.setdefault(norm_url(link), node.dup_root)
        gp.add_node(node)
        if nav:
            # The page now shown on this host — the fallback parent when its
            # Referrer-Policy strips the Referer (see _proxy_referer_parent).
            self.__dict__.setdefault('_proxy_last_nav', {})[host] = (
                node.dup_root, self._proxy_referrer_lossy(flow))
        if (nav and host != gp.active_host
                and not getattr(gp, '_scanning', False)):
            gp._activate(host)
        # Autosave this transaction (history row + graph node) to the store.
        if getattr(self, 'session', None) is not None:
            try:
                if getattr(self.proxy_panel, 'history', None):
                    self.session.put_history(self.proxy_panel.history[-1])
                self.session.put_node(node)
            except Exception:
                pass

    # ─────────────────────────────────────────────────────────────────────
    # Context / User / Replacer / Breakpoint management — the handlers the
    # frontend's gui.py selectors and the Replacer/Breakpoint/Context dialogs
    # call. gui.py owns the widgets; these own the logic + persistence. Every
    # mutation writes through to the SQLite session store immediately.
    # ─────────────────────────────────────────────────────────────────────
    def list_contexts(self) -> list:
        """[{'id','name'}] for the Context selector (frontend)."""
        return [{'id': c.id, 'name': c.name} for c in self.contexts]

    def list_users(self, context_id) -> list:
        """[{'id','name','enabled'}] for the users of `context_id` (frontend)."""
        ctx = next((c for c in self.contexts if c.id == context_id), None)
        if ctx is None:
            return []
        return [{'id': u.id, 'name': u.name, 'enabled': u.enabled}
                for u in ctx.users]

    def active_context(self):
        """The currently-selected Context object, or None."""
        return next((c for c in self.contexts
                     if c.id == self.active_context_id), None)

    def forced_user(self):
        """The currently-forced User object (within the active context), or None.
        A None/'' forced_user_id means 'no forced user'."""
        ctx = self.active_context()
        if ctx is None or not self.forced_user_id:
            return None
        return ctx.user(self.forced_user_id)

    def on_context_selected(self, context_id):
        """Frontend selector hook: make `context_id` the active context (''/None
        clears it). Resets the forced user, since users are per-context."""
        self.active_context_id = context_id or ''
        self.forced_user_id = ''
        if getattr(self, 'session', None) is not None:
            try:
                self.session.set_meta('active_context_id', self.active_context_id)
                self.session.set_meta('forced_user_id', '')
            except Exception:
                pass
        self._status(f'Active context: '
                     f'{getattr(self.active_context(), "name", "(none)")}')

    def on_force_user_selected(self, user_id):
        """Frontend selector hook: force requests to authenticate as `user_id`
        within the active context (None/'' = no forced user)."""
        self.forced_user_id = user_id or ''
        if getattr(self, 'session', None) is not None:
            try:
                self.session.set_meta('forced_user_id', self.forced_user_id)
            except Exception:
                pass
        u = self.forced_user()
        self._status(f'Forced user: {getattr(u, "name", "(none)")}')

    def active_credential(self):
        """The credential outgoing in-scope requests should authenticate as
        (feature #8 / Context): the forced user's credentials when a user is
        forced, else the active context's own auth, else None. A 'none'/empty
        credential counts as None."""
        def _real(cred):
            return cred if cred and (cred.get('type') not in (None, 'none')) else None
        u = self.forced_user()
        if u is not None:
            c = _real(u.credentials)
            if c:
                return c
        ctx = self.active_context()
        if ctx is not None:
            return _real(ctx.auth)
        return None

    def forced_auth(self, url):
        """The (headers, transport_kwargs) to apply to an outgoing request to `url`
        for the active context / forced user (features #9/#8). Empty-empty when
        nothing applies (byte-for-byte no-op). This is the provider the proxy relay
        consults per request; the decision itself is the pure forced_auth_for()."""
        return forced_auth_for(self.active_context(), self.forced_user(), url)

    def active_csrf_config(self):
        """The anti-CSRF config (feature #7) for replay/fuzz auto-refresh:
        {'fields': [names]} from the active context's session, or the default
        token-name list when no context is active. Frontend's Repeater/Fuzzer pass
        this as `csrf=` to send_raw_request when 'Auto-refresh CSRF' is on."""
        ctx = self.active_context()
        if ctx is not None and (ctx.session.get('csrf_fields')):
            return {'fields': list(ctx.session['csrf_fields'])}
        return {'fields': list(blank_session_config()['csrf_fields'])}

    def save_context(self, ctx):
        """Insert or update a Context (by id) and persist it."""
        self.contexts = [c for c in self.contexts if c.id != ctx.id] + [ctx]
        if getattr(self, 'session', None) is not None:
            try:
                self.session.put_context(ctx)
            except Exception:
                pass

    def delete_context(self, ctx_id):
        """Remove a Context and persist the removal."""
        self.contexts = [c for c in self.contexts if c.id != ctx_id]
        if self.active_context_id == ctx_id:
            self.on_context_selected('')
        if getattr(self, 'session', None) is not None:
            try:
                self.session.delete_context(ctx_id)
            except Exception:
                pass

    def set_replacer_rules(self, rules):
        """Replace the Replacer rule list, push it into the live proxy, and persist
        the whole set (frontend's Replacer dialog calls this on every edit)."""
        self.replacer_rules = list(rules or [])
        self.proxy.set_replacer_rules(self.replacer_rules)
        if getattr(self, 'session', None) is not None:
            try:
                for tbl_rule in self.session.load_replacer():
                    self.session.delete_replacer(tbl_rule.id)
                for rule in self.replacer_rules:
                    self.session.put_replacer(rule)
            except Exception:
                pass

    def set_breakpoints(self, rules):
        """Replace the conditional-breakpoint rule list, push it into the live
        proxy, and persist it (frontend's Breakpoint dialog calls this)."""
        self.breakpoints = list(rules or [])
        self.proxy.set_breakpoints(self.breakpoints)
        if getattr(self, 'session', None) is not None:
            try:
                for tbl_rule in self.session.load_breakpoints():
                    self.session.delete_breakpoint(tbl_rule.id)
                for rule in self.breakpoints:
                    self.session.put_breakpoint(rule)
            except Exception:
                pass

    def annotate_history(self, rec_id, annotation):
        """Persist a tag/note/flag edit for a history record (the History popup
        calls this after updating the in-memory record dict)."""
        if getattr(self, 'session', None) is not None:
            try:
                self.session.update_annotation(rec_id, annotation)
            except Exception:
                pass

    def import_har(self, path=None):
        """Load a .har capture (feature #4) into the proxy history AND the graph.
        With no path, prompts for a file. Frontend's menu item calls this."""
        if not path:
            path = filedialog.askopenfilename(
                parent=self.root, title='Import HAR capture',
                filetypes=[('HAR', '*.har'), ('JSON', '*.json'),
                           ('All files', '*.*')])
        if not path:
            return
        # Extension pre-check (Tk, before the popup): reject an unsupported type
        # outright with a specific warning.
        name = os.path.basename(path)
        if os.path.splitext(path)[1].lower() not in ('.har', '.json'):
            messagebox.showwarning(
                'Wrong file type',
                f'Import HAR expects a .har or .json file — "{name}" '
                f"isn't a supported type.", parent=self.root)
            return
        # Interactive bits stay on the Tk thread, BEFORE the worker: ask whether to
        # replace vs merge the existing graph (proxy history is additive either
        # way), and clear it on "replace". Only ask when the graph is non-empty.
        if self.graph_panel.nodes:
            choice = messagebox.askyesnocancel(
                'Import HAR',
                'Replace the current site graph with this capture?\n\n'
                'Yes = clear the existing graph first\n'
                'No = merge into it\n'
                'Cancel = abort import',
                parent=self.root)
            if choice is None:            # Cancel → abort
                return
            if choice:                    # Yes → clear the graph (and stored nodes)
                self.graph_panel.clear()
                if getattr(self, 'session', None) is not None:
                    try:
                        self.session.clear_nodes()
                    except Exception:
                        pass
        try:
            est = max(1, os.path.getsize(path) // 1500)   # rough entry estimate
        except Exception:
            est = 50
        p = ProgressPopup(self.root, title='Import HAR', icon_path=_icon_file(),
                          expected_steps=est)

        def work():
            try:
                self.ui_call(lambda: p.set_status('Reading file…'))
                with open(path, 'r', encoding='utf-8') as fh:
                    text = fh.read()
                try:
                    data = json.loads(text)         # distinguish broken JSON…
                except Exception:
                    raise _OpWarning(
                        'Could not read file',
                        f'Could not read {name}: the file is corrupted or '
                        f'not valid JSON.')
                if not _is_har_dict(data):           # …from wrong shape
                    raise _OpWarning(
                        'Invalid HAR',
                        f"{name} isn't valid HAR data (not in the expected "
                        f'HAR format).')
                records = parse_har(data)            # pure — off the Tk thread
                total = len(records)
                self.ui_call(lambda: p.log(f'Parsed HAR: {total} entries',
                                           advance=0))
                done = 0
                for i in range(0, total, 50):
                    batch = records[i:i + 50]
                    self._ui_sync(lambda b=batch: self._apply_import_batch(b),
                                  popup=p)
                    done += len(batch)
                    self.ui_call(lambda d=done, k=len(batch): p.log(
                        f'Imported {d}/{total} transactions', advance=k))
                self.ui_call(lambda: (self._status(
                    f'Imported {total} transactions from HAR.'),
                    p.finish(ok=True,
                             msg=f'Imported {total} transactions from HAR')))
            except _ProgressAborted:
                return
            except _OpWarning as w:
                self.ui_call(lambda w=w: self._op_warn(p, w.title, w.message))
            except Exception as e:
                self.ui_call(lambda e=e: self._op_warn(
                    p, 'Import failed', f'Could not import {name}: {e}'))
        threading.Thread(target=work, daemon=True).start()

    def _apply_import_batch(self, batch):
        """Apply a batch of parsed HAR records to history, session and graph — ON
        THE TK THREAD (via _ui_sync). Mirrors the per-record work the serial
        import used to do inline."""
        panel = getattr(self, 'proxy_panel', None)
        for rec in batch:
            # A WebSocket upgrade/connection row (GET→101 with Upgrade: websocket)
            # carries the handshake: re-register it into the controller's bounded
            # store so the History popup's "Send to WS Repeater" prefill finds it.
            if _is_ws_upgrade_record(rec) and getattr(self, 'proxy', None) is not None:
                try:
                    self.proxy.record_ws_handshake(
                        rec.get('url', ''), rec.get('req_headers') or {},
                        conn_id=rec.get('id'))
                except Exception:
                    dbg_exc('HAR import: record WS handshake failed', cat='app',
                            url=rec.get('url', ''))
            if panel is not None:
                panel.history.append(rec)
                if getattr(panel, '_history_win', None) is not None:
                    try:
                        panel._history_win.add_row(rec)
                    except Exception:
                        dbg_exc('HAR import: add history row failed', cat='app')
            if getattr(self, 'session', None) is not None:
                try:
                    self.session.put_history(rec)
                except Exception:
                    dbg_exc('HAR import: session put_history failed', cat='app',
                            url=rec.get('url', ''))
            # Mirror into the site graph.
            try:
                node = ProxyPanel.build_node(
                    rec['method'], rec['url'], rec.get('req_headers', {}),
                    rec.get('req_body', ''), rec.get('status'),
                    rec.get('reason', ''), rec.get('resp_headers', {}),
                    rec.get('resp_body', ''))
                self._har_graph_add(node)
            except Exception:
                dbg_exc('HAR import: graph add failed', cat='app',
                        url=rec.get('url', ''))

    def _har_graph_add(self, node):
        """Add one HAR-imported node to the site graph under the proxy's revisit
        rule: an entry for a request that is already a node (norm_url + method,
        `_proxy_graph_key`) holding a response becomes a numbered duplicate
        beside it (`add_dup`) — a HAR's 200 then 304 keeps the first body — while
        a node with no response yet is filled in place, keeping its place in the
        tree. The Referer parent resolves to the group's first node; a non-GET
        clashing with another method's bare-URL node is keyed `url [METHOD]`."""
        gp = self.graph_panel
        method = (node.req_method or 'GET').upper()
        if not node.parent_url and method != 'GET':
            # A form posting to its own page (POST /login, Referer /login):
            # build_node drops the self-Referer; the proxy nests it under the
            # form page, so do the same.
            node.parent_url = (_header_get(node.req_headers, 'Referer')
                               .split('#', 1)[0].strip() or None)
        if node.parent_url:
            pk = self._proxy_graph_key(node.parent_url)
            if pk is not None:
                node.parent_url = pk
        key = self._proxy_graph_key(node.wire_url, method)
        if key is not None:
            old = gp.graphs[gp._host_of(key)]['nodes'][key]
            if self._proxy_has_response(old) or self._proxy_graph_key(
                    node.wire_url, method, exact=True) is None:
                add_dup(gp.graphs[gp._host_of(key)]['nodes'], key, node)
            else:
                node.url = key
                node.parent_url = old.parent_url
                node.dup_index = old.dup_index
        elif node.url in gp.graphs.get(gp._host_of(node.url), {}).get('nodes', {}):
            node.url = self._proxy_node_url(node.wire_url, method)
        gp.add_node(node)
        if getattr(self, 'session', None) is not None:
            try:
                self.session.put_node(node)
            except Exception:
                pass

    def export_har(self, path=None, records=None):
        """Export the proxy history (feature #4, reverse of import_har) to a
        .har file. With no path, prompts for one. With `records`, only those rows
        (History ▸ Export selected as HAR); else all of it (Export all as HAR).
        ProxyPanel.on_export_har is wired to this."""
        if records is not None:
            history = records
        else:
            panel = getattr(self, 'proxy_panel', None)
            history = getattr(panel, 'history', None) if panel is not None else None
        if not history:
            messagebox.showinfo('Export HAR', 'No proxy history to export.',
                                parent=self.root)
            return
        if not path:
            path = filedialog.asksaveasfilename(
                parent=self.root, title='Export HAR capture',
                defaultextension='.har',
                filetypes=[('HAR', '*.har'), ('JSON', '*.json'),
                           ('All files', '*.*')])
        if not path:
            return
        # Snapshot the (Tk-side) history + handshakes now, then serialize + write on
        # a worker thread. WS rows have method 'WS→' / 'WS←'; pass the captured
        # upgrade headers so the HAR carries the real handshake (incl. any
        # X-Forwarded-For) instead of a placeholder.
        snapshot = list(history)
        total = len(snapshot)
        ws_urls = {r.get('url', '') for r in snapshot
                   if str(r.get('method', '')).startswith('WS') and r.get('url')}
        ws_handshakes = {u: self.proxy.ws_handshake(u) for u in ws_urls}
        # Per connection too (key = ws_conn), for frames whose upgrade row isn't
        # in the history any more — each keeps its own connection's handshake.
        ws_conns = {(r['ws_conn'], r.get('url', '')) for r in snapshot
                    if str(r.get('method', '')).startswith('WS')
                    and r.get('ws_conn') is not None}
        for c, u in ws_conns:
            ws_handshakes[c] = self.proxy.ws_handshake(u, conn_id=c)
        p = ProgressPopup(self.root, title='Export HAR', icon_path=_icon_file(),
                          expected_steps=3)

        def work():
            try:
                self.ui_call(lambda: p.log(
                    f'Serializing {total} transactions…', advance=1))
                har = build_har(snapshot, ws_handshakes=ws_handshakes)  # pure
                self.ui_call(lambda: p.log('Writing HAR file…', advance=1))
                with open(path, 'w', encoding='utf-8') as fh:
                    json.dump(har, fh, ensure_ascii=False, indent=2)
                self.ui_call(lambda: (self._status(
                    f'Exported {total} transactions to HAR.'),
                    p.finish(ok=True,
                             msg=f'Exported {total} transactions to HAR')))
            except _ProgressAborted:
                return
            except Exception as e:
                self.ui_call(lambda e=e: self._op_warn(
                    p, 'Export failed', f'Could not write the HAR file: {e}'))
        threading.Thread(target=work, daemon=True).start()

    def _delete_history(self, ids):
        """Drop history rows from the session store (History popup → Clear)."""
        if getattr(self, 'session', None) is not None:
            for rid in ids or []:
                try:
                    self.session.delete_history(rid)
                except Exception:
                    pass

    def _clear_history(self):
        """Wipe all stored history (History popup → Clear All)."""
        if getattr(self, 'session', None) is not None:
            try:
                self.session.clear_history()
            except Exception:
                pass

    def _proxy_ws(self, meta):
        """Controller hook (UI thread): record one WebSocket frame or SSE event
        (feature #1) into the proxy history. `meta` = {url, kind, direction,
        opcode_name, text, size}. Shown in the History popup with method 'WS'/'SSE'
        and the direction/opcode noted."""
        panel = getattr(self, 'proxy_panel', None)
        if panel is None:
            return
        kind = (meta.get('kind') or 'ws').upper()
        direction = meta.get('direction', '')
        op = meta.get('opcode_name', '')
        text = meta.get('text', '') or ''
        url = meta.get('url', '') or ''
        size = meta.get('size', 0)
        # A frame is ONE message in ONE direction — not an HTTP request+response.
        # Show a concise frame-info line (real opcode/fin/len/masked) on the one
        # side the message travels, its decoded payload under it, and leave the
        # other side empty. fin/masked are present for WS frames, absent for SSE.
        is_out = direction == '→'
        info = ws_frame_info_line(op, size, fin=meta.get('fin'),
                                  masked=meta.get('masked'))
        rec = {
            'id': next(ProxyFlow._ids),
            'source': 'proxy',
            'method': f'{kind}{direction}',          # e.g. 'WS→' / 'SSE←'
            'url': url,
            'status': None,
            'reason': op,
            'req_size': size if is_out else 0,
            'resp_size': 0 if is_out else size,
            'req_headers': {}, 'resp_headers': {},
            'req_head': info if is_out else '',
            'req_body': text if is_out else '',
            'resp_head': '' if is_out else info,
            'resp_body': '' if is_out else text,
            'tags': [], 'note': '', 'flag': '',
        }
        # Carry the real fin/masked for faithful HAR export (display uses `info`).
        if meta.get('fin') is not None:
            rec['ws_fin'] = bool(meta.get('fin'))
        if meta.get('masked') is not None:
            rec['ws_masked'] = bool(meta.get('masked'))
        # The connection this frame belongs to (= its upgrade row's id), so two
        # sockets to the same url stay apart in history, HAR and replay.
        if meta.get('conn_id') is not None:
            rec['ws_conn'] = meta['conn_id']
        panel.history.append(rec)
        if getattr(panel, '_history_win', None) is not None:
            try:
                panel._history_win.add_row(rec)
            except Exception:
                pass
        if getattr(self, 'session', None) is not None:
            try:
                self.session.put_history(rec)
            except Exception:
                pass

    def _ws_trap_show(self, trap):
        """Controller hook (UI thread): show a held WebSocket frame. Primary path
        is the Proxy panel's own intercept boxes (show_ws_trap), mirroring the
        HTTP Intercept flow; the standalone WSInterceptDialog is kept only as a
        fallback for when the panel isn't present. `trap` is None to clear."""
        panel = getattr(self, 'proxy_panel', None)
        if panel is not None and hasattr(panel, 'show_ws_trap'):
            panel.show_ws_trap(trap)
            return
        win = getattr(self, '_ws_intercept_win', None)
        if win is None or not win.winfo_exists():
            if trap is None:
                return
            self._ws_intercept_win = WSInterceptDialog(self.root, self.proxy)
            win = self._ws_intercept_win
        win.show_trap(trap)

    def _ws_count_change(self, depth):
        """Controller hook (UI thread): the held/queued WS count changed while a
        frame is already shown — refresh ONLY the panel's count line (the body is
        left untouched so a mid-edit payload survives). Routed to the Proxy panel;
        the standalone WSInterceptDialog fallback has no count line to update."""
        panel = getattr(self, 'proxy_panel', None)
        if panel is not None and hasattr(panel, '_refresh_ws_count'):
            panel._refresh_ws_count(depth)

    @staticmethod
    def _proxy_has_response(node):
        """Whether `node` already holds a captured response, so a new request to
        it must become a duplicate instead of overwriting it. A Referer-only
        placeholder, an unsent POST or a failed probe has none."""
        return node.resp_status is not None or node.status_code is not None

    @staticmethod
    def _proxy_node_type(flow):
        """Classify a proxied transaction into a node type for the tree icon. The
        browser's Sec-Fetch-Dest says what the request was for, so a fetch/XHR
        is an 'endpoint' (as the scanner records it) whatever it returns."""
        ct = (flow.resp_ctype or '').lower()
        path = (urlparse(flow.url).path or '').lower()
        dest = _header_get(flow.req_headers, 'Sec-Fetch-Dest').lower()
        if flow.status and 300 <= flow.status < 400:
            return 'redirect'
        if dest in ('script', 'worker', 'sharedworker', 'serviceworker') \
                or 'javascript' in ct or path.endswith('.js'):
            return 'script'
        if dest in ('style', 'image', 'font', 'audio', 'video', 'track',
                    'manifest', 'object', 'embed'):
            return 'file'
        if dest == 'empty':
            return 'endpoint'
        if 'html' in ct:
            return 'page'
        if any(path.endswith(e) for e in ('.css', '.png', '.jpg', '.jpeg', '.gif',
                                          '.svg', '.ico', '.woff', '.woff2', '.ttf')):
            return 'file'
        if 'json' in ct or 'xml' in ct:
            return 'endpoint'
        return 'page'

    # ── Show-Element popup (one reused window) ───────────────────────
    # ── open the system browser through the proxy ────────────────────
    def _open_browser(self):
        """Launch the system browser routed through the proxy (CA trusted) so the
        user can browse and the proxy intercepts. Opens the SELECTED node's URL
        if one is selected, else the target if set, otherwise a blank page."""
        node = getattr(getattr(self, 'info_panel', None), 'node', None)
        # req_url: a non-GET proxied node's key is 'url [METHOD]' (not openable).
        if node is not None:
            url = node.req_url or node.url
            url = self._browser_url_for(url, node)   # ws/wss → its origin HTML page
        else:
            tv = getattr(self, 'target_var', None)
            url = tv.get().strip() if tv is not None else ''
        self._open_url_in_browser(url)

    @staticmethod
    def _browser_url_for(url, node):
        """The page to open for `url`: a WebSocket connection node (ws://|wss://)
        resolves to its ORIGIN HTML page (via the handshake), since the wss
        endpoint isn't browsable; any other url is returned unchanged."""
        try:
            if url and urlparse(url).scheme in ('ws', 'wss'):
                return ws_origin_page(url, getattr(node, 'req_headers', None) or {})
        except Exception:
            pass
        return url

    def open_node_in_browser(self, node):
        """Open `node`'s URL in a proxied browser so the user can watch the live
        response being generated. Wired to the Site Structure / Node Inspector
        'Open in Browser' action."""
        if node is None:
            messagebox.showinfo('No Node', 'Select a node first.')
            return
        url = node.req_url or node.url
        if not url:
            messagebox.showinfo('Open in Browser', 'This node has no URL to open.')
            return
        url = self._browser_url_for(url, node)       # ws/wss → its origin HTML page
        self._open_url_in_browser(url, node=node)

    def _open_console(self, initial_url=None):
        """Open the JavaScript Console. `initial_url` (a node's URL from the Site
        Structure / Node Inspector) pre-fills the URL box; None (from the Proxy
        panel) opens it empty."""
        ConsoleDialog(self.root, initial_url or '')

    def _open_url_in_browser(self, url, node=None):
        """Launch the system browser at `url` through the proxy (CA trusted),
        best-effort across Firefox then Chromium; falls back to a message with the
        CA path + manual steps. When `node` is given, its saved request cookies are
        seeded into the proxy for this host, so an authenticated node opens to its
        real page instead of a login redirect (the fresh browser has no session)."""
        if not self._start_proxy():
            return                  # the user was told why; don't open a dead proxy
        if node is not None and self.proxy is not None:
            try:
                host = urlparse(url).hostname or ''
                hdrs = getattr(node, 'req_headers', None) or {}
                cookie = next((v for k, v in hdrs.items()
                               if k.lower() == 'cookie'), '')
                self.proxy.set_cookie_seed(host, cookie)
                dbg('seeded request cookie for browser open', cat='app',
                    host=host, has_cookie=bool(cookie))
            except Exception:
                dbg_exc('cookie seed for browser open failed', cat='app')
        port = self.proxy.port
        dbg_info('opening proxied browser', cat='app', url=url, port=port)
        try:
            if self._launch_firefox(url, port) or self._launch_chromium(url, port):
                return
        except Exception as e:
            self._status(f'Browser launch error: {e}')
            dbg_exc('browser launch failed', cat='app', url=url, port=port)
        messagebox.showinfo(
            'Open Browser',
            'Could not auto-launch a browser through the proxy.\n\n'
            f'Point your browser at proxy 127.0.0.1:{port} and trust the CA at:\n'
            f'{PROXY_CA_CERT}')

    def _launch_firefox(self, url, port):
        """Launch Firefox/Firefox-ESR in a dedicated MitMagick profile configured
        to use the proxy, with the CA imported (certutil) and enterprise roots
        enabled. Returns True if launched."""
        exe = find_browser('firefox')
        if not exe:
            return False
        profile = SETTINGS_DIR / 'browser-profile'
        profile.mkdir(parents=True, exist_ok=True)
        prefs = (
            'user_pref("network.proxy.type", 1);\n'
            'user_pref("network.proxy.http", "127.0.0.1");\n'
            f'user_pref("network.proxy.http_port", {port});\n'
            'user_pref("network.proxy.ssl", "127.0.0.1");\n'
            f'user_pref("network.proxy.ssl_port", {port});\n'
            'user_pref("network.proxy.share_proxy_settings", true);\n'
            'user_pref("network.proxy.allow_hijacking_localhost", true);\n'
            'user_pref("security.enterprise_roots.enabled", true);\n'
            # A CA imported into the profile is trusted for normal validation, but
            # Firefox's STATIC KEY PINNING for HSTS-preloaded sites (Google,
            # Mozilla, …) is only overridden by an OS/enterprise-store root — so
            # those sites would fail MITM interception with
            # MOZILLA_PKIX_ERROR_MITM_DETECTED. Disable pin enforcement in this
            # throwaway pentest profile so interception works everywhere.
            'user_pref("security.cert_pinning.enforcement_level", 0);\n'
            # Don't let Firefox second-guess our CA as hostile interception.
            'user_pref("security.certerrors.mitm.priming.enabled", false);\n'
            'user_pref("security.certerrors.mitm.auto_enable_enterprise_roots", false);\n'
            'user_pref("browser.shell.checkDefaultBrowser", false);\n'
            'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n')
        try:
            (profile / 'user.js').write_text(prefs, encoding='utf-8')
        except Exception:
            dbg_exc('writing Firefox proxy profile user.js failed', cat='app',
                    profile=str(profile))
        self._ensure_firefox_ca_trust(profile)
        argv = [exe, '--no-remote', '--profile', str(profile)]
        if url:
            argv.append(url)
        self._browser_proc = subprocess.Popen(argv)
        self._status(f'Firefox launched through proxy 127.0.0.1:{port}')
        return True

    def _ensure_firefox_ca_trust(self, profile):
        """Make MitMagick's own Firefox profile trust the proxy CA:
          1. import it into the profile's NSS db with Mozilla certutil;
          2. else rely on the system trust store, which the profile reads through
             security.enterprise_roots.enabled — already there, or installed now
             via passwordless sudo / pkexec;
          3. else warn with the fix steps, since HTTPS interception fails."""
        if install_ca_into_nss_profile(profile):
            return
        if ca_trusted_by_os():
            return
        if install_ca_os_trust(interactive=False):
            self._status('MitMagick CA installed into the OS trust store.')
            return
        messagebox.showwarning('Trust the MitMagick CA', ca_trust_hint())

    @staticmethod
    def _install_ca_into_firefox_profile(profile) -> bool:
        """Import the proxy CA into a Firefox profile's NSS db (NSS certutil
        only). Kept for callers; see install_ca_into_nss_profile."""
        return install_ca_into_nss_profile(profile)

    def _install_ca_system_noninteractive(self) -> bool:
        """Install the CA into the OS trust store without a manual prompt where
        possible. Kept for callers; see install_ca_os_trust."""
        ok = install_ca_os_trust(interactive=False)
        if ok:
            self._status('MitMagick CA installed into the OS trust store.')
        return ok

    def _launch_chromium(self, url, port):
        """Launch Chromium/Chrome through the proxy in a dedicated profile,
        ignoring cert errors (so the minted leaf certs are accepted). Returns True
        if launched."""
        exe = find_browser('chromium')
        if not exe:
            return False
        udd = str(SETTINGS_DIR / 'chromium-profile')
        argv = [exe, f'--proxy-server=127.0.0.1:{port}',
                f'--user-data-dir={udd}', '--ignore-certificate-errors',
                '--no-first-run', '--no-default-browser-check']
        if url:
            argv.append(url)
        self._browser_proc = subprocess.Popen(argv)
        self._status(f'Chromium launched through proxy 127.0.0.1:{port}')
        return True

    def _open_settings(self, initial_tab=None):
        """Open the Settings dialog (raising the existing one if already open).
        `initial_tab='logs'` opens straight on the Logs tab."""
        if self._settings_popup is not None and self._settings_popup.winfo_exists():
            if initial_tab == 'logs':
                self._settings_popup.select_logs()
            self._settings_popup.lift()
            self._settings_popup.focus_force()
            return
        self._settings_popup = SettingsDialog(
            self.root, self.settings, self._apply_settings_patch, self.ai,
            get_log=self._get_log, clear_log=self._clear_log,
            initial_tab=initial_tab)

    def _apply_settings_patch(self, patch):
        """Merge a settings popup's changed keys into the live settings, persist
        and apply them. Every settings popup hands over only its own keys, so
        several open at once never clobber each other with stale copies."""
        s = dict(self.settings)
        s.update(patch)
        save_settings(s)
        self._on_settings_apply(s)

    def _open_manage(self, key, cls, parent=None, **kw):
        """Open (or raise the already-open) Manage popup `key` of class `cls`
        over `parent` (default: the main window)."""
        popups = self.__dict__.setdefault('_manage_popups', {})
        win = popups.get(key)
        if win is not None and win.winfo_exists():
            win.lift()
            win.focus_force()
            return win
        popups[key] = cls(parent or self.root, self.settings,
                          self._apply_settings_patch, **kw)
        return popups[key]

    def _open_manage_ai(self, parent=None):
        """Guidance ▸ AI-Helper ▸ Manage AI — provider, Ollama model / host or
        Claude model, Wizard toggle."""
        return self._open_manage(
            'ai', AISettingsDialog, parent,
            on_clear_wizard_chat=self._wizard_clear_chat,
            on_clear_wizard_memory=self._wizard_clear_memory)

    def _open_manage_proxy(self):
        """Proxy Options ▸ Manage proxy — listen port + interception CA, plus the
        send-side controls folded in from the old Manage submenu (CRLF body,
        WS Intercept, system proxy, Add-Headers editor). The panel drives the live
        WS Intercept toggle; _apply_headers persists + activates the headers."""
        return self._open_manage('proxy', ProxySettingsDialog,
                                 panel=getattr(self, 'proxy_panel', None),
                                 on_apply_headers=self._apply_headers,
                                 on_apply_replace=self._apply_replace_headers)

    def _open_manage_browser_scan(self):
        """Scan Settings ▸ Manage browser-scan — concurrency + safe-path whitelist."""
        return self._open_manage('browser_scan', BrowserScanDialog)

    def _open_manage_fuzzer_scan(self):
        """Scan Settings ▸ Manage fuzzer-scan — the Fuzzing pass's path wordlist."""
        return self._open_manage('fuzzer_scan', FuzzerScanDialog)

    def _open_manage_tech_scan(self):
        """Scan Settings ▸ Manage tech-scan — the paths + WAF payload the Tech Scan
        actively sends."""
        return self._open_manage('tech_scan', TechScanDialog)

    def open_log_viewer(self):
        """Open Settings on the Logs tab — wired to every on-screen log/status
        line (status bar, popup status labels) via set_log_viewer / bind_log_click.
        Returns the Settings dialog so a modal caller can restore its grab when it
        closes."""
        self._open_settings(initial_tab='logs')
        return self._settings_popup

    def _apply_headers(self, text):
        """Persist + activate the custom headers (used by every request path).
        Driven by the Add-headers editor folded into the Manage Proxy popup
        (ProxySettingsDialog, via on_apply_headers)."""
        self.settings['custom_headers'] = text
        save_settings(self.settings)
        set_custom_headers(text)
        self._status('Custom headers updated (%d header(s)).' % len(custom_headers()))

    def _apply_replace_headers(self, text, add):
        """Persist + activate the Replace-header rules (used by every request
        path). `add` True = add-or-overwrite; False = only replace a header
        already present (never add a missing one)."""
        self.settings['replace_headers'] = text
        self.settings['replace_headers_add'] = bool(add)
        save_settings(self.settings)
        set_replace_headers(text, bool(add))
        rules, add_on = replace_headers()
        self._status('Replace headers updated (%d rule(s), add-if-absent %s).'
                     % (len(rules), 'ON' if add_on else 'OFF'))

    def _wizard_clear_chat(self):
        """Settings cleared the chat-history file — also reset an open Wizard's
        current chat (transcript + session)."""
        win = getattr(self, '_wizard_win', None)
        if win is not None and win.winfo_exists():
            try:
                win._forget()
            except Exception:
                pass

    def _wizard_clear_memory(self):
        """Settings cleared the distilled memory — also drop an open Wizard's
        in-session copy so it stops being injected as context."""
        win = getattr(self, '_wizard_win', None)
        if win is not None and win.winfo_exists():
            try:
                win.forget_memory()
            except Exception:
                pass

    @staticmethod
    def _make_ai_client(s):
        """Build the Wizard's `chat_stream` backend for the configured provider:
        the Claude Code CLI (persistent headless session, no API key) or a local
        Ollama server."""
        if s.get('ai_provider') == 'claude':
            return claude_cli(
                model=s.get('claude_model', 'default'),
                temperature=s.get('temperature', 0.7),
            )
        engine = s.get('ollama_engine') or 'ollama'
        if engine != 'ollama':
            # llama.cpp / Strata: the OpenAI-style API at the configured host.
            return openai_local(
                model=s.get('wizard_model', ''),
                host=s.get('ollama_host', ''),
                temperature=s.get('temperature', 0.7),
                top_p=s.get('top_p'),
                num_ctx=s.get('num_ctx'),
                engine=engine,
            )
        return ollama(
            model=s.get('wizard_model', ''),
            host=s.get('ollama_host', ''),
            temperature=s.get('temperature', 0.7),
            top_p=s.get('top_p'),
            num_ctx=s.get('num_ctx'),
        )

    @staticmethod
    def _active_model(s):
        """The model the Wizard chats through, for the configured provider."""
        if s.get('ai_provider') == 'claude':
            return s.get('claude_model', 'default')
        return s.get('wizard_model', '')

    def _on_settings_apply(self, s):
        """Apply newly-saved settings: rebuild the AI client (the provider may have
        changed), update concurrency limits and the proxy port (restarting the
        listener if it changed)."""
        self.settings = s
        set_tech_probes(s.get('tech_probe_paths', ''), s.get('tech_waf_payload', ''),
                        s.get('tech_probe_ports', ''), s.get('tech_delay', 0.0))
        set_anon(s.get('anonymize_requests', False),
                 s.get('anonymize_per_request', False),
                 s.get('anonymize_mode', 'auto'),
                 s.get('anonymize_manual_headers', {}))
        # Style: repaint everything open, right away.
        if style_name(s.get('ui_style')) != C['style']:
            restyle_app(self.root, s.get('ui_style'))
            self._render_status()       # the line's log colour follows the style
        # Rebuild rather than mutate, so a new host/model/temperature applies.
        self.ai = self._make_ai_client(s)
        # Live-update an open Wizard so its next reply uses the new provider/model.
        win = getattr(self, '_wizard_win', None)
        if win is not None and win.winfo_exists():
            win.ai = self.ai
            win.kb = getattr(self.ai, 'kb', None)
            win.model = self._active_model(s)
            win.set_character_enabled(s.get('wizard_enabled', True))
            win.power.refresh(changed=True)
        # Changed a config → Wizard reacts.
        self._wizard_react('magic')
        # Concurrent-browser cap: apply live so raising it mid-scan immediately
        # frees slots for any queued subdomain crawls.
        self._MAX_CONCURRENT_SUBS = max(1, int(s.get('max_concurrent_browsers', 5)))
        self._pump_sub_queue()
        # Fingerprint-pool size: the executor can't be resized live, so when it
        # changes, swap in a new pool and let the old one drain its in-flight
        # jobs (shutdown without cancel) so nothing already queued is lost.
        fp_n = max(1, int(s.get('max_fingerprint_workers', 8)))
        if fp_n != self._fp_pool_size:
            old = self._fp_pool
            self._fp_pool_size = fp_n
            self._fp_pool = ThreadPoolExecutor(
                max_workers=fp_n, thread_name_prefix='fp')
            try:
                old.shutdown(wait=False)
            except Exception:
                pass
        # Proxy port: apply live (restarts the listener if it was running).
        if hasattr(self, 'proxy') and self.proxy is not None:
            self.proxy.set_port(int(s.get('proxy_port', 8080)))
        self._status('Settings applied.')

    # ── Scan Results popup ──────────────────
    def _results_hosts(self):
        """Every host with a graph or a tech result, in discovery order (the
        Site Structure's), then any fingerprint-only host alphabetically."""
        hosts = list(self.graph_panel.graphs)
        extra = sorted({self._tech_key(u) for u in self.fingerprint_cache}
                       - set(hosts))
        return hosts + extra

    def _tech_fp_for(self, host):
        """The fingerprint text cached for `host` ('' when none)."""
        for url, entry in self.fingerprint_cache.items():
            if self._tech_key(url) == host and entry.get('fp'):
                return entry['fp']
        return ''

    def _scan_result_text(self, kind, host):
        """One Scan Results tab's text for `host` (see ScanResultsDialog)."""
        if not host:                    # nothing scanned yet (or no target set)
            name = dict(SCAN_RESULT_TABS).get(kind, kind)
            return ('No results yet.\n\nSet a target URL (Scan Settings ▸ Set '
                    f'target), choose Scan Settings ▸ Type ▸ {name}, then '
                    'click SCAN TARGET.')
        run = self.scan_runs.get((kind, host))
        if kind == 'tech':
            return tech_result_text(host, self._tech_fp_for(host), run)
        nodes = self.graph_panel.graphs.get(host, {}).get('nodes', {})
        return scan_summary_text(kind, host, list(nodes.values()), run)

    def _open_scan_results(self):
        """The Scan Results button: a popup with one tab per scan type for the
        chosen domain (the active Site Structure host by default), on the tab
        of the scan type currently picked in Scan Settings."""
        hosts = self._results_hosts() or ['']   # opens empty with no target
        current = self.graph_panel.active_host
        if current not in hosts:
            current = self._tech_key(self.target_var.get().strip())
        if current not in hosts:
            current = hosts[0]
        if self._results_popup is not None and self._results_popup.winfo_exists():
            self._results_popup.lift()
            self._results_popup.focus_force()
            self._results_popup.refresh()
            return
        self._results_popup = ScanResultsDialog(
            self.root, self._results_hosts, self._scan_result_text,
            host=current, tab=self.scan_type_var.get())

    def _refresh_results(self):
        """Redraw the Scan Results popup, if it is open."""
        p = self._results_popup
        try:
            if p is not None and p.winfo_exists():
                p.refresh()
        except tk.TclError:
            pass

    def _scan_run_start(self, kind, host):
        """Record that a `kind` scan of `host` started (Scan Results status)."""
        self.scan_runs[(kind, host)] = {'state': 'running',
                                        'started': datetime.now(),
                                        'ended': None}
        self._refresh_results()

    def _scan_run_end(self, kind, host, state):
        """Record how a `kind` scan of `host` ended: 'complete' / 'stopped' /
        'failed'."""
        run = self.scan_runs.get((kind, host))
        if run is None or run.get('ended'):
            return
        run['state'], run['ended'] = state, datetime.now()
        self._refresh_results()

    def _run_tech_only(self, target, mode):
        """The Tech scan type: fingerprint just the target (no crawler/browser),
        driving the toolbar (scanning indicator, Scan/Stop buttons, progress bar)
        the same way a crawl does so STOP works and completion is reported. Shares
        _tech_cancelled with STOP and _active_scans with _scan_active()."""
        self.graph_panel.ensure_graph(target)
        self.graph_panel.set_scanning(True)
        self.scan_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self._lock_scan_intercept()
        self.status_box.clear()
        self.progress.start()
        self._scan_complete = False
        self._tech_cancelled = False
        self._active_scans = 1
        self._scan_run_start('tech', self._tech_key(target))
        self._status(f'Tech scan ({mode}): {target}')

        def run():
            """Worker: fingerprint the target off the UI thread, cache it, then
            finalize the toolbar back on the UI thread."""
            failed = False
            try:
                text = fingerprint_target(
                    target, should_stop=lambda: self._tech_cancelled, mode=mode,
                    passive=self.settings.get('tech_passive', True),
                    active=self.settings.get('tech_active', True))
                if not (text or '').strip():
                    text = '(no technologies detected)'
            except Exception as e:
                text = f'Tech Scan error: {e}'
                failed = True
            if not self._tech_cancelled:
                self._cache_fp(target, text)
            self.root.after(0, lambda: self._tech_only_done(target, failed))

        self._fp_pool.submit(run)

    def _tech_only_done(self, target, failed=False):
        """Finalize a Tech scan on the UI thread: reset the toolbar, report the
        outcome and refresh the Scan Results popup."""
        self._active_scans = 0
        self.scan_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self._lock_scan_intercept()
        self.progress.reset()
        self.graph_panel.set_scanning(False)
        self._scan_complete = True
        host = self._tech_key(target)
        if self._tech_cancelled:
            self.status_box.fail()
            self._scan_run_end('tech', host, 'stopped')
            self._status(f'Tech scan stopped: {target}')
            return
        if failed:
            self.status_box.fail()
            self._scan_run_end('tech', host, 'failed')
            self._status(f'Tech scan failed: {target}')
            return
        self.status_box.success()
        self._scan_run_end('tech', host, 'complete')
        self._status(f'Tech scan complete: {target}')

    def _cache_fp(self, target, fp_text):
        """Store a target's fingerprint text in the cache (preserving any AI
        analysis already attached)."""
        entry = self.fingerprint_cache.setdefault(target, {'fp': '', 'ai': None})
        entry['fp'] = fp_text

    @staticmethod
    def _tech_key(target):
        """Host used to de-dupe per-host fingerprints."""
        try:
            t = target if '://' in target else 'https://' + target
            return _host_only(urlparse(t).netloc) or target
        except Exception:
            return target

    # ── Helpers ─────────────────────────────
    def _status(self, msg):
        """Show a timestamped message in the status bar and append it to the
        rolling session log (shown in Settings ▸ Logs). The full line always goes
        to the log; the bar shows it clipped to the label's width (… suffix) so a
        long message never changes the window layout."""
        ts = datetime.now().strftime('%H:%M:%S')
        line = f'[{ts}]  {msg}'
        self._status_full = line
        self._log_lines.append(line)
        # Mirror every readable session line into the verbose debug channel too,
        # tagged by its kind, so the debug log is a strict superset of the
        # session log and the two can be read together (Settings ▸ Logs).
        try:
            DBG.write({'err': 'ERR', 'warn': 'WARN', 'ok': 'OK'}.get(
                log_kind(msg), 'INFO'), str(msg), cat='session')
        except Exception:
            pass
        lbl = getattr(self, 'status_lbl', None)
        if lbl is not None and not getattr(self, '_status_clip_bound', False):
            lbl.bind('<Configure>', lambda _e: self._render_status())
            bind_log_click(lbl)      # click the status line → full log (Settings)
            self._status_clip_bound = True
        self._render_status()

    def _render_status(self):
        """Set the status bar to _status_full, clipped with a trailing '…' to fit
        the label's current pixel width. Re-runs on the label's <Configure> so a
        resize re-clips. Falls back to the raw line if anything goes wrong.
        Line breaks (and runs of whitespace) are collapsed to single spaces first:
        the status bar is ONE line, and a multi-line message (e.g. an AI error)
        would otherwise grow it. The session log keeps the message as logged."""
        line = ' '.join(str(getattr(self, '_status_full', '')).split())
        lbl = getattr(self, 'status_lbl', None)
        if lbl is None:
            self.status_var.set(line)
            return
        # Coloured like the log it belongs to (err / warn / ok / normal text).
        try:
            lbl.config(fg=log_colors(C)[log_kind(line)])
        except tk.TclError:
            pass
        try:
            import tkinter.font as _tkfont
            f = _tkfont.Font(font=lbl.cget('font'))
            avail = lbl.winfo_width() - 12          # minus the label's padx (6+6)
            if avail <= 1 or f.measure(line) <= avail:
                self.status_var.set(line)
                return
            ell = '…'
            s = line
            while s and f.measure(s + ell) > avail:
                s = s[:-1]
            self.status_var.set((s + ell) if s else ell)
        except Exception:
            self.status_var.set(line)

    def _log_event(self, msg):
        """Session-log sink for popups (registered via set_log_sink). Marshals onto
        the UI thread via the proxy UI queue, so it's safe to call from any thread
        (styled messageboxes, Crack's worker-drained result box, AI streaming …)."""
        try:
            self._ui_queue.put(lambda: self._status(str(msg)))
        except Exception:
            pass

    def _get_log(self) -> str:
        """The full session log as a single string (oldest first)."""
        return '\n'.join(self._log_lines)

    def _clear_log(self):
        """Clear the rolling session log."""
        self._log_lines.clear()

    def _node_selected(self, node: SiteNode):
        """Graph-selection callback: show `node` in the inspector."""
        self.info_panel.show(node)
        self._status(f'Selected: {node.req_url or node.url}')

    def _node_deselected(self):
        """Graph-deselection callback: clear the inspector."""
        self.info_panel.clear()
        self._status('Selection cleared.')

    def _create_shell_node(self, parent_node: SiteNode, name: str, param: str,
                           method: str = 'GET'):
        """Create a 'shell' node as a child of `parent_node`. The shell URL is
        the entered name resolved against the parent URL treated as a directory
        (node 'http://h/images' + 'shell.jpg' → '…/images/shell.jpg'); `method`
        (GET/POST) is how the Sheller terminal sends commands. The new node is
        wired as a child, added to the graph and selected so Open Shell is
        immediately available. No longer reached from the UI (the merged Sheller
        configures its target in-line and persists via Save in Site Structure);
        retained as a programmatic helper and covered by the composite-key
        guard test."""
        shell_url = _resolve_shell_url(parent_node.req_url or parent_node.url,
                                       name)
        gp = self.graph_panel
        # Keep the URL unique so it gets its own vertex even if the shell path
        # already exists as a node.
        url = shell_url
        if url in gp.nodes:
            n = 1
            while f'{shell_url}#shell-{n}' in gp.nodes:
                n += 1
            url = f'{shell_url}#shell-{n}'
        new = SiteNode(url=url, node_type='shell',
                       parent_url=parent_node.dup_root)
        new.shell_name  = name
        new.shell_param = param
        new.shell_method = (method or 'GET').upper()
        new.title       = name
        new.scanned     = True
        new.edited      = True   # user-created: deletable + never locale-folded
        gp.add_node(new)
        # Build the tree now so the new child exists to select + reveal.
        if gp._build_id is not None:
            try:
                gp.after_cancel(gp._build_id)
            except Exception:
                pass
            gp._build_id = None
        gp._do_build()
        gp._select_and_center(url)
        self._status(f'Shell node created: {url}')

    def _add_edited_node(self, new_node: SiteNode):
        """Add a node produced by the Repeater or Fuzzer (or saved from the
        Proxy) to the graph. A request that is already a node — same URL under
        the crawler's normalisation, same method — becomes a numbered duplicate
        beside it (`add_dup`), never overwriting it; otherwise the node keeps its
        own key (`url [METHOD]` for a non-GET clashing with another method's)."""
        gp = self.graph_panel
        wire = new_node.wire_url
        method = (new_node.req_method or 'GET').upper()
        # A duplicate is never a parent: nest under its group's first node.
        par = (gp.graphs.get(gp._host_of(new_node.parent_url), {})
               .get('nodes', {}).get(new_node.parent_url)
               if new_node.parent_url else None)
        if par is not None:
            new_node.parent_url = par.dup_root
        key = self._proxy_graph_key(wire, method)
        if key is not None:
            add_dup(gp.graphs[gp._host_of(key)]['nodes'], key, new_node)
        elif new_node.url in gp.nodes:
            # Same URL, other method (Repeater keys a POST by its bare URL).
            new_node.url = self._proxy_node_url(new_node.url.split('#', 1)[0],
                                                method)
            n = 1
            base = new_node.url
            while new_node.url in gp.nodes:
                new_node.url = f'{base}#edited-{n}'
                n += 1
        gp.add_node(new_node)
        self._status(f'Added edited node: {wire}')
        if getattr(self, 'session', None) is not None:
            try:
                self.session.put_node(new_node)
            except Exception:
                pass

    def _save_proxy_saved_node(self, node: SiteNode):
        """Add a SiteNode saved from the Proxy panel / History popup to the graph
        (uniquifying its URL) and select it so the user sees where it landed."""
        self._add_edited_node(node)
        try:
            self.graph_panel._select_and_center(node.url)
        except Exception:
            pass
        self._status(f'Saved proxy transaction as node: {node.wire_url}')

    def _repeat_proxy_saved_node(self, node: SiteNode):
        """Open the Repeater seeded with a node built from a proxied transaction;
        any result it saves becomes an edited graph node."""
        inspector.repeater(self.root, node, on_save=self._add_edited_node)

    def _fuzz_proxy_saved_node(self, node: SiteNode):
        """Open the Fuzzer seeded with a node built from a proxied transaction;
        any result it saves becomes an edited graph node."""
        inspector.fuzzer(self.root, node, on_save=self._add_edited_node)

    def _open_wizard(self):
        """Open (or focus) the animated Wizard assistant. The MerlinAgent (sprite)
        is parsed once and reused; the dialog is a singleton and streams from the
        configured provider and model (set in Manage AI)."""
        win = getattr(self, '_wizard_win', None)
        if win is not None and win.winfo_exists():
            win.lift()
            win.focus_force()
            return
        if getattr(self, '_merlin_agent', None) is None:
            self._merlin_agent = MerlinAgent(scale=1.4)   # a bit bigger wizard
        # App-owned per-node test schedule so it survives re-opening the popup.
        if not hasattr(self, '_test_schedule'):
            self._test_schedule = {}
        self._wizard_win = WizardAssistantDialog(
            self.root, self._merlin_agent, self.ai,
            model=self._active_model(self.settings),
            geometry=self.settings.get('wizard_geometry', ''),
            on_geometry=self._save_wizard_geometry,
            node_source=self._wizard_node_items,
            node_entry_source=self._wizard_node_entries,
            history_source=self._wizard_history_items,
            tech_source=self._wizard_tech_items,
            schedule=self._test_schedule,
            character_enabled=self.settings.get('wizard_enabled', True),
            view_opts={'code_as_text': self.settings.get('wizard_code_as_text',
                                                         False),
                       'color_schema': self.settings.get('wizard_color_schema',
                                                         True)},
            on_view=self._save_wizard_view,
            settings_source=lambda: self.settings)

    # ── data sources for the Wizard's Analyze buttons ──
    @staticmethod
    def _wizard_node_brief(node) -> str:
        """A compact, security-relevant brief of a graph node for AI analysis."""
        parts = [
            f"URL: {node.req_url or node.url}",
            f"Method: {node.req_method or 'GET'}",
            f"Type: {node.node_type}",
            f"Status: {node_status_label(node)}",
            f"Content-Type: {node.content_type or '-'}",
            f"Title: {node.title or '-'}",
        ]
        if getattr(node, 'get_params', None):
            parts.append(f"GET params: {json.dumps(node.get_params)[:400]}")
        if getattr(node, 'forms', None):
            parts.append(f"Forms: {json.dumps(node.forms)[:600]}")
        hdrs = dict(list((node.headers or {}).items())[:8])
        if hdrs:
            parts.append(f"Headers: {json.dumps(hdrs)[:400]}")
        snippet = (node.text_content or '')[:500]
        if snippet:
            parts.append(f"Page snippet:\n{snippet}")
        return '\n'.join(parts)

    def _wizard_node_items(self):
        """(label, brief) per graph node — the targets for Analyze Node."""
        return [(lbl, brief) for _nid, lbl, brief in self._wizard_node_entries()]

    def _wizard_node_entries(self):
        """(node_id, label, brief) per graph node — the Test Scheduler keys its
        tests on node_id, so renaming a node keeps its tests and the new name
        shows in both the Site Structure and the scheduler. Labelled
        'type: name — url': the node's display name (as in the Site Structure,
        a custom rename included) right after its type, then the URL, which
        keeps labels unique."""
        out = []
        for url, node in list(self.graph_panel.nodes.items()):
            if getattr(node, 'probe_miss', False):
                continue                    # a sweep's misses aren't worth analysing
            try:
                name = self.graph_panel._node_label(node)
            except Exception:
                name = ''
            label = (f"{node.node_type}: {name} — {url}" if name and name != url
                     else f"{node.node_type}: {url}")
            out.append((getattr(node, 'node_id', '') or url, label,
                        self._wizard_node_brief(node)))
        return out

    @staticmethod
    def _wizard_history_brief(rec) -> str:
        """A compact request/response transcript of a proxy-history record."""
        lines = [f"{rec.get('method', 'GET')} {rec.get('url', '')}"]
        for k, v in list((rec.get('req_headers') or {}).items())[:10]:
            lines.append(f"{k}: {v}")
        if rec.get('req_body'):
            lines += ['', 'Request body: ' + str(rec['req_body'])[:800]]
        lines += ['', f"-> {rec.get('status', '')} {rec.get('reason', '')}"]
        for k, v in list((rec.get('resp_headers') or {}).items())[:10]:
            lines.append(f"{k}: {v}")
        if rec.get('resp_body'):
            lines += ['', 'Response body: ' + str(rec['resp_body'])[:800]]
        return '\n'.join(lines)

    def _wizard_history_items(self):
        """(label, transcript) per proxy-history record — targets for Analyze
        History. Labelled with the history row ID first ('#12 GET url [200]'),
        matching the proxy table's # column."""
        out = []
        for rec in list(getattr(self.proxy_panel, 'history', []) or []):
            label = (f"#{rec.get('id', '?')} {rec.get('method', '?')} "
                     f"{rec.get('url', '')}  [{rec.get('status', '')}]")
            out.append((label, f"Row #{rec.get('id', '?')}\n"
                        + self._wizard_history_brief(rec)))
        return out

    def _wizard_tech_items(self):
        """(host, fingerprint) per scanned host — targets for Analyze Tech."""
        out = []
        for target, entry in list(self.fingerprint_cache.items()):
            fp = (entry or {}).get('fp')
            if not fp:
                continue
            host = _host_only(urlparse(target).netloc) or target
            out.append((host, fp[:4000]))
        return out

    def _save_wizard_view(self, view):
        """Remember the Wizard's Options ▾ ▸ View checkboxes for the next open."""
        self.settings['wizard_code_as_text'] = bool(view.get('code_as_text'))
        self.settings['wizard_color_schema'] = bool(view.get('color_schema', True))
        try:
            save_settings(self.settings)
        except Exception:
            pass

    def _save_wizard_geometry(self, geom):
        """Remember the Wizard popup's last position/size for the next open."""
        if geom and geom != self.settings.get('wizard_geometry', ''):
            self.settings['wizard_geometry'] = geom
            try:
                save_settings(self.settings)
            except Exception:
                pass

    def _graph_nodes_changed(self):
        """Fired by the GraphPanel after a delete / undo / rename. The panel
        handles the tree + inspector; an open Wizard repaints its Test Scheduler
        so the shown node's label follows a rename (tests stay keyed by id)."""
        win = getattr(self, '_wizard_win', None)
        try:
            if win is not None and win.winfo_exists():
                win._sched_render()
        except Exception:
            dbg_exc('refreshing the wizard scheduler', cat='wizard')

    def _delete_node(self):
        """Remove the currently-selected node from the graph. Only nodes
        produced by the Repeater / Fuzzer (i.e. those with node.edited == True)
        are eligible — original scan nodes are protected so they can't be wiped
        accidentally."""
        sel = self.graph_panel.selected
        if not sel or sel not in self.graph_panel.nodes:
            messagebox.showinfo(
                'No selection',
                'Select an edited node in the graph first.')
            return
        node = self.graph_panel.nodes[sel]
        if not getattr(node, 'edited', False):
            messagebox.showinfo(
                'Cannot delete',
                'Only nodes created via the Repeater or Fuzzer can be deleted.')
            return
        if not self.graph_panel.delete_node(sel):
            return
        self._status(f'Deleted node: {sel}')
        if self.info_panel.node and self.info_panel.node.url == sel:
            self.info_panel.node = None

    # ── Scan control ────────────────────────
    def _prompt_auth(self, node):
        """Scanner-thread entry point for an Auth scan credential prompt. Shows
        the modal AuthDialog on the UI thread and BLOCKS the calling scan thread
        until the user submits. Serialised by _auth_lock so concurrent scans
        queue rather than stack popups. Returns a credential dict or None."""
        lock = getattr(self, '_auth_lock', None)
        if lock is None:
            return None
        with lock:
            box, done = {}, threading.Event()

            def finish(cred):
                """Receive the dialog's result and release the waiting thread."""
                box['cred'] = cred
                done.set()

            def show():
                """Open the AuthDialog on the UI thread (release the waiter on
                failure so the scan can't hang)."""
                try:
                    AuthDialog(self.root, node, finish)
                except Exception as e:
                    self._status(f'Auth dialog error: {e}')
                    done.set()

            self.root.after(0, show)
            if not done.wait(timeout=600):
                return None
            return box.get('cred')

    def _scan_active(self) -> bool:
        """True while a scan (primary and/or subdomain) is running. Used to block
        proxy intercept — the scanner and the interceptor can't run together."""
        return getattr(self, '_active_scans', 0) > 0

    def _lock_scan_intercept(self):
        """Scan and proxy intercept are mutually exclusive — grey out whichever
        control must not be used right now: the Intercept toggle while a scan is
        running, and SCAN TARGET while intercept is ON."""
        scanning = self._scan_active()
        intercept_on = bool(self.proxy is not None and (
            self.proxy.intercept
            or getattr(self.proxy, 'ws_intercept_enabled', False)))
        try:
            self.scan_btn.config(
                state='disabled' if (scanning or intercept_on) else 'normal')
        except (tk.TclError, AttributeError):
            pass
        pp = getattr(self, 'proxy_panel', None)
        if pp is not None:
            pp.set_intercept_locked(scanning)
        # Re-sync an open Manage Proxy popup's WS Intercept checkbox to the new
        # scan-lock state (the control lives there now, not on the toolbar).
        mp = self.__dict__.get('_manage_popups', {}).get('proxy')
        if mp is not None:
            try:
                if mp.winfo_exists():
                    mp.refresh_ws_lock()
            except tk.TclError:
                pass

    def _on_intercept_change(self, on):
        """Called by the ProxyPanel when intercept is toggled. Safeguard: if it
        went ON while a scan is running, kill the scan; then re-sync the
        scan/intercept button locks."""
        if on and self._scan_active():
            self._scan_stop()
        self._lock_scan_intercept()

    def _scan_start(self):
        """Start a scan of the target URL: increment the existing site structure
        (never erase it), reset per-scan state, build the scanner with the chosen
        mode/scope/auth options, and run it on a background thread (also kicking
        off the tech scan)."""
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning(
                'No Target', 'Set a target URL first '
                '(Scan Settings ▸ Set target).')
            return
        # The scanner and the proxy intercept can't run together. If HTTP or WS
        # intercept is on, block the scan (turn intercept off first).
        if self.proxy is not None and (
                self.proxy.intercept
                or getattr(self.proxy, 'ws_intercept_enabled', False)):
            messagebox.showinfo(
                'Intercept is on',
                "Proxy intercept (HTTP or WS) is ON. Turn it OFF before scanning — "
                "the scanner and the interceptor can't run at the same time.")
            return

        # The site structure is NEVER erased on scan start — every scan (any mode,
        # same OR new target) INCREMENTS the graph. Re-scanning a known host — e.g.
        # a Browser crawl then a Fuzzing pass (in either order) — aggregates onto
        # that host's graph; a new target just adds its own per-host graph ALONGSIDE
        # the existing ones. (Use the graph's Options ▸ Clear to wipe it manually.)
        host = self.graph_panel._host_of(target)
        existing = self.graph_panel.graphs.get(host)
        scope = self.graph_panel.scope_text()
        self._status(f'Adding to the existing graph for {host}' if existing
                     else f'Building the graph for {host}')
        self._last_scan_target = target
        # Pre-create the entry host's graph, so a subdomain discovered first (e.g.
        # crt.sh in Aggressive mode) can't claim the primary slot before the
        # target's own nodes arrive. Restore the user's scope onto it.
        self.graph_panel.ensure_graph(target)
        self.graph_panel.set_scope(scope)
        # Show the target's OWN graph (new or existing) as the active one without
        # disturbing the other hosts' graphs — the structure is only added to, never
        # erased, so switching targets keeps every prior graph intact.
        self.graph_panel.show_host(host)

        mode = self.scan_mode_var.get()
        scan_type = self.scan_type_var.get()
        # Auth scan is a per-scan-type setting: Manage browser-scan /
        # Manage fuzzer-scan each hold their own checkbox.
        auth_scan = bool(self.settings.get(
            'fuzz_auth_scan' if scan_type == 'fuzzing' else 'browser_auth_scan',
            False))
        # Each scan type runs on its own: Tech only fingerprints the target;
        # Browser and Fuzzing never run a tech scan.
        if scan_type == 'tech':
            self._run_tech_only(target, mode)
            return
        # Safe-path allowlist gating which non-GET endpoints are auto-probed.
        # Built once and shared by the primary scan and every sub-scan; an empty
        # textbox falls back to the read/query defaults. Fuzzing type uses no
        # whitelist (it only does GET path discovery).
        browser_kind = safety_type_value(
            self.settings.get('browser_safety_type'), 'whitelist')
        whitelist = None if scan_type == 'fuzzing' else SafePathList(
            self.settings.get('whitelist_paths')
            or default_safety_list(browser_kind),
            self.settings.get('whitelist_enabled', True), kind=browser_kind)
        # Intercept-driven full-surface mode: with the proxy intercepting, route
        # the crawl browser through it and drop ALL safety gates (whitelist +
        # safe-click + destructive veto) so every control/param/POST body is
        # exercised; the user vets each request in the interceptor. Scope still
        # applies. Otherwise the crawl runs direct with the normal safeguards.
        intercept = bool(self.proxy is not None and self.proxy.intercept)
        if intercept:
            self.proxy.start()
            self.proxy.set_scope(scope)
        proxy_addr = f'127.0.0.1:{self.proxy.port}' if intercept else None
        unsafe = intercept
        # `unsafe` is read LIVE from the proxy's intercept state, so toggling the
        # proxy mid-scan flips the crawl between full-surface (proxy ON: fill every
        # field, click every control, no whitelist/heuristics) and safe (proxy
        # OFF: whitelist + destructive/safe-click heuristics). The whitelist is
        # kept (not nulled) so it re-applies the moment the proxy goes off.
        unsafe_cb = lambda: bool(self.proxy is not None and self.proxy.intercept)
        if intercept:
            self._status('Intercept ON — crawl runs FULL-SURFACE (fills/clicks '
                         'everything, no whitelist/heuristics); turn the proxy off '
                         'mid-scan to restore safe heuristics. Vet each request in '
                         'the Proxy panel.')
        # Per-host credential store, shared with sub-scans so a credential entered
        # once is reused everywhere for that host. Reset each scan (session-only).
        self._host_auth = {}
        self._auth_lock = threading.Lock()
        # Root path wordlist for the fuzzing pass (Scan Settings ▸ Manage fuzzer-scan);
        # empty setting = the built-in list.
        fuzz_words = fuzz_words_from_text(self.settings.get('fuzz_wordlist', ''))
        sub_text = self.settings.get('fuzz_sub_wordlist', '') or ''
        # Parameters reused for each per-subdomain scan spawned by _got_subdomain.
        self._scan_params = {
            'mode': mode, 'scope': scope, 'auth_scan': auth_scan,
            'whitelist': whitelist, 'scan_type': scan_type,
            'proxy': proxy_addr, 'unsafe': unsafe, 'unsafe_cb': unsafe_cb,
            'fuzz_words': fuzz_words,
            'fuzz_depth': self.settings.get('fuzz_depth', 1),
            'fuzz_mode': fuzz_mode_value(self.settings.get('fuzz_mode')),
            # Per-request pacing: the fuzz delay for a Fuzzing scan, else the crawl's.
            'delay': delay_value(self.settings.get(
                'fuzz_delay' if scan_type == 'fuzzing' else 'browser_delay', 0.0)),
            'fuzz_exts': self.settings.get('fuzz_extensions', ()),
            'fuzz_safety': self._fuzz_safety_list(),
            # Subdomain wordlist: None (setting empty) = the built-in list, mode-sliced.
            'fuzz_sub_words': (fuzz_subdomains_from_text(sub_text)
                               if sub_text.strip() else None),
            'fuzz_targets': fuzz_targets_value(self.settings.get('fuzz_targets')),
        }
        self._sub_scanners = []
        self._sub_by_host = {}
        self._sub_hosts = set()
        self._sub_pending = deque()
        self._sub_running = 0
        self._active_scans = 1
        self._primary_failed = self._primary_stopped = False
        self.graph_panel.set_scanning(True)
        self.scanner = scan(
            on_node=self._got_node,
            on_status=self._got_status,
            on_done=self._scan_done,
            on_subdomain=self._got_subdomain,
            headless=True,
            browser_geometry=self.settings.get('browser_geometry', ''),
            mode=mode,
            scope_pattern=scope,
            auth_scan=auth_scan,
            auth_callback=self._prompt_auth if auth_scan else None,
            host_auth=self._host_auth,
            whitelist=whitelist,
            scan_type=scan_type,
            proxy=proxy_addr,
            unsafe=unsafe,
            unsafe_cb=unsafe_cb,
            context=self.active_context(),
            forced_user=self.forced_user(),
            fuzz_words=fuzz_words,
            fuzz_depth=self._scan_params['fuzz_depth'],
            fuzz_mode=self._scan_params['fuzz_mode'],
            delay=self._scan_params['delay'],
            fuzz_exts=self._scan_params['fuzz_exts'],
            fuzz_safety=self._scan_params['fuzz_safety'],
            fuzz_sub_words=self._scan_params['fuzz_sub_words'],
            fuzz_targets=self._scan_params['fuzz_targets'],
        )
        self.scan_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self._lock_scan_intercept()     # grey out the Intercept toggle for the run
        self._scan_complete = False     # gates the proxy pause indicator
        self.status_box.clear()
        self.progress.start()
        self._status(f'Scanning ({mode} · {scan_type}): {target}')

        self._scan_run_start(scan_type, host)
        threading.Thread(target=self.scanner.scan,
                         args=(target,), daemon=True).start()

    def _scan_stop(self):
        """Stop the primary and all subdomain scans, drop queued subdomains,
        cancel the tech scan, and reset the toolbar buttons."""
        if self.scanner:
            self.scanner.stop()
        for s in getattr(self, '_sub_scanners', []):
            try:
                s.stop()
            except Exception:
                pass
        # Drop subdomains still waiting in the queue (they never started, so no
        # on_done will fire for them) and clear their outstanding-work count.
        while getattr(self, '_sub_pending', None):
            self._sub_pending.popleft()
            self._active_scans = max(0, self._active_scans - 1)
        self._tech_cancelled = True
        self.scan_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self._lock_scan_intercept()     # re-enable Intercept now the scan is gone
        self.graph_panel.set_scanning(False)

    def _got_node(self, node: SiteNode):
        """Scanner on_node callback: add the node to the graph and update the
        count, marshalled onto the UI thread."""
        def ui():
            """Apply the node addition on the UI thread. An anchor-only node (the
            Fuzzing entrance placeholder) is skipped when the URL already exists,
            so a Fuzzing pass never overwrites a Browser-crawled node — it just
            complements it with the new paths it found."""
            if (getattr(node, '_anchor_only', False)
                    and node.url in self.graph_panel.nodes):
                return
            # Tag it with the scan type that found it (Scan Results summary).
            if not getattr(node, 'scan_kind', ''):
                node.scan_kind = self._scan_params.get('scan_type', '')
            self.graph_panel.add_node(node)
            # Log the scan-captured request into the proxy history (Type 'S').
            # Skip seeded-but-not-sent nodes — those weren't actually requested.
            # Nor a 404 probe: a sweep's thousands of misses would bury the rest.
            if (getattr(self, 'proxy_panel', None) is not None
                    and not getattr(node, 'probe_miss', False)
                    and getattr(node, 'probe_state', 'ok') != 'unsent'
                    and (node.req_method or node.resp_status is not None)):
                self.proxy_panel.record_node(node, 'scan')
        self.root.after(0, ui)

    def _fuzz_safety_list(self):
        """The SafePathList from Manage fuzzer-scan ▸ Safety."""
        kind = safety_type_value(self.settings.get('fuzz_safety_type'))
        return SafePathList(self.settings.get('fuzz_safety_list')
                            or default_safety_list(kind),
                            self.settings.get('fuzz_safety_enabled', True), kind=kind)

    def _got_subdomain(self, host):
        """A sibling subdomain was discovered (passively, or via crt.sh in
        Aggressive mode). Every discovered host is queued for its own scan of the
        same type (no tech scan: that is its own scan type). There is no cap on how many subdomains get crawled — discovery is
        unbounded; the only limiter is _MAX_CONCURRENT_SUBS (the user's max-
        concurrent-browsers setting), which throttles how many crawl AT ONCE while
        the rest wait in the queue. Runs on the UI thread."""
        def ui():
            """On the UI thread: queue a deep crawl (deduped). The crawl starts
            immediately if a browser slot is free, otherwise it waits its turn in
            the queue."""
            if host in self._sub_hosts:
                return
            self._sub_hosts.add(host)
            self.graph_panel.ensure_graph(host)
            self._active_scans += 1
            self._sub_pending.append(host)
            self._status(f'Subdomain queued: {host}')
            self._pump_sub_queue()
        self.root.after(0, ui)

    def _pump_sub_queue(self):
        """Start queued subdomain scans up to the concurrency limit. Called when a
        subdomain is queued and whenever one finishes (freeing a slot)."""
        p = self._scan_params
        while (self._sub_running < self._MAX_CONCURRENT_SUBS
               and self._sub_pending):
            host = self._sub_pending.popleft()
            self._sub_running += 1
            auth_scan = p.get('auth_scan', False)
            sub = scan(
                on_node=self._got_node,
                on_status=self._got_status,
                on_done=lambda h=host: self._sub_scan_done(h),
                headless=True,
                browser_geometry='', mode=p.get('mode'),
                scope_pattern=p.get('scope', ''), subdomain_discovery=False,
                auth_scan=auth_scan,
                auth_callback=self._prompt_auth if auth_scan else None,
                host_auth=self._host_auth,
                whitelist=p.get('whitelist'),
                scan_type=p.get('scan_type', 'browser'),
                proxy=p.get('proxy'),
                unsafe=p.get('unsafe', False),
                unsafe_cb=p.get('unsafe_cb'),
                context=self.active_context(),
                forced_user=self.forced_user(),
                fuzz_words=p.get('fuzz_words'),
                fuzz_depth=p.get('fuzz_depth', 1),
                fuzz_mode=p.get('fuzz_mode', 'skip404'),
                delay=p.get('delay'),
                fuzz_exts=p.get('fuzz_exts', ()),
                fuzz_safety=p.get('fuzz_safety'),
                fuzz_sub_words=p.get('fuzz_sub_words'),
                fuzz_targets=p.get('fuzz_targets'),
            )
            self._sub_scanners.append(sub)
            self._sub_by_host[host] = sub
            self._scan_run_start(p.get('scan_type', 'browser'), host)
            # Re-assert the in-progress UI in case the primary scan already ended.
            self.scan_btn.config(state='disabled')
            self.stop_btn.config(state='normal')
            self.graph_panel.set_scanning(True)
            self._status(f'Scanning subdomain: {host}')
            # Seed the sub-scan with real pages discovered for this host on the
            # primary site (sibling <a href> links), so a host whose '/' is a
            # dead end / redirect still gets its actual pages crawled.
            seeds = sorted(getattr(self.scanner, 'sub_seeds', {}).get(host, set()))
            threading.Thread(
                target=sub.scan,
                args=('https://' + host + '/',),
                kwargs={'seed_urls': seeds}, daemon=True).start()

    def _got_status(self, msg):
        """Scanner on_status callback: show `msg` in the status bar (UI thread)."""
        self.root.after(0, lambda: self._status(msg))

    def _scan_done(self):
        """Primary scan finished: capture its browser geometry + outcome, then
        fold into the shared completion accounting."""
        def ui():
            """On the UI thread: persist the browser geometry, record the
            primary scan's outcome, and update completion accounting."""
            rect = getattr(self.scanner, 'last_browser_rect', '') if self.scanner else ''
            if rect and rect != self.settings.get('browser_geometry', ''):
                self.settings['browser_geometry'] = rect
                save_settings(self.settings)
            self._primary_failed = bool(self.scanner and self.scanner.failed)
            self._primary_stopped = bool(self.scanner and self.scanner.stopped)
            self._scan_run_end(
                self._scan_params.get('scan_type', 'browser'),
                self.graph_panel._host_of(getattr(self, '_last_scan_target', '')),
                'failed' if self._primary_failed else
                'stopped' if self._primary_stopped else 'complete')
            self._one_scan_finished()
        self.root.after(0, ui)

    def _sub_scan_done(self, host=None):
        """Subdomain-scan completion callback: free its slot, start the next
        queued subdomain, and fold into the completion accounting."""
        def ui():
            """Apply the slot release and queue pump on the UI thread."""
            sub = getattr(self, '_sub_by_host', {}).get(host)
            if host and sub is not None:
                self._scan_run_end(
                    self._scan_params.get('scan_type', 'browser'), host,
                    'failed' if getattr(sub, 'failed', False) else
                    'stopped' if getattr(sub, 'stopped', False) else 'complete')
            self._sub_running = max(0, self._sub_running - 1)
            self._pump_sub_queue()
            self._one_scan_finished()
        self.root.after(0, ui)

    def _one_scan_finished(self):
        """Decrement the live-scan count (primary + subdomains); finalize the UI
        only once every scan has completed."""
        self._active_scans = max(0, getattr(self, '_active_scans', 1) - 1)
        if self._active_scans > 0:
            return
        self.scan_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self._lock_scan_intercept()     # re-enable Intercept now the scan is done
        self.progress.reset()
        self.graph_panel.set_scanning(False)
        # Scan is over: the outcome badge below now wins over the pause indicator,
        # even while requests are still queued in the proxy intercept.
        self._scan_complete = True
        n = len(self.graph_panel.nodes)
        if self._primary_failed:
            self.status_box.fail()
            self._status('Scan failed — see status log.')
        elif self._primary_stopped:
            self.status_box.fail()
            self._status(f'Scan stopped — {n} nodes in the current graph.')
        else:
            self.status_box.success()
            self._status(f'Scan complete — {n} nodes in the current graph.')

    def _clear(self):
        """Clear the graph and reset the progress and status."""
        self.graph_panel.clear()
        self.progress.reset()
        self.status_box.clear()
        self._status('Graph cleared.')

    def _hide_dotfiles(self):
        """Hide dot-prefixed files/dirs in Tk file dialogs (no reveal toggle)."""
        try:
            # Force Tk to load its file-dialog implementation so the namespace
            # vars exist; the bogus option raises TclError after sourcing it.
            self.root.tk.call('tk_getSaveFile', '-invalidoption')
        except tk.TclError:
            pass
        for var, val in (('::tk::dialog::file::showHiddenVar', '0'),
                         ('::tk::dialog::file::showHiddenBtn', '0')):
            try:
                self.root.tk.call('set', var, val)
            except tk.TclError:
                pass

    def _export_fingerprints(self, hosts=None):
        """The tech scan results to write into a scan JSON: {target url: {'fp',
        'ai'}} for every fingerprinted host, or only those in `hosts`."""
        return {url: {'fp': entry.get('fp', ''), 'ai': entry.get('ai')}
                for url, entry in self.fingerprint_cache.items()
                if (entry.get('fp') or entry.get('ai'))
                and (hosts is None or self._tech_key(url) in hosts)}

    def _export_scan_runs(self, hosts=None):
        """Each scan's last run (Scan Results status) as JSON rows, for every
        host or only those in `hosts`."""
        def iso(t):
            return t.isoformat(timespec='seconds') if t else None
        return [{'kind': kind, 'host': host, 'state': run.get('state'),
                 'started': iso(run.get('started')),
                 'ended': iso(run.get('ended'))}
                for (kind, host), run in self.scan_runs.items()
                if hosts is None or host in hosts]

    def _restore_scan_runs(self, rows):
        """Load the 'scan_runs' rows of a scan JSON back into self.scan_runs
        (a run still 'running' when saved shows as 'stopped')."""
        def when(v):
            try:
                return datetime.fromisoformat(v) if v else None
            except (TypeError, ValueError):
                return None
        for r in rows if isinstance(rows, list) else []:
            if not (isinstance(r, dict) and r.get('kind') and r.get('host')):
                continue
            started, ended = when(r.get('started')), when(r.get('ended'))
            state = str(r.get('state') or 'complete')
            if state == 'running':
                state, ended = 'stopped', ended or started
            self.scan_runs[(r['kind'], r['host'])] = {
                'state': state, 'started': started, 'ended': ended}

    def _save_json(self):
        """Export the active graph's nodes — plus that host's tech scan results
        and scan status — to a JSON file via a save dialog. A host with only a
        tech scan (no nodes) can be saved too."""
        # Refuse to save while a scan is running: the worker serializes node
        # objects off the Tk thread, and a live scan could mutate them mid-save.
        if getattr(self, '_active_scans', 0) > 0:
            messagebox.showwarning(
                'Scan running',
                'A scan is in progress. Please wait until it finishes '
                'before saving.', parent=self.root)
            return
        nodes = list(self.graph_panel.nodes.values())
        host = self.graph_panel.active_host
        fps = self._export_fingerprints({host}) if host else {}
        if not nodes and not fps:
            messagebox.showinfo('Nothing to Save', 'Run a scan first.')
            return
        self._hide_dotfiles()
        fn = filedialog.asksaveasfilename(
            title='Save scan data',
            defaultextension='.json',
            initialfile=f'mitmagick_scan_{datetime.now():%Y%m%d_%H%M%S}.json',
            filetypes=[('JSON files', '*.json'), ('All files', '*.*')])
        if not fn:
            return
        runs = self._export_scan_runs({host}) if host else []
        target = self.target_var.get().strip()
        what = self._saved_what(len(nodes), fps)
        p = ProgressPopup(_app_parent(self), title='Save scan data',
                          icon_path=_icon_file(), expected_steps=max(1, len(nodes)))

        def work():
            try:
                data = {'target': target,
                        'scanned_at': datetime.now().isoformat(timespec='seconds'),
                        'node_count': len(nodes), 'nodes': []}
                total = len(nodes)
                done = 0
                for i in range(0, total, 100):
                    batch = nodes[i:i + 100]
                    data['nodes'].extend(n.to_dict() for n in batch)
                    done += len(batch)
                    self.ui_call(lambda d=done, k=len(batch): p.log(
                        f'Serialized {d}/{total} nodes', advance=k))
                if fps:
                    data['fingerprints'] = fps
                if runs:
                    data['scan_runs'] = runs
                self.ui_call(lambda: p.log('Writing file…', advance=0))
                with open(fn, 'w', encoding='utf-8') as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
                self.ui_call(lambda: (self._status(f'Saved {what} to {fn}'),
                                      p.finish(ok=True, msg=f'Saved {what}')))
            except _ProgressAborted:
                return
            except Exception as e:
                self.ui_call(lambda e=e: self._op_warn(
                    p, 'Save failed', f'Could not save the file: {e}'))
        _run_save_worker(self, work)

    def _save_json_all(self):
        """Save every discovered subdomain graph into one JSON file, grouped by
        host. Mirrors _save_json but spans all graphs rather than the active one."""
        # Refuse to save while a scan is running (see _save_json): avoids
        # serializing node objects a live scan could mutate.
        if getattr(self, '_active_scans', 0) > 0:
            messagebox.showwarning(
                'Scan running',
                'A scan is in progress. Please wait until it finishes '
                'before saving.', parent=self.root)
            return
        graphs = self.graph_panel.all_graphs()
        graphs = {h: ns for h, ns in graphs.items() if ns}
        total = sum(len(ns) for ns in graphs.values())
        fps = self._export_fingerprints()
        if not total and not fps:
            messagebox.showinfo('Nothing to Save', 'Run a scan first.')
            return
        self._hide_dotfiles()
        fn = filedialog.asksaveasfilename(
            title='Save ALL graphs (every subdomain)',
            defaultextension='.json',
            initialfile=f'mitmagick_scan_all_{datetime.now():%Y%m%d_%H%M%S}.json',
            filetypes=[('JSON files', '*.json'), ('All files', '*.*')])
        if not fn:
            return
        runs = self._export_scan_runs()
        target = self.target_var.get().strip()
        what = self._saved_what(total, fps, len(graphs))
        # Snapshot (host, node-list) pairs on the Tk thread; to_dict + write run on
        # the worker.
        graph_items = [(h, list(ns)) for h, ns in graphs.items()]
        p = ProgressPopup(_app_parent(self), title='Save ALL graphs',
                          icon_path=_icon_file(), expected_steps=max(1, total))

        def work():
            try:
                out_graphs = []
                done = 0
                for h, ns in graph_items:
                    out_graphs.append({'host': h, 'node_count': len(ns),
                                       'nodes': [n.to_dict() for n in ns]})
                    done += len(ns)
                    self.ui_call(lambda d=done, h=h, k=len(ns): p.log(
                        f'Serialized {d}/{total} nodes ({h})', advance=k))
                data = {'target': target,
                        'scanned_at': datetime.now().isoformat(timespec='seconds'),
                        'graph_count': len(graph_items), 'node_count': total,
                        'graphs': out_graphs}
                if fps:
                    data['fingerprints'] = fps
                if runs:
                    data['scan_runs'] = runs
                self.ui_call(lambda: p.log('Writing file…', advance=0))
                with open(fn, 'w', encoding='utf-8') as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
                self.ui_call(lambda: (self._status(f'Saved {what} to {fn}'),
                                      p.finish(ok=True, msg=f'Saved {what}')))
            except _ProgressAborted:
                return
            except Exception as e:
                self.ui_call(lambda e=e: self._op_warn(
                    p, 'Save failed', f'Could not save the file: {e}'))
        _run_save_worker(self, work)

    @staticmethod
    def _saved_what(n_nodes, fps, n_graphs=None):
        """'12 nodes across 2 graph(s) and 3 tech scan result(s)' for the
        Saved message."""
        what = f'{n_nodes} nodes'
        if n_graphs is not None:
            what += f' across {n_graphs} graph(s)'
        if fps:
            what += f' and {len(fps)} tech scan result(s)'
        return what

    def _load_json(self):
        """Rebuild the graph(s) + data from a previously-saved scan JSON, so a
        site can be reviewed offline without re-scanning. Accepts both the single-
        graph export ({nodes: …}) and the all-graphs export ({graphs: [{host,
        nodes}]}). Restores per-host fingerprints into the cache too."""
        if getattr(self, '_active_scans', 0) > 0:
            messagebox.showinfo('Scan running',
                                'Stop the current scan before loading a file.')
            return
        self._hide_dotfiles()
        fn = filedialog.askopenfilename(
            title='Load scan JSON',
            filetypes=[('JSON files', '*.json'), ('All files', '*.*')])
        if not fn:
            return
        # Extension pre-check (Tk, before the popup).
        name = os.path.basename(fn)
        if os.path.splitext(fn)[1].lower() != '.json':
            messagebox.showwarning(
                'Wrong file type',
                f'Load expects a .json scan/graph file — "{name}" '
                f"isn't a supported type.", parent=self.root)
            return
        try:
            est = max(1, os.path.getsize(fn) // 1200)
        except Exception:
            est = 50
        p = ProgressPopup(_app_parent(self), title='Load scan JSON',
                          icon_path=_icon_file(), expected_steps=est)

        def work():
            try:
                self.ui_call(lambda: p.set_status('Reading file…'))
                try:
                    with open(fn, encoding='utf-8') as f:
                        data = json.load(f)     # distinguish broken JSON…
                except Exception:
                    raise _OpWarning(
                        'Invalid file',
                        f'Could not read {name}: the file is corrupted or '
                        f'not valid JSON.')
                # Gather node dicts from either export shape, preserving host order.
                node_dicts = []
                if isinstance(data, dict) and isinstance(data.get('graphs'), list):
                    for g in data['graphs']:
                        node_dicts.extend(g.get('nodes') or [])
                elif isinstance(data, dict) and isinstance(data.get('nodes'), list):
                    node_dicts = data['nodes']
                elif not (isinstance(data, dict)
                          and isinstance(data.get('fingerprints'), dict)):
                    raise _OpWarning(        # …from a wrong/foreign structure
                        'Invalid file',
                        f"{name} is corrupted or not in MitMagick's "
                        f'scan-graph format.')
                fps = data.get('fingerprints') if isinstance(data, dict) else None
                if not node_dicts and not (isinstance(fps, dict) and fps):
                    raise _OpWarning(
                        'Nothing to load',
                        f'{name} has no nodes and no tech scan results to load.')
                # Build the nodes (pure) off-thread.
                nodes = []
                for nd in node_dicts:
                    try:
                        node = SiteNode.from_dict(nd)
                    except Exception:
                        continue
                    if node.url:
                        nodes.append(node)
                total = len(nodes)
                self.ui_call(lambda: p.log(f'Parsed {total} nodes', advance=0))
                # Reset the graph + caches, then add nodes in paced batches.
                _ui_sync(self, lambda: _load_json_reset(self), popup=p)
                done = 0
                for i in range(0, total, 50):
                    batch = nodes[i:i + 50]
                    _ui_sync(
                        self,
                        lambda b=batch: [self.graph_panel.add_node(n) for n in b],
                        popup=p)
                    done += len(batch)
                    self.ui_call(lambda d=done, k=len(batch): p.log(
                        f'Loaded {d}/{total} nodes', advance=k))
                # Restore fingerprints / scan runs / results on the Tk thread.
                n_fps = _ui_sync(
                    self, lambda: _load_json_apply_tail(self, fps, data), popup=p)
                what = f'{total} nodes' + (f' and {n_fps} tech scan result(s)'
                                           if n_fps else '')
                self.ui_call(lambda w=what: (self._status(
                    f'Loaded {w} from {fn}'),
                    p.finish(ok=True, msg=f'Loaded {w}')))
            except _ProgressAborted:
                return
            except _OpWarning as w:
                self.ui_call(lambda w=w: self._op_warn(p, w.title, w.message))
            except Exception as e:
                self.ui_call(lambda e=e: self._op_warn(
                    p, 'Load failed', f'Could not load {name}: {e}'))
        _run_save_worker(self, work)

    def _load_json_reset(self):
        """Clear the graph and the fingerprint/scan-run caches (Tk thread)."""
        _load_json_reset(self)

    def _load_json_apply_tail(self, fps, data):
        """Restore tech-scan fingerprints, scan runs and the results view after a
        graph load (Tk thread). Returns the number of fingerprints restored."""
        return _load_json_apply_tail(self, fps, data)

    def _shutdown(self):
        """Stop any in-flight scan, kill the browser subprocess, then exit hard
        so a lingering WebDriver/geckodriver child can't keep the process alive."""
        # Let any background import/export worker bail out of _ui_sync at once.
        self._shutting_down = True
        # Persist the current window geometry for the next launch.
        try:
            self.settings['window_geometry'] = self.root.geometry()
            save_settings(self.settings)
        except Exception:
            pass
        # Cancel any queued/running fingerprint jobs (cooperative via
        # _tech_cancelled; the pool drop releases its worker threads).
        self._tech_cancelled = True
        try:
            self._fp_pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        # Stop the proxy listener and kill any browser we launched through it.
        try:
            if getattr(self, 'proxy', None) is not None:
                self.proxy.stop()
        except Exception:
            pass
        try:
            proc = getattr(self, '_browser_proc', None)
            if proc is not None and proc.poll() is None:
                proc.terminate()
        except Exception:
            pass
        if self.scanner:
            try:
                self.scanner.stop()
            except Exception:
                pass
            drv = getattr(self.scanner, 'driver', None)
            if drv:
                # Capture the current browser geometry before killing it.
                try:
                    pos = drv.get_window_position()
                    sz  = drv.get_window_size()
                    self.settings['browser_geometry'] = (
                        f"{sz['width']}x{sz['height']}+{pos['x']}+{pos['y']}")
                    save_settings(self.settings)
                except Exception:
                    pass
                try:
                    drv.quit()
                except Exception:
                    pass
        # Tk teardown: do NOT call root.destroy() here. os._exit(0) below
        # reclaims the whole process, so widget teardown buys nothing — and
        # destroying Tcl while the Wizard's animation after() loops, matplotlib
        # timers and daemon threads are still live triggers the classic
        # `Tcl_AsyncDelete: async handler deleted by the wrong thread` abort
        # (a crash/abort on exit).
        # Instead break the mainloop and hide the window instantly, then exit
        # hard — the pending after-callbacks simply never fire.
        try:
            self.root.quit()       # break out of mainloop()
        except Exception:
            pass
        try:
            self.root.withdraw()   # hide the window immediately
        except Exception:
            pass
        os._exit(0)

    def run(self):
        """Run the Tk main loop until the window is closed."""
        self.root.protocol('WM_DELETE_WINDOW', self._shutdown)
        try:
            self.root.mainloop()
        except KeyboardInterrupt:
            self._shutdown()


