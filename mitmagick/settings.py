# ── mitmagick/settings.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Settings persistence
# ─────────────────────────────────────────────
SETTINGS_DIR  = Path.home() / '.mitmagick'
SETTINGS_FILE = SETTINGS_DIR / 'settings.json'

DEFAULT_SETTINGS = {
    # AI backend: a local Ollama server. The Wizard chat and the Analyze actions
    # use it. Set in Options ▾ ▸ Guidance ▸ AI-Helper ▸ Manage AI.
    'ollama_host':      'http://localhost:11434',
    # The last Manage AI ▸ Test Connection result, kept between sessions:
    # {'host', 'ok', 'msg', 'models'} or None (never tested). It counts only
    # for the host it tested; see ai_badge_state / ollama_test_for.
    'ollama_test':      None,
    'wizard_model':     '',               # the Ollama model (a standard model; picked in Manage AI after Test Connection)
    # The local engine behind the Ollama provider (Manage AI ▸ Engine):
    # 'ollama', 'llamacpp' (llama.cpp's llama-server) or 'strata'. The last two
    # speak the OpenAI-style API at ollama_host.
    'ollama_engine':    'ollama',
    # Each engine's own Host (engine key → URL; a missing one = its default in
    # aiclient.ENGINE_HOSTS). ollama_host is the selected engine's, the one used.
    'engine_hosts':     {},
    # The GGUF quantization appended when installing a Hugging Face GGUF model
    # (Manage AI ▸ Quant): one of aiclient.GGUF_QUANTS.
    'gguf_quant':       'UD-Q4_K_M',
    # The model last picked in Manage AI ▸ Install (a catalog name, e.g.
    # Qwen3.5-9B); '' = the default (Qwen4-35B-A3B).
    'gguf_install':     '',
    # Which AI backend the Wizard chats through: 'ollama' (a local server) or
    # 'claude' (the Claude Code CLI, driven as a persistent headless session —
    # no API key, it uses the CLI's own login). Set in Manage AI.
    'ai_provider':      'ollama',
    'claude_model':     'default',         # Claude CLI --model arg ('default' or a model id, e.g. claude-opus-5-5)
    # The last Manage AI Test Connection of the Claude backend, kept between
    # sessions: {'ok', 'msg', 'models'} or None (never tested).
    'claude_test':      None,
    # The animated Merlin character (Manage AI). Off = no
    # character and a plain text box for the speech balloon; the chat, Analyze and
    # Test Scheduler keep working on the AI backend.
    'wizard_enabled':   True,
    # Manage AI ▸ Sampling sliders, sent with every chat (over the Wizard
    # instruction file's values). num_ctx = the context window in tokens (Ollama
    # only: llama.cpp / Strata set it when the server starts).
    'temperature':      0.7,
    'top_p':            0.95,
    'num_ctx':          8192,
    'font_size':        8,
    # The app's look (Settings ▸ Interface ▸ Style): a key of STYLES in style.py.
    'ui_style':         DEFAULT_STYLE,
    # Extra headers ("Add Headers" toolbar popup), one 'Name: value' per line,
    # injected into EVERY request MitMagick makes (scans/browser, probes, proxy,
    # Repeater/Fuzzer). Empty = none.
    'custom_headers':   '',
    # Anonymize requests (Settings ▸ Global): when ON, every request MitMagick
    # sends has its User-Agent (and, for Chromium identities, matching
    # Sec-CH-UA* client hints + Accept-Language) rewritten to a random realistic
    # browser identity chosen at runtime, so tool fingerprints never leak.
    # anonymize_per_request ON = a fresh identity every request; OFF = one
    # identity per run (like sqlmap --random-agent).
    'anonymize_requests':    False,
    # 'auto' = random identity (per-session, or per-request if the flag is on);
    # 'manual' = use anonymize_manual_headers (only the non-empty fields).
    'anonymize_mode':        'auto',
    'anonymize_per_request': False,
    # Manual identity overrides ({header: value}); a blank/absent field means
    # "leave that header's default". Fields: User-Agent, Accept-Language,
    # Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-UA-Platform.
    'anonymize_manual_headers': {},
    # Replace-header rules ('Name: value' per line) applied to EVERY request;
    # replace_headers_add True = add-or-overwrite, False = only replace a header
    # already present (never add a missing one).
    'replace_headers':     '',
    'replace_headers_add': False,
    # Strip conditional-request headers + send Cache-Control: no-cache so
    # servers return a full 200 body instead of an empty 304.
    'force_fresh':         False,
    'icon_resolution':  'Low',        # graph node-icon detail: High/Medium/Low
    'window_geometry':  '',
    'browser_geometry': '',
    'wizard_geometry':  '',           # Wizard popup last position/size (WxH+X+Y)
    # Safe-path whitelist (allowlist). When enabled, the crawler only auto-sends
    # state-changing (non-GET) requests — probing endpoints and recovering their
    # parameters — to URLs whose path matches one of these globs; passive GET
    # navigation and label-filtered control clicks still happen everywhere.
    # Destructive paths (delete/exec/logout/upload/credential ops) are ALWAYS
    # withheld for manual testing, even if matched. One glob per line; '#'
    # comments and blank lines are ignored. Defaults below (read/query verbs).
    'whitelist_enabled': True,
    'whitelist_paths':   '',          # empty → the default list for its type
    # 'whitelist' = the list says what may be sent; 'blacklist' = what may not.
    'browser_safety_type': 'whitelist',
    # Max number of browser instances the crawler runs at once: the primary
    # crawl plus this many concurrent subdomain crawls. Higher = faster, more
    # RAM/CPU. Set in Scan Settings ▸ Manage browser-scan.
    'max_concurrent_browsers': 5,
    # Max number of fingerprint (Tech Scan) jobs running at once. Subdomain
    # discovery is unbounded, so this pool throttles the per-host HTTP/nmap/
    # whatweb probes. Independent of the browser limit. Set in Scan Settings ▸ Manage browser-scan.
    'max_fingerprint_workers': 8,
    # Local listen port for the intercepting proxy (Proxy Options ▸ Manage proxy).
    'proxy_port': 8080,
    # Manage tech-scan: the paths the Tech Scan requests when brute-forcing (one per
    # line) and the single benign payload its WAF probe triggers with. Empty = the
    # built-in defaults (see fingerprint.py set_tech_probes / DEFAULT_TECH_PATHS).
    'tech_probe_paths': '',
    'tech_probe_ports': '',
    'tech_waf_payload': '',
    # Tech Scan probe groups (Manage tech-scan): passive reads what the server
    # already returns; active sends the paths/ports/OPTIONS/WAF probes.
    'tech_passive': True,
    'tech_active':  True,
    # Per-request delay (seconds, decimals) each scan type waits before a request
    # it sends — replaces the old Stealth/Normal/Aggressive pacing. 0 = no wait.
    'tech_delay':    0.0,
    'fuzz_delay':    0.0,
    'browser_delay': 0.0,
    # Fuzzing scan (Scan Settings ▸ Manage fuzzer-scan): how many subfolder levels
    # to combine wordlist entries into, and the extensions to try on every path.
    # 1 + none = the plain wordlist, with file extensions chosen by the scan mode.
    # Safety tab: the list (empty → the default for its type) and its type. Unlike
    # the browser scan's, it gates every request the fuzzer makes, GETs included.
    'fuzz_safety_type': 'blacklist',
    'fuzz_safety_enabled': True,
    'fuzz_safety_list': '',
    'fuzz_depth': 1,
    # 'skip404' goes deeper only under paths that didn't answer 404 (like ffuf's
    # recursion, fewer requests); 'full' tries every combination.
    'fuzz_mode': 'skip404',
    'fuzz_extensions': [],
    # What the Fuzzing scan fuzzes ('subdomain' and/or 'directory'), and the
    # Subdomain wordlist ('' → the built-in list, sliced by the scan mode).
    'fuzz_targets': ['subdomain', 'directory'],
    'fuzz_sub_wordlist': '',
    # ── ZAP-parity session/context state (Phase 1) ──
    # The active Context id and the forced-User id (ZAP "force user" mode). Both
    # refer to records kept in the SQLite session store; '' means none selected.
    # The frontend selectors read/write these through app.py handlers.
    'active_context_id': '',
    'forced_user_id':    '',
    # Render intercepted media (images/GIF/audio/video) inline instead of the raw
    # body. Shared by Proxy/Fuzzer/Repeater/History; see get/set_show_media().
    'show_media':        True,
    # Hover help tooltips (short, menu-styled) over fields/controls. Interface tab.
    'show_tooltips':     True,
    # Upstream sends (proxy relay, SSE, Repeater/Fuzzer) honour HTTP(S)_PROXY /
    # NO_PROXY when on; default OFF → connect DIRECTLY to targets (ZAP-style)
    # so an environment egress proxy that blocks a host can't turn pages into a
    # proxy-error body. The user opts in to chaining the env proxy. See proxy.py
    # use_system_proxy_enabled().
    'use_system_proxy':  False,
    # ── Tor routing (Proxy ▸ Options ▸ Route through Tor) ──
    # When on, every upstream send (proxy relay, Repeater, Fuzzer, SSE) AND the
    # raw HTTPS tunnel egress through Tor's SOCKS5 proxy (DNS resolved by Tor).
    # The control port (optional) powers New Identity + exit-country selection.
    # Configured in the Manage Tor popup; see proxy.py tor_* helpers.
    'tor_enabled':          False,
    'tor_socks_host':       '127.0.0.1',
    'tor_socks_port':       9050,
    'tor_control_host':     '127.0.0.1',
    'tor_control_port':     9051,
    'tor_control_password': '',
    'tor_exit_country':     '',     # '' = any; e.g. 'us' → ExitNodes {us}
    # Force CRLF line endings in an edited/pasted request body before sending.
    # Tk Text boxes hand back LF-only text, so a hand-built multipart/chunked
    # body loses the \r that the wire format needs. This toggle is the SOLE
    # control (see helpers.crlf_body_bytes): OFF sends the body byte-faithfully
    # (nothing rewritten, not even multipart/form-data — the user stays free to
    # set the endings); ON promotes every lone \n to \r\n. Shared by
    # Proxy/Fuzzer/Repeater.
    'crlf_body':         False,
    # ── Servitor (OAST) — see mitmagick/oast.py ──
    'servitor_mode':          'local',   # 'local' (listeners here) | 'vps' (poll remote)
    'servitor_bind_ip':       '',        # '' = auto-detect this machine's LAN IP
    'servitor_http_port':     8000,      # HTTP capture listener
    'servitor_https_port':    8443,      # HTTPS capture listener (proxy CA cert)
    'servitor_dns_port':      53,        # DNS capture (needs privilege; raise for labs)
    'servitor_dns_enabled':   True,
    'servitor_https_enabled': True,
    'servitor_domains':       [],        # base domains / ip:port bases payloads build on
    'servitor_active_domain': '',        # selected base ('' = first, or auto ip:port)
    'servitor_vps_url':       '',        # http(s)://host[:port] of your own VPS servitor server
    'servitor_vps_token':     '',        # shared secret for polling the VPS (also gates it)
}

# Keys of the removed API-token Claude backend. (The Claude backend is back as a
# CLI-driven provider — see 'ai_provider' / 'claude_model' above — but the old
# token/modelfile/system keys stay retired and are erased from disk on load.)
RETIRED_SETTINGS = ('claude_token', 'claude_modelfile', 'claude_system')


# The running app (set once via set_live_app at startup); None headless.
_LIVE_APP = None


def set_live_app(app):
    """Register the running app so _live_settings can reach its settings."""
    global _LIVE_APP
    _LIVE_APP = app


def _live_settings(settings=None):
    """The app's in-memory settings dict (the explicit `settings`, else the
    running app's, registered via set_live_app), or None headless."""
    if isinstance(settings, dict):
        return settings
    app = globals().get('_LIVE_APP')
    live = getattr(app, 'settings', None)
    return live if isinstance(live, dict) else None


def set_ollama_test(rec, settings=None):
    """Keep the last Ollama Test Connection result `rec` ({'host', 'ok', 'msg',
    'models'}) in the live app settings AND the settings file, so the status-bar
    badge and Manage AI show it again after a restart."""
    live = _live_settings(settings)
    if live is not None:
        live['ollama_test'] = rec
    try:
        s = load_settings()
        s['ollama_test'] = rec
        save_settings(s)
    except Exception:
        dbg_exc('persisting ollama_test to settings file', cat='settings')


def set_claude_test(rec, settings=None):
    """Keep the last Claude Test Connection result `rec` ({'ok', 'msg',
    'models'}) in the live app settings AND the settings file, so the status-bar
    badge and Manage AI show it again after a restart."""
    live = _live_settings(settings)
    if live is not None:
        live['claude_test'] = rec
    try:
        s = load_settings()
        s['claude_test'] = rec
        save_settings(s)
    except Exception:
        dbg_exc('persisting claude_test to settings file', cat='settings')


def get_show_media(settings=None) -> bool:
    """The 'show media' toggle (default True): from the live app settings when
    available, else from the settings file."""
    live = _live_settings(settings)
    try:
        src = live if live is not None else load_settings()
        return bool(src.get('show_media', True))
    except Exception:
        dbg_exc('reading show_media setting', cat='settings')
        return True


def get_show_tooltips(settings=None) -> bool:
    """The 'show help tooltips' toggle (default True): live app settings first,
    else the settings file. Read by the hover-tooltip widget (widgets.py)."""
    live = _live_settings(settings)
    try:
        src = live if live is not None else load_settings()
        return bool(src.get('show_tooltips', True))
    except Exception:
        dbg_exc('reading show_tooltips setting', cat='settings')
        return True


def set_show_media(on: bool, settings=None):
    """Set the 'show media' toggle in the live app settings (so the app's next
    save doesn't revert it) AND persist it to the settings file."""
    live = _live_settings(settings)
    if live is not None:
        live['show_media'] = bool(on)
    try:
        s = load_settings()
        s['show_media'] = bool(on)
        save_settings(s)
    except Exception:
        dbg_exc('persisting show_media to settings file', cat='settings')


def get_crlf_body(settings=None) -> bool:
    """The 'force CRLF body' toggle (default False): from the live app settings
    when available, else from the settings file."""
    live = _live_settings(settings)
    try:
        src = live if live is not None else load_settings()
        return bool(src.get('crlf_body', False))
    except Exception:
        dbg_exc('reading crlf_body setting', cat='settings')
        return False


def set_crlf_body(on: bool, settings=None):
    """Set the 'force CRLF body' toggle in the live app settings (so the app's
    next save doesn't revert it) AND persist it to the settings file."""
    live = _live_settings(settings)
    if live is not None:
        live['crlf_body'] = bool(on)
    try:
        s = load_settings()
        s['crlf_body'] = bool(on)
        save_settings(s)
    except Exception:
        dbg_exc('persisting crlf_body to settings file', cat='settings')

# SQLite session-store location. The live session autosaves here; "Save As" /
# snapshot copies the DB elsewhere, and JSON export/import still round-trips the
# same content independently.
SESSION_DB_FILE = SETTINGS_DIR / 'session.db'


class SessionStore:
    """SQLite-backed autosaving session store (feature: session persistence).

    Everything the user builds in a session — proxy/repeater/fuzzer/scan HISTORY
    (records + their tags/notes/flags), the graph NODES, and the CONTEXTS,
    REPLACER rules and conditional BREAKPOINTS — is mirrored into one SQLite file
    the moment it changes, so a crash or restart loses nothing. The JSON
    export/import path (helpers/app) stays fully functional and independent; this
    store is the always-on local mirror, not a replacement for it.

    Each row stores a JSON blob produced by the matching model object's to_dict()
    (or, for history, the flat record dict), so there is exactly one serialisation
    per shape and loading is just from_dict() over the blobs. One connection is
    shared across threads (the proxy records on the UI thread, scans from workers)
    behind a lock, with check_same_thread=False.

    Typical lifecycle:
        store = SessionStore()           # opens/creates ~/.mitmagick/session.db
        store.put_history(rec)           # autosave a new transaction
        store.update_annotation(id, ann) # autosave a tag/note/flag edit
        store.put_context(ctx); store.put_replacer(rule); store.put_breakpoint(bp)
        data = store.load_all()          # rehydrate everything on startup
        store.snapshot('/path/save.db')  # named checkpoint ("Save As")
        other = SessionStore('/path/save.db'); other.load_all()   # reload one
    """

    SCHEMA_VERSION = 1
    # table name → primary-key column. Rule/record blobs all live in a 'data'
    # TEXT column; history/nodes key on their natural id, the rule tables on uuid.
    _TABLES = {
        'history':     'id',
        'nodes':       'url',
        'contexts':    'id',
        'replacer':    'id',
        'breakpoints': 'id',
    }

    def __init__(self, path=None):
        """Open (creating if needed) the session DB at `path` (default
        SESSION_DB_FILE) and ensure the schema exists."""
        self.path = Path(path) if path else SESSION_DB_FILE
        self._lock = threading.Lock()
        self._conn = None
        self.open()

    # ── lifecycle ──
    def open(self):
        """Connect and create tables if missing. Idempotent."""
        if self._conn is not None:
            return
        existed = self.path.exists()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except Exception:
            dbg_exc('creating session db directory', cat='session')
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.execute('PRAGMA journal_mode=WAL')      # crash-safe autosave
        self._conn.execute('PRAGMA synchronous=NORMAL')
        with self._lock:
            self._conn.execute(
                'CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)')
            for tbl, pk in self._TABLES.items():
                self._conn.execute(
                    f'CREATE TABLE IF NOT EXISTS {tbl}'
                    f'({pk} {"INTEGER" if pk == "id" and tbl == "history" else "TEXT"} '
                    f'PRIMARY KEY, data TEXT)')
            self._conn.commit()
        dbg_ok('session store opened', cat='session', path=str(self.path),
               existed=existed)
        self._migrate()

    def _migrate(self):
        """Schema migrations keyed on SQLite's PRAGMA user_version. A brand-new DB
        reports 0; we run each migration step whose target exceeds the stored
        version, then stamp user_version to SCHEMA_VERSION. Adding a future
        migration = append an `if was < N:` block and bump SCHEMA_VERSION."""
        with self._lock:
            if self._conn is None:
                return
            was = self._conn.execute('PRAGMA user_version').fetchone()[0]
            # (no historical migrations yet — v0 → v1 is just the base schema)
            if was != self.SCHEMA_VERSION:
                dbg_info('migrating session schema', cat='session',
                         was=was, to=self.SCHEMA_VERSION)
                self._conn.execute(f'PRAGMA user_version={self.SCHEMA_VERSION}')
                self._conn.commit()

    def close(self):
        """Flush and close the connection."""
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.commit()
                    self._conn.close()
                finally:
                    self._conn = None

    # ── low-level upsert/delete over a (table, pk) ──
    def _put(self, table, key, blob: dict):
        pk = self._TABLES[table]
        with self._lock:
            if self._conn is None:
                return
            self._conn.execute(
                f'INSERT INTO {table}({pk}, data) VALUES(?, ?) '
                f'ON CONFLICT({pk}) DO UPDATE SET data=excluded.data',
                (key, json.dumps(media_pack(blob), ensure_ascii=False)))
            self._conn.commit()

    def _delete(self, table, key):
        pk = self._TABLES[table]
        with self._lock:
            if self._conn is None:
                return
            self._conn.execute(f'DELETE FROM {table} WHERE {pk}=?', (key,))
            self._conn.commit()

    def _clear(self, table):
        with self._lock:
            if self._conn is None:
                return
            self._conn.execute(f'DELETE FROM {table}')
            self._conn.commit()
        dbg_info('cleared session table', cat='session', table=table)

    def _all(self, table) -> list:
        with self._lock:
            if self._conn is None:
                return []
            rows = self._conn.execute(f'SELECT data FROM {table}').fetchall()
        out = []
        for (blob,) in rows:
            try:
                out.append(media_unpack(json.loads(blob)))
            except Exception:
                dbg_warn('skipping corrupt session row', cat='session', table=table)
        return out

    # ── meta key/value ──
    def set_meta(self, key, value):
        with self._lock:
            if self._conn is None:
                return
            self._conn.execute(
                'INSERT INTO meta(key, value) VALUES(?, ?) '
                'ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                (key, str(value)))
            self._conn.commit()

    def get_meta(self, key, default=None):
        with self._lock:
            if self._conn is None:
                return default
            row = self._conn.execute(
                'SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return row[0] if row else default

    # ── history (records carry their own annotations inline) ──
    def put_history(self, rec: dict):
        """Autosave one history record (the flat proxy.py record dict, including
        its 'tags'/'note'/'flag' annotation keys)."""
        self._put('history', int(rec.get('id')), rec)

    def update_annotation(self, rec_id, ann: dict):
        """Autosave a tag/note/flag edit onto an existing history record in place;
        a no-op if the record isn't stored yet (put_history runs first)."""
        with self._lock:
            if self._conn is None:
                return
            row = self._conn.execute(
                'SELECT data FROM history WHERE id=?', (int(rec_id),)).fetchone()
        if not row:
            return
        try:
            rec = media_unpack(json.loads(row[0]))
        except Exception:
            dbg_warn('annotation target row corrupt', cat='session')
            return
        rec['tags'] = list(ann.get('tags') or [])
        rec['note'] = ann.get('note', '') or ''
        rec['flag'] = ann.get('flag', '') or ''
        self._put('history', int(rec_id), rec)

    def delete_history(self, rec_id):
        self._delete('history', int(rec_id))

    def clear_history(self):
        self._clear('history')

    def load_history(self) -> list:
        """All stored history records, ordered by id."""
        recs = self._all('history')
        recs.sort(key=lambda r: r.get('id') or 0)
        return recs

    # ── graph nodes ──
    def put_node(self, node):
        self._put('nodes', node.url, node.to_dict())

    def delete_node(self, url):
        self._delete('nodes', url)

    def clear_nodes(self):
        self._clear('nodes')

    def load_nodes(self) -> list:
        """All stored nodes as SiteNode objects."""
        return [SiteNode.from_dict(d) for d in self._all('nodes')]

    # ── contexts / replacer / breakpoints (model objects) ──
    def put_context(self, ctx):
        self._put('contexts', ctx.id, ctx.to_dict())

    def delete_context(self, ctx_id):
        self._delete('contexts', ctx_id)

    def load_contexts(self) -> list:
        return [Context.from_dict(d) for d in self._all('contexts')]

    def put_replacer(self, rule):
        self._put('replacer', rule.id, rule.to_dict())

    def delete_replacer(self, rule_id):
        self._delete('replacer', rule_id)

    def load_replacer(self) -> list:
        return [ReplacerRule.from_dict(d) for d in self._all('replacer')]

    def put_breakpoint(self, rule):
        self._put('breakpoints', rule.id, rule.to_dict())

    def delete_breakpoint(self, rule_id):
        self._delete('breakpoints', rule_id)

    def load_breakpoints(self) -> list:
        return [BreakpointRule.from_dict(d) for d in self._all('breakpoints')]

    # ── bulk load for startup ──
    def load_all(self) -> dict:
        """Rehydrate the whole session as ready-to-use objects/records."""
        data = {
            'history':     self.load_history(),
            'nodes':       self.load_nodes(),
            'contexts':    self.load_contexts(),
            'replacer':    self.load_replacer(),
            'breakpoints': self.load_breakpoints(),
            'active_context_id': self.get_meta('active_context_id', ''),
            'forced_user_id':    self.get_meta('forced_user_id', ''),
        }
        dbg_info('session loaded', cat='session', history=len(data['history']),
                 nodes=len(data['nodes']), contexts=len(data['contexts']),
                 replacer=len(data['replacer']),
                 breakpoints=len(data['breakpoints']))
        return data

    # ── snapshot ("Save As") using SQLite's online backup ──
    def snapshot(self, dest_path):
        """Write a consistent copy of the live DB to `dest_path` (a named save)."""
        dbg_info('session snapshot', cat='session', dest=str(dest_path))
        with self._lock:
            if self._conn is None:
                dbg_warn('session snapshot skipped: store closed', cat='session')
                return False
            dest = sqlite3.connect(str(dest_path))
            try:
                self._conn.backup(dest)
                dbg_ok('session snapshot written', cat='session', dest=str(dest_path))
                return True
            except Exception:
                dbg_exc('session snapshot backup failed', cat='session')
                return False
            finally:
                dest.close()

    # ── JSON export / import (keeps the existing JSON format working) ──
    def export_json(self) -> dict:
        """The whole session as a single JSON-able dict — the on-disk JSON format
        for manual export/import, independent of the SQLite file."""
        # bytes (media resp_bytes) are packed as {'__b64__': …} so json.dump works
        out = {
            'version':     self.SCHEMA_VERSION,
            'history':     media_pack(self.load_history()),
            'nodes':       [n.to_dict() for n in self.load_nodes()],
            'contexts':    [c.to_dict() for c in self.load_contexts()],
            'replacer':    [r.to_dict() for r in self.load_replacer()],
            'breakpoints': [b.to_dict() for b in self.load_breakpoints()],
            'active_context_id': self.get_meta('active_context_id', ''),
            'forced_user_id':    self.get_meta('forced_user_id', ''),
        }
        dbg_info('session exported to json', cat='session',
                 nodes=len(out['nodes']), contexts=len(out['contexts']),
                 replacer=len(out['replacer']), breakpoints=len(out['breakpoints']))
        return out

    def import_json(self, data: dict, replace=True):
        """Load a previously exported JSON dict into the store. With replace=True
        the current session is cleared first; otherwise the data is merged in."""
        data = media_unpack(data or {})
        dbg_info('importing session json', cat='session', replace=replace,
                 history=len(data.get('history') or []),
                 nodes=len(data.get('nodes') or []),
                 contexts=len(data.get('contexts') or []),
                 replacer=len(data.get('replacer') or []),
                 breakpoints=len(data.get('breakpoints') or []))
        if replace:
            for tbl in self._TABLES:
                self._clear(tbl)
        for rec in (data.get('history') or []):
            if rec.get('id') is not None:
                self._put('history', int(rec['id']), rec)
        for nd in (data.get('nodes') or []):
            self.put_node(SiteNode.from_dict(nd))
        for cd in (data.get('contexts') or []):
            self.put_context(Context.from_dict(cd))
        for rd in (data.get('replacer') or []):
            self.put_replacer(ReplacerRule.from_dict(rd))
        for bd in (data.get('breakpoints') or []):
            self.put_breakpoint(BreakpointRule.from_dict(bd))
        if data.get('active_context_id') is not None:
            self.set_meta('active_context_id', data.get('active_context_id') or '')
        if data.get('forced_user_id') is not None:
            self.set_meta('forced_user_id', data.get('forced_user_id') or '')
        dbg_ok('session json imported', cat='session', replace=replace)

# Default safe-path whitelist: read/query endpoints the crawler may auto-probe
# (any method) and recover parameters for. Derived from the read-verb heuristic;
# shown in Scan Settings ▸ Manage browser-scan so the user can edit them. Destructive paths are
# always withheld regardless of these. Substring globs (token-precise vetoing is
# handled separately), so a broad read match is safe.
DEFAULT_SAFE_PATHS = (
    "# Default safe-path whitelist — read/query endpoints the crawler auto-probes\n"
    "# (any method) and recovers parameters for. Destructive paths (delete, exec,\n"
    "# logout, upload, credential ops, …) are withheld for manual testing UNLESS\n"
    "# you list the EXACT path (no '*') to deliberately opt in. Edit freely: one\n"
    "# glob per line (* = wildcard), '#' starts a comment.\n"
    "*search*\n*query*\n*list*\n*get*\n*fetch*\n*find*\n*filter*\n*page*\n"
    "*paginate*\n*detail*\n*info*\n*view*\n*show*\n*read*\n*count*\n*status*\n"
    "*lookup*\n*preview*\n*report*\n*stat*\n*summary*\n*tree*\n*available*\n"
    "*options*\n"
)

# Default blacklist: words naming an action a request could trigger just by being
# sent. Not names of things worth finding (backup, export, admin, config, …): a
# fuzzer is there to find those, and fetching one changes nothing.
DEFAULT_BLOCKED_PATHS = (
    "# Default blacklist — a request whose path or query contains one of these is\n"
    "# never sent. A plain word matches that whole word (logout blocks /admin/logout\n"
    "# and /doLogout, not /catalogout). '*' makes a pattern matched against the full\n"
    "# path, like /old/* or *.env. '#' starts a comment.\n"
    "# Session and access\n"
    "logout\nlogoff\nsignout\nrevoke\ndeactivate\nunsubscribe\n"
    "# Deleting data\n"
    "delete\nremove\ndestroy\ndrop\npurge\nwipe\ntruncate\nerase\nprune\n"
    "# Stopping or changing the server\n"
    "shutdown\nreboot\nrestart\nterminate\nkill\ndisable\nuninstall\ninstall\n"
    "reset\nformat\n"
    "# Running jobs\n"
    "exec\nexecute\ndeploy\nrollback\nmigrate\nupgrade\nrestore\n"
    "# Portuguese\n"
    "excluir\nremover\napagar\nsair\nreiniciar\n"
)
SAFETY_TYPES = (('blacklist', 'Blacklist'), ('whitelist', 'Whitelist'))


def safety_type_value(value, default='blacklist') -> str:
    """`value` when it is a known list type, else `default`."""
    return value if value in dict(SAFETY_TYPES) else default


def default_safety_list(kind) -> str:
    """The default list text for a list type."""
    return DEFAULT_SAFE_PATHS if kind == 'whitelist' else DEFAULT_BLOCKED_PATHS


def safety_rules(text) -> list:
    """The rules in a list's text: its lines without blanks and '#' comments."""
    lines = (line.strip() for line in (text or '').splitlines())
    return [line for line in lines if line and not line.startswith('#')]


def is_default_safety_list(text, kind) -> bool:
    """True when `text` is blank or has the same rules as `kind`'s default."""
    return (not (text or '').strip()
            or safety_rules(text) == safety_rules(default_safety_list(kind)))








